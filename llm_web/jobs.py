import json
import logging
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
from uuid import uuid4

import httpx

from . import model, scanner
from .detection import Detection, DetectionError, detect
from .evaluation import evaluate
from .repair import repair_from_report, supports_repair
from .samples import Sample
from .uploads import unpack_upload
from .verification import Validator, verify_in_docker

LOGGER = logging.getLogger(__name__)
SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    parent_id TEXT REFERENCES jobs(id),
    finding_id INTEGER,
    sample_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    started_at TEXT,
    finished_at TEXT,
    snapshot TEXT,
    report TEXT,
    metadata TEXT,
    patch TEXT,
    stage TEXT,
    error TEXT,
    review TEXT,
    reviewed_at TEXT
);
CREATE INDEX IF NOT EXISTS jobs_parent ON jobs(parent_id);
CREATE INDEX IF NOT EXISTS jobs_status ON jobs(status);
CREATE UNIQUE INDEX IF NOT EXISTS active_repairs ON jobs(parent_id, finding_id)
WHERE parent_id IS NOT NULL AND status IN ('queued', 'running');
CREATE TABLE IF NOT EXISTS uploads (
    job_id TEXT PRIMARY KEY REFERENCES jobs(id),
    filename TEXT NOT NULL,
    payload BLOB
);
CREATE TABLE IF NOT EXISTS workbench_preferences (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    default_mode TEXT NOT NULL,
    report_cwes TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evaluation_jobs (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'queued',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    finished_at TEXT,
    report TEXT,
    error TEXT
);
"""
NOW = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')"


class JobError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class JobStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            yield connection

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(SCHEMA)
            connection.execute(
                f"UPDATE jobs SET status = 'failed', stage = 'interrupted', "
                f"error = '服务重启中断了任务，可以重新发起。', finished_at = {NOW} WHERE status = 'running'"
            )
            connection.execute("""
                UPDATE uploads SET payload = NULL WHERE payload IS NOT NULL AND job_id IN (
                    SELECT id FROM jobs WHERE status = 'failed'
                )
            """)
            connection.execute(
                f"UPDATE evaluation_jobs SET status = 'failed', error = '服务重启中断了实验。', "
                f"finished_at = {NOW} WHERE status = 'running'"
            )

    @staticmethod
    def _get(connection: sqlite3.Connection, job_id: str, *, repair: bool) -> sqlite3.Row:
        condition = "IS NOT NULL" if repair else "IS NULL"
        row = connection.execute(
            f"SELECT j.*, u.filename AS upload_name FROM jobs j "
            f"LEFT JOIN uploads u ON u.job_id = j.id WHERE j.id = ? AND j.parent_id {condition}",
            (job_id,),
        ).fetchone()
        if row is None:
            raise JobError(404, "任务不存在。")
        return row

    def get(self, job_id: str, *, repair: bool = False) -> sqlite3.Row:
        with self.connect() as connection:
            return self._get(connection, job_id, repair=repair)

    def scans(self) -> list[sqlite3.Row]:
        with self.connect() as connection:
            return connection.execute("""
                SELECT s.id, s.sample_id, s.mode, s.status, s.created_at, s.started_at, s.finished_at,
                       s.stage, s.error, u.filename AS upload_name,
                       COALESCE(json_array_length(s.report, '$.findings'), 0) AS finding_count,
                       (SELECT json_group_array(DISTINCT json_extract(f.value, '$.cwe_id'))
                        FROM json_each(s.report, '$.findings') f) AS finding_cwes,
                       (SELECT count(*) FROM jobs r WHERE r.parent_id = s.id
                        AND r.status = 'succeeded' AND r.review IS NULL) AS pending_reviews,
                       EXISTS (SELECT 1 FROM jobs r WHERE r.parent_id = s.id
                               AND r.status IN ('queued', 'running')) AS active_repairs
                FROM jobs s LEFT JOIN uploads u ON u.job_id = s.id
                WHERE s.parent_id IS NULL ORDER BY s.rowid DESC
            """).fetchall()

    def scan_detail(self, job_id: str) -> tuple[sqlite3.Row, list[sqlite3.Row]]:
        with self.connect() as connection:
            connection.execute("BEGIN")
            row = self._get(connection, job_id, repair=False)
            repairs = connection.execute(
                "SELECT * FROM jobs WHERE parent_id = ? ORDER BY rowid DESC", (job_id,)
            ).fetchall()
            return row, repairs

    def findings(self) -> list[sqlite3.Row]:
        with self.connect() as connection:
            return connection.execute("""
                SELECT s.id AS task_id, s.sample_id, u.filename AS upload_name, s.created_at,
                       CAST(f.key AS INTEGER) + 1 AS finding_id, f.value AS finding,
                       (SELECT json_object('id', r.id, 'status', r.status, 'review', r.review)
                        FROM jobs r WHERE r.parent_id = s.id AND r.finding_id = CAST(f.key AS INTEGER) + 1
                        ORDER BY r.rowid DESC LIMIT 1) AS latest_repair
                FROM jobs s LEFT JOIN uploads u ON u.job_id = s.id
                JOIN json_each(s.report, '$.findings') f
                WHERE s.parent_id IS NULL AND s.status = 'succeeded'
                ORDER BY s.rowid DESC, CAST(f.key AS INTEGER)
            """).fetchall()

    def repairs(self) -> list[sqlite3.Row]:
        with self.connect() as connection:
            return connection.execute("""
                SELECT r.*, json_extract(s.report, '$.findings[' || (r.finding_id - 1) || ']') AS finding
                FROM jobs r JOIN jobs s ON s.id = r.parent_id
                ORDER BY r.rowid DESC
            """).fetchall()

    def preferences(self) -> tuple[str, list[str] | None]:
        with self.connect() as connection:
            row = connection.execute("SELECT default_mode, report_cwes FROM workbench_preferences").fetchone()
        return (row["default_mode"], json.loads(row["report_cwes"])) if row else ("hybrid", None)

    def save_preferences(self, mode: str, cwes: list[str]) -> None:
        with self.connect() as connection:
            connection.execute("""
                INSERT INTO workbench_preferences VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET default_mode = excluded.default_mode, report_cwes = excluded.report_cwes
            """, (mode, json.dumps(cwes)))

    def queue_evaluation(self) -> str:
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            active = connection.execute("SELECT id FROM evaluation_jobs WHERE status IN ('queued', 'running')").fetchone()
            if active:
                raise JobError(409, "已有对照实验正在排队或运行。")
            identifier = uuid4().hex
            connection.execute("INSERT INTO evaluation_jobs (id) VALUES (?)", (identifier,))
        return identifier

    def latest_evaluation(self) -> sqlite3.Row | None:
        with self.connect() as connection:
            return connection.execute("SELECT * FROM evaluation_jobs ORDER BY rowid DESC LIMIT 1").fetchone()

    def claim_evaluation(self) -> str | None:
        with self.connect() as connection:
            row = connection.execute("""
                UPDATE evaluation_jobs SET status = 'running'
                WHERE id = (SELECT id FROM evaluation_jobs WHERE status = 'queued' ORDER BY rowid LIMIT 1)
                RETURNING id
            """).fetchone()
            return row["id"] if row else None

    def finish_evaluation(self, identifier: str, *, report: dict | None = None, error: str | None = None) -> None:
        with self.connect() as connection:
            connection.execute(
                f"UPDATE evaluation_jobs SET status = ?, report = ?, error = ?, finished_at = {NOW} "
                "WHERE id = ? AND status = 'running'",
                ("succeeded" if report is not None else "failed", _encode(report), error, identifier),
            )

    def set_stage(self, job_id: str, stage: str) -> None:
        with self.connect() as connection:
            connection.execute("UPDATE jobs SET stage = ? WHERE id = ? AND status = 'running'", (stage, job_id))

    def create_scan(self, sample_id: str, mode: str) -> sqlite3.Row:
        with self.connect() as connection:
            return connection.execute(
                "INSERT INTO jobs (id, sample_id, mode) VALUES (?, ?, ?) RETURNING *",
                (uuid4().hex, sample_id, mode),
            ).fetchone()

    def create_upload(self, filename: str, payload: bytes, mode: str) -> sqlite3.Row:
        job_id = uuid4().hex
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO jobs (id, sample_id, mode) VALUES (?, '', ?)", (job_id, mode)
            )
            connection.execute(
                "INSERT INTO uploads (job_id, filename, payload) VALUES (?, ?, ?)",
                (job_id, filename, payload),
            )
            return self._get(connection, job_id, repair=False)

    def upload_payload(self, job_id: str) -> bytes:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT payload FROM uploads WHERE job_id = ?", (job_id,)
            ).fetchone()
            if row is None or row["payload"] is None:
                raise scanner.ScanError("找不到扫描任务的上传文件。")
            return row["payload"]

    def create_repair(
        self, scan_id: str, finding_id: int, samples: dict[str, Sample]
    ) -> sqlite3.Row:
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            scan = self._get(connection, scan_id, repair=False)
            if scan["status"] != "succeeded":
                raise JobError(409, "扫描成功后才能发起修复。")
            findings = json.loads(scan["report"])["findings"]
            if not 1 <= finding_id <= len(findings):
                raise JobError(404, "扫描报告中没有这条告警。")
            if scan["upload_name"] is not None:
                raise JobError(409, "候选补丁生成仅适用于实例样本。")
            sample = samples.get(scan["sample_id"])
            if not supports_repair(sample, findings[finding_id - 1]["cwe_id"]):
                raise JobError(409, "这条告警超出当前样本的修复范围。")
            existing = connection.execute(
                "SELECT * FROM jobs WHERE parent_id = ? AND finding_id = ? AND status IN ('queued', 'running')",
                (scan_id, finding_id),
            ).fetchone()
            if existing is not None:
                return existing
            return connection.execute(
                "INSERT INTO jobs (id, parent_id, finding_id, sample_id, mode) VALUES (?, ?, ?, ?, ?) RETURNING *",
                (uuid4().hex, scan_id, finding_id, scan["sample_id"], scan["mode"]),
            ).fetchone()

    def review(self, repair_id: str, decision: str) -> sqlite3.Row:
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = self._get(connection, repair_id, repair=True)
            if row["status"] != "succeeded" or row["patch"] is None:
                raise JobError(409, "候选补丁通过验证后才能审核。")
            if row["review"] is None:
                return connection.execute(
                    f"UPDATE jobs SET review = ?, reviewed_at = {NOW} WHERE id = ? RETURNING *",
                    (decision, repair_id),
                ).fetchone()
            if row["review"] != decision:
                raise JobError(409, "该候选补丁已有审核决定。")
            return row

    def claim(self) -> sqlite3.Row | None:
        with self.connect() as connection:
            return connection.execute(
                f"UPDATE jobs SET status = 'running', stage = 'preprocess', started_at = {NOW} "
                "WHERE id = (SELECT id FROM jobs WHERE status = 'queued' ORDER BY rowid LIMIT 1) "
                "RETURNING *, (SELECT filename FROM uploads WHERE job_id = jobs.id) AS upload_name"
            ).fetchone()

    def finish(
        self,
        job_id: str,
        status: str,
        *,
        report: dict | None = None,
        snapshot: dict | None = None,
        metadata: dict | None = None,
        patch: str | None = None,
        stage: str | None = None,
        error: str | None = None,
    ) -> None:
        with self.connect() as connection:
            updated = connection.execute(
                f"UPDATE jobs SET status = ?, report = ?, snapshot = ?, metadata = ?, patch = ?, stage = ?, "
                f"error = ?, finished_at = {NOW} WHERE id = ? AND status = 'running'",
                (
                    status,
                    _encode(report),
                    _encode(snapshot),
                    _encode(metadata),
                    patch,
                    stage,
                    error,
                    job_id,
                ),
            )
            if updated.rowcount:
                connection.execute("UPDATE uploads SET payload = NULL WHERE job_id = ?", (job_id,))


def _encode(value: dict | None) -> str | None:
    return None if value is None else json.dumps(value, ensure_ascii=False)


class JobWorker:
    def __init__(
        self,
        store: JobStore,
        samples: dict[str, Sample],
        transport: httpx.BaseTransport | None,
        validate: Validator,
    ) -> None:
        self.store = store
        self.samples = samples
        self.transport = transport
        self.validate = validate
        self.settings_lock = Lock()
        self.model_override: model.ModelConfig | None = None
        self.changed = Event()
        self.stopping = Event()
        self.thread = Thread(target=self.run, name="llm-web-jobs", daemon=True)

    def run(self) -> None:
        with httpx.Client(transport=self.transport) as client:
            while not self.stopping.is_set():
                self.changed.clear()
                try:
                    job = self.store.claim()
                    if job is None:
                        evaluation_id = self.store.claim_evaluation()
                        if evaluation_id:
                            self.run_evaluation(evaluation_id, client)
                            continue
                        self.changed.wait(2)
                        continue
                    self.execute(job, client)
                except sqlite3.Error:
                    LOGGER.exception("SQLite job storage unavailable")
                    self.changed.wait(2)

    def run_evaluation(self, identifier: str, client: httpx.Client) -> None:
        try:
            report = evaluate(client=client)
        except scanner.ScanError as error:
            self.store.finish_evaluation(identifier, error=str(error))
        except Exception:
            LOGGER.exception("Development evaluation failed")
            self.store.finish_evaluation(identifier, error="对照实验执行失败，请查看服务日志。")
        else:
            self.store.finish_evaluation(identifier, report=report)

    def execute(self, job: sqlite3.Row, client: httpx.Client) -> None:
        try:
            self._execute(job, client)
        except DetectionError as error:
            self.store.finish(
                job["id"],
                "failed",
                stage=error.stage,
                error=str(error),
                metadata={
                    "elapsed_ms": error.elapsed_ms,
                    "model": error.model_name,
                },
            )
        except (scanner.ScanError, JobError) as error:
            self.store.finish(job["id"], "failed", stage="input", error=str(error))
        except Exception:
            LOGGER.exception("Unhandled failure in job %s", job["id"])
            self.store.finish(
                job["id"], "failed", stage="internal", error="任务执行失败，请检查服务日志。"
            )

    def _execute(self, job: sqlite3.Row, client: httpx.Client) -> None:
        with self.settings_lock:
            configuration = self.model_override
            _, cwes = self.store.preferences()
        if job["upload_name"] is not None:
            with TemporaryDirectory(prefix="llm-web-upload-") as directory:
                project = Path(directory)
                payload = self.store.upload_payload(job["id"])
                snapshot = unpack_upload(project, job["upload_name"], payload)
                self.store.set_stage(job["id"], "detect")
                result = detect(
                    project, job["mode"], client=client, source_loader=model.uploaded_sources,
                    model_config=configuration,
                )
            self._finish_scan(job["id"], result, snapshot, cwes)
            return

        sample = self.samples.get(job["sample_id"])
        if sample is None:
            raise scanner.ScanError("实例样本已从清单移除。")
        root, targets = scanner.prepare_project(sample.directory)
        registered, _ = model.approved_snapshot(root, targets)
        if registered.file_sha256 != sample.file_sha256:
            raise scanner.ScanError("实例样本清单已变更，请重新启动服务。")

        if job["parent_id"] is None:
            self.store.set_stage(job["id"], "detect")
            result = detect(root, job["mode"], client=client, model_config=configuration)
            self._finish_scan(job["id"], result, registered.file_sha256, cwes)
            return

        scan = self.store.get(job["parent_id"])
        if json.loads(scan["snapshot"]) != registered.file_sha256:
            raise scanner.ScanError("实例样本与扫描时的快照不一致，请重新扫描。")
        self.store.set_stage(job["id"], "repair")
        result = repair_from_report(
            root,
            json.loads(scan["report"]),
            job["finding_id"] - 1,
            client=client,
            validate=self.validate,
            model_config=configuration,
        )
        attempts = result.report["attempts"]
        error = result.report.get("error") or (attempts[-1].get("error") if attempts else None)
        self.store.finish(
            job["id"],
            "succeeded" if result.report["status"] == "pending_review" else "failed",
            report=result.report,
            patch=result.patch,
            stage=result.report.get("stage"),
            error=error,
        )

    def _finish_scan(
        self, job_id: str, result: Detection, snapshot: dict[str, str], cwes: list[str] | None
    ) -> None:
        report = result.report
        if cwes is not None:
            report = {**report, "findings": [item for item in report["findings"] if item["cwe_id"] in cwes]}
        self.store.finish(
            job_id,
            "succeeded",
            report=report,
            snapshot=snapshot,
            metadata={
                "elapsed_ms": result.elapsed_ms,
                "model": result.model_name,
                "tokens": result.tokens,
                "report_cwes": cwes,
            },
        )
