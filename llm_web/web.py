import asyncio
import json
import os
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from ruamel.yaml import YAML
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import model, scanner
from .detection import MODES
from .jobs import JobError, JobStore, JobWorker
from .repair import supports_repair
from .samples import development_samples
from .scanner import ScanError
from .uploads import MAX_SOURCE_BYTES, MAX_UPLOAD_BYTES, upload_filename
from .verification import Validator, verify_in_docker

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend" / "dist"
CWE_SEVERITY = {
    "CWE-22": "high",
    "CWE-78": "critical",
    "CWE-79": "medium",
    "CWE-89": "critical",
    "CWE-502": "critical",
    "CWE-798": "medium",
}
SEVERITY_ORDER = ("low", "medium", "high", "critical")
EXPERIMENTS = ROOT / "experiments"
FROZEN_REPORT = EXPERIMENTS / "frozen-evaluation" / "detection-report.json"
REPAIR_EXPERIMENT = EXPERIMENTS / "development-repair" / "first-run" / "report.json"
BASELINE = EXPERIMENTS / "development-baseline"


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sample_id: str
    mode: Literal["sast", "llm", "hybrid"]


class RepairRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding_id: Annotated[int, Field(strict=True, gt=0)]


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["approved", "rejected"]


class ModelSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    base_url: str = Field(max_length=1024)
    model: str = Field(min_length=1, max_length=200)
    api_key: SecretStr | None = None
    max_tokens: int | None = Field(default=None, ge=256, le=8192, strict=True)


class SettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    default_mode: Literal["sast", "llm", "hybrid"]
    report_cwes: list[str]
    model_override: ModelSettings | None = None
    reset_model: bool = False


@dataclass(frozen=True)
class WorkbenchModel(model.ModelConfig):
    max_tokens: int | None = None

    def request_parameters(self) -> dict[str, object]:
        parameters = super().request_parameters()
        if self.max_tokens is not None:
            parameters["max_tokens"] = self.max_tokens
        return parameters


def _model_override(body: ModelSettings, previous: model.ModelConfig | None) -> model.ModelConfig:
    try:
        base = httpx.URL(body.base_url.strip())
    except httpx.InvalidURL as error:
        raise JobError(400, "模型地址无效。") from error
    local_http = base.scheme == "http" and base.host in {"localhost", "127.0.0.1", "::1"}
    if not base.host or base.userinfo or base.query or base.fragment or (base.scheme != "https" and not local_http):
        raise JobError(400, "模型地址须使用 HTTPS 或本地回环 HTTP，且不能包含凭据、查询或片段。")
    name = body.model.strip()
    if not name:
        raise JobError(400, "请输入模型标识。")
    endpoint = base.copy_with(raw_path=base.raw_path.rstrip(b"/") + b"/chat/completions")
    key = body.api_key.get_secret_value().strip() if body.api_key else ""
    if not key and previous and previous.endpoint == endpoint:
        key = previous.api_key
    if not key or len(key) > 4096 or any(not 33 <= ord(char) <= 126 for char in key):
        raise JobError(400, "请输入有效的 API 密钥。更换服务地址时须重新提供密钥。")
    return WorkbenchModel(endpoint, name, key, body.max_tokens)


def _settings_model(override: model.ModelConfig | None) -> tuple[model.ModelConfig | None, str | None]:
    if override:
        return override, None
    try:
        return model.ModelConfig.from_environment(require_api_key=False), None
    except ScanError as error:
        return None, str(error)


def _evaluation_summary(report: dict) -> dict:
    fields = ("split", "provenance", "summary", "metrics", "by_cwe", "common_success")
    return {key: report[key] for key in fields if key in report}


def _public_job(row) -> dict:
    fields = (
        "id",
        "sample_id",
        "mode",
        "status",
        "created_at",
        "started_at",
        "finished_at",
        "stage",
        "error",
    )
    result = {name: row[name] for name in fields}
    if "upload_name" in row.keys() and row["upload_name"] is not None:
        result["upload_name"] = row["upload_name"]
    if row["parent_id"] is not None:
        result.update(
            task_id=row["parent_id"],
            finding_id=row["finding_id"],
            review=row["review"],
            reviewed_at=row["reviewed_at"],
        )
    return result


def _terminal(row) -> None:
    if row["status"] in ("queued", "running"):
        raise JobError(409, "任务仍在执行，报告尚不可用。")


def _scan_report(row) -> dict | None:
    if row["report"] is None:
        return None
    report = json.loads(row["report"])
    for finding in report["findings"]:
        finding["severity"] = CWE_SEVERITY.get(finding["cwe_id"])
    return report


def _attachment(name: str) -> dict[str, str]:
    return {"Content-Disposition": f'attachment; filename="{name}"'}


def create_app(
    database: Path | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    validate: Validator = verify_in_docker,
) -> FastAPI:
    store = JobStore(
        database
        if database is not None
        else Path(os.environ.get("LLM_WEB_DB", ROOT / "llm-web.sqlite3"))
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        samples = {sample.sample_id: sample for sample in development_samples()}
        store.initialize()
        worker = JobWorker(store, samples, transport, validate)
        app.state.worker = worker
        worker.thread.start()
        try:
            yield
        finally:
            worker.stopping.set()
            worker.changed.set()
            await asyncio.to_thread(worker.thread.join)

    app = FastAPI(title="LLM Web Security", lifespan=lifespan)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])

    @app.middleware("http")
    async def protect_local_api(request: Request, call_next):
        if not request.url.path.startswith("/api/"):
            return await call_next(request)
        origin = request.headers.get("origin")
        if origin and origin != f"{request.url.scheme}://{request.url.netloc}":
            return JSONResponse({"detail": "请通过本机工作台访问 API。"}, status_code=403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.exception_handler(JobError)
    async def handle_job_error(request: Request, error: JobError):
        return JSONResponse({"detail": str(error)}, status_code=error.status)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, error: RequestValidationError):
        if request.url.path == "/api/settings":
            return JSONResponse({"detail": "设置格式无效，请检查各字段。"}, status_code=422)
        return await request_validation_exception_handler(request, error)

    @app.get("/api/samples")
    def list_samples():
        return [
            {"id": sample.sample_id, "cwe_id": sample.cwe_id}
            for sample in app.state.worker.samples.values()
        ]

    @app.get("/api/tasks")
    def list_tasks():
        tasks = []
        for row in store.scans():
            task = dict(row)
            cwes = json.loads(task.pop("finding_cwes"))
            task["severity"] = max(
                (CWE_SEVERITY[cwe] for cwe in cwes if cwe in CWE_SEVERITY),
                key=SEVERITY_ORDER.index,
                default=None,
            )
            tasks.append(task)
        return tasks

    @app.get("/api/workbench-preview")
    def workbench_preview():
        sample = app.state.worker.samples.get("hardcoded-credential-positive")
        try:
            if sample is None:
                return None
            root, targets = scanner.prepare_project(sample.directory)
            registered, sources = model.approved_snapshot(root, targets)
            repair = json.loads((BASELINE / "approved-repair.json").read_text(encoding="utf-8"))
            evidence = json.loads((BASELINE / "detection-with-evidence.json").read_text(encoding="utf-8"))
            if repair["snapshot_sha256"] != registered.file_sha256 or repair["task"]["review"] != "approved":
                return None
            run = next(run for run in evidence["runs"] if run["mode"] == "hybrid"
                       and run["sample_id"] == registered.sample_id and run["status"] == "ok")
            if evidence["provenance"]["sample_sha256"][registered.sample_id] != registered.file_sha256:
                return None
            finding = next(item for item in run["report"]["findings"] if item["cwe_id"] == registered.cwe_id)
            path, start = finding["path"], finding["start_line"]
            return {
                "finding": finding,
                "lines": model.redact_sources(sources)[path].splitlines()[:start + 2],
                "patch": (BASELINE / "approved.patch").read_text(encoding="utf-8").replace(
                    model.FIXTURE_PLACEHOLDER, model.REDACTION
                ),
            }
        except (OSError, ScanError, ValueError, KeyError, StopIteration):
            return None

    @app.get("/api/findings")
    def list_findings():
        results = []
        for row in store.findings():
            task = dict(row)
            finding = json.loads(task.pop("finding"))
            latest = task.pop("latest_repair")
            finding_id = task.pop("finding_id")
            sample = app.state.worker.samples.get(task["sample_id"])
            results.append({
                **task,
                **finding,
                "id": finding_id,
                "severity": CWE_SEVERITY.get(finding["cwe_id"]),
                "repairable": supports_repair(sample, finding["cwe_id"]),
                "latest_repair": json.loads(latest) if latest else None,
            })
        return results

    @app.get("/api/repairs")
    def list_repairs():
        results = []
        for row in store.repairs():
            finding = json.loads(row["finding"]) if row["finding"] else None
            results.append({**_public_job(row), "finding": finding})
        return results

    @app.get("/api/evaluation/archive")
    def evaluation_archive():
        if not FROZEN_REPORT.is_file() or not REPAIR_EXPERIMENT.is_file():
            raise JobError(404, "未找到归档实验产物。")
        detection = json.loads(FROZEN_REPORT.read_text(encoding="utf-8"))
        repairs = json.loads(REPAIR_EXPERIMENT.read_text(encoding="utf-8"))
        summary = repairs["summary"]
        if "cases" in repairs:
            for mode in summary.values():
                mode["generated"] = 0
            for case in repairs["cases"]:
                if case["repair"] and "candidate_attempt" in case["repair"]["report"]:
                    summary[case["mode"] or "fixed_input"]["generated"] += 1
        return {"detection": _evaluation_summary(detection), "repairs": summary}

    @app.get("/api/evaluation/runs")
    def evaluation_latest():
        row = store.latest_evaluation()
        if row is None:
            return None
        result = dict(row)
        if result["report"]:
            result["report"] = _evaluation_summary(json.loads(result["report"]))
        return result

    @app.post("/api/evaluation/runs", status_code=202)
    def start_evaluation():
        try:
            model.ModelConfig.from_environment()
        except ScanError as error:
            raise JobError(409, str(error)) from error
        identifier = store.queue_evaluation()
        app.state.worker.changed.set()
        return {"id": identifier}

    @app.get("/api/evaluation/report/{source}")
    def evaluation_report(source: Literal["frozen", "development", "repair"]):
        if source == "repair" and REPAIR_EXPERIMENT.is_file():
            return FileResponse(REPAIR_EXPERIMENT, media_type="application/json", headers=_attachment("repair-validation.json"))
        if source == "frozen" and FROZEN_REPORT.is_file():
            return FileResponse(FROZEN_REPORT, media_type="application/json", headers=_attachment("frozen-detection.json"))
        row = store.latest_evaluation() if source == "development" else None
        if row is None or row["report"] is None:
            raise JobError(404, "未找到可下载的对照报告。")
        return Response(row["report"], media_type="application/json", headers=_attachment("development-detection.json"))

    def public_settings(worker: JobWorker):
        default_mode, cwes = store.preferences()
        config, error = _settings_model(worker.model_override)
        yaml = YAML(typ="safe")
        rules = [
            {"id": rule["id"], "cwe_id": rule["metadata"]["cwe_id"], "message": rule["message"]}
            for path in sorted(scanner.RULE_PATH.glob("*.yml"))
            for rule in yaml.load(path.read_text(encoding="utf-8"))["rules"]
        ]
        return {
            "default_mode": default_mode,
            "report_cwes": list(CWE_SEVERITY) if cwes is None else cwes,
            "rules": rules,
            "model": {
                "base_url": str(config.endpoint).removesuffix("/chat/completions") if config else model.DEEPSEEK_BASE_URL,
                "name": config.model if config else "",
                "max_tokens": config.request_parameters().get("max_tokens") if config else None,
                "key_configured": bool(config and config.api_key),
                "source": "session" if worker.model_override else "environment",
                "error": error,
            },
            "scan_timeout": scanner.SCAN_TIMEOUT_SECONDS,
            "model_timeout": model.REQUEST_TIMEOUT_SECONDS,
        }

    @app.get("/api/settings")
    def get_settings():
        worker = app.state.worker
        with worker.settings_lock:
            return public_settings(worker)

    @app.put("/api/settings")
    def update_settings(body: SettingsRequest):
        cwes = set(body.report_cwes)
        if not cwes or not cwes <= CWE_SEVERITY.keys():
            raise JobError(400, "请选择至少一个已支持的 CWE。")
        if body.reset_model and body.model_override:
            raise JobError(400, "恢复与更新模型配置不能同时提交。")
        worker = app.state.worker
        with worker.settings_lock:
            override = worker.model_override
            if body.model_override:
                previous, _ = _settings_model(override)
                override = _model_override(body.model_override, previous)
            elif body.reset_model:
                override = None
            store.save_preferences(body.default_mode, [cwe for cwe in CWE_SEVERITY if cwe in cwes])
            worker.model_override = override
            return public_settings(worker)

    @app.post("/api/tasks", status_code=202)
    def create_task(body: ScanRequest):
        if body.sample_id not in app.state.worker.samples:
            raise JobError(404, "实例样本不存在。")
        row = store.create_scan(body.sample_id, body.mode)
        app.state.worker.changed.set()
        return _public_job(row)

    @app.post(
        "/api/tasks/upload",
        status_code=202,
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["file"],
                            "properties": {
                                "file": {"type": "string", "format": "binary"},
                                "mode": {"type": "string", "enum": list(MODES), "default": "sast"},
                            },
                        }
                    }
                },
            }
        },
    )
    async def upload_task(request: Request):
        media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if media_type != "multipart/form-data":
            raise JobError(415, "请使用 multipart/form-data 上传文件。")

        async def limited_stream():
            size = 0
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES + 64 * 1024:
                    raise JobError(413, "上传文件不能超过 10 MiB。")
                yield chunk

        try:
            form = await MultiPartParser(
                request.headers, limited_stream(), max_files=1, max_fields=1
            ).parse()
        except MultiPartException as error:
            raise JobError(400, "请在 file 字段上传一个文件。") from error
        try:
            if set(form) - {"file", "mode"}:
                raise JobError(400, "上传仅接受 file 和 mode 字段。")
            mode = form.get("mode", "sast")
            if mode not in MODES:
                raise JobError(400, "扫描模式必须为 sast、llm 或 hybrid。")
            file = form.get("file")
            if not isinstance(file, UploadFile) or not file.filename:
                raise JobError(400, "请在 file 字段上传一个文件。")
            try:
                filename = upload_filename(file.filename)
            except ScanError as error:
                raise JobError(400, str(error)) from error
            is_source = filename.endswith(".py")
            limit = MAX_SOURCE_BYTES if is_source else MAX_UPLOAD_BYTES
            if file.size is not None and file.size > limit:
                message = (
                    "单个 Python 文件不能超过 1 MB。" if is_source else "上传文件不能超过 10 MiB。"
                )
                raise JobError(413, message)
            payload = await file.read()
            if not payload:
                raise JobError(400, "上传文件为空。")
        finally:
            await form.close()

        row = await asyncio.to_thread(store.create_upload, filename, payload, mode)
        app.state.worker.changed.set()
        return _public_job(row)

    @app.get("/api/tasks/{task_id}")
    def get_task(task_id: str):
        row, repairs = store.scan_detail(task_id)
        report = _scan_report(row)
        sample = app.state.worker.samples.get(row["sample_id"])
        findings = [
            {
                **finding,
                "id": index,
                "repairable": supports_repair(sample, finding["cwe_id"]),
            }
            for index, finding in enumerate(report["findings"] if report else [], start=1)
        ]
        return {
            **_public_job(row),
            "findings": findings,
            "repairs": [_public_job(item) for item in repairs],
            "metadata": json.loads(row["metadata"]) if row["metadata"] else None,
            "scanned_files": report["scanned_files"] if report else [],
        }

    @app.get("/api/tasks/{task_id}/findings/{finding_id}/context")
    def finding_context(task_id: str, finding_id: int):
        row = store.get(task_id)
        report = json.loads(row["report"]) if row["report"] else None
        findings = report["findings"] if report else []
        if not 1 <= finding_id <= len(findings):
            raise JobError(404, "扫描报告中没有这条告警。")
        sample = app.state.worker.samples.get(row["sample_id"])
        if sample is None or row["upload_name"] is not None or row["snapshot"] is None:
            return None
        try:
            root, targets = scanner.prepare_project(sample.directory)
            registered, sources = model.approved_snapshot(root, targets)
        except ScanError:
            return None
        if registered.file_sha256 != json.loads(row["snapshot"]):
            return None
        finding = findings[finding_id - 1]
        source = model.redact_sources(sources).get(finding["path"])
        if source is None:
            return None
        lines = source.splitlines()
        if not 1 <= finding["start_line"] <= finding["end_line"] <= len(lines):
            return None
        start = max(1, finding["start_line"] - 3)
        end = min(len(lines), finding["end_line"] + 3, start + 10)
        return {"start_line": start, "lines": lines[start - 1 : end]}

    @app.get("/api/tasks/{task_id}/report")
    def download_scan_report(task_id: str):
        row = store.get(task_id)
        _terminal(row)
        data = _scan_report(row) or {"schema_version": 1}
        data.update(task=_public_job(row))
        data["snapshot_sha256"] = json.loads(row["snapshot"]) if row["snapshot"] else None
        data["metadata"] = json.loads(row["metadata"]) if row["metadata"] else None
        return JSONResponse(data, headers=_attachment("scan.json"))

    @app.post("/api/tasks/{task_id}/repairs", status_code=202)
    def request_repair(task_id: str, body: RepairRequest):
        row = store.create_repair(task_id, body.finding_id, app.state.worker.samples)
        app.state.worker.changed.set()
        return _public_job(row)

    @app.get("/api/repairs/{repair_id}")
    def get_repair(repair_id: str):
        row = store.get(repair_id, repair=True)
        return {
            **_public_job(row),
            "report": json.loads(row["report"]) if row["report"] else None,
            "patch": row["patch"],
        }

    @app.put("/api/repairs/{repair_id}/review")
    def save_review(repair_id: str, body: ReviewRequest):
        return _public_job(store.review(repair_id, body.decision))

    @app.get("/api/repairs/{repair_id}/report")
    def download_repair_report(repair_id: str):
        row = store.get(repair_id, repair=True)
        _terminal(row)
        data = json.loads(row["report"]) if row["report"] else {"schema_version": 1}
        data["task"] = _public_job(row)
        return JSONResponse(data, headers=_attachment("repair.json"))

    @app.get("/api/repairs/{repair_id}/patch")
    def download_patch(repair_id: str):
        row = store.get(repair_id, repair=True)
        if row["status"] != "succeeded" or row["review"] != "approved" or row["patch"] is None:
            raise JobError(409, "批准已通过验证的补丁后才能下载。")
        return Response(
            row["patch"], media_type="text/plain", headers=_attachment("candidate.patch")
        )

    @app.get("/", include_in_schema=False)
    def index():
        index_file = FRONTEND / "index.html"
        if index_file.is_file():
            return FileResponse(index_file, headers={"Cache-Control": "no-cache"})
        return PlainTextResponse(
            "请先运行 npm --prefix frontend ci 和 npm --prefix frontend run build。",
            status_code=503,
        )

    if (FRONTEND / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=FRONTEND / "assets"), name="assets")
    return app


app = create_app()
