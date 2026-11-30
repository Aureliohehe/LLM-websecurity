import asyncio
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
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

    @app.post("/api/tasks", status_code=202)
    def create_task(body: ScanRequest):
        if body.sample_id not in app.state.worker.samples:
            raise JobError(404, "课程样本不存在。")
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
