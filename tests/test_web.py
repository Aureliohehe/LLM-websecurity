import json
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from threading import Event
from time import monotonic, sleep
from zipfile import ZIP_DEFLATED, ZipFile

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_web.jobs import JobStore
from llm_web.samples import FIXTURE_ROOT
from llm_web.verification import STAGES, Verification
from llm_web.web import create_app

POSITIVE = "hardcoded-credential-positive"
NEGATIVE = "hardcoded-credential-negative"


@pytest.fixture
def model_transport(monkeypatch):
    monkeypatch.setenv("LLM_WEB_API_BASE", "https://model.example.test/v1")
    monkeypatch.setenv("LLM_WEB_MODEL", "test-model")
    monkeypatch.setenv("LLM_WEB_API_KEY", "test-model-key")

    def respond(request):
        context = json.loads(json.loads(request.content)["messages"][1]["content"])
        assert "course-fixture-placeholder" not in context["files"]["app.py"]
        if "finding" in context:
            path = FIXTURE_ROOT / "hardcoded-credential" / "negative" / "app.py"
            body = {"path": "app.py", "source": path.read_text(encoding="utf-8")}
        else:
            body = {
                "findings": [
                    {"cwe_id": "CWE-798", "path": "app.py", "start_line": 4, "end_line": 4}
                ]
                if "REDACTED" in context["files"]["app.py"]
                else []
            }
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(body)}}]})

    return httpx.MockTransport(respond)


def _wait(client: TestClient, url: str) -> dict:
    deadline = monotonic() + 15
    while monotonic() < deadline:
        response = client.get(url)
        assert response.status_code == 200
        data = response.json()
        if data["status"] in ("succeeded", "failed"):
            return data
        sleep(0.02)
    pytest.fail(f"Task did not finish: {url}")


def _scan(client: TestClient, sample_id: str = POSITIVE, mode: str = "sast") -> dict:
    response = client.post("/api/tasks", json={"sample_id": sample_id, "mode": mode})
    assert response.status_code == 202 and response.json()["status"] == "queued"
    return _wait(client, f"/api/tasks/{response.json()['id']}")


def _repair(client: TestClient, scan: dict):
    return client.post(
        f"/api/tasks/{scan['id']}/repairs", json={"finding_id": scan["findings"][0]["id"]}
    )


def _zip(files: dict[str, bytes]) -> bytes:
    buffer = BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


@pytest.mark.parametrize("archive", [False, True])
def test_upload_scans_files_and_preserves_report(tmp_path, archive):
    database = tmp_path / "jobs.sqlite3"
    source = (FIXTURE_ROOT / "hardcoded-credential" / "positive" / "app.py").read_bytes()
    if archive:
        filename, path = "项目.zip", "project/app.py"
        payload = _zip({path: source, "README.md": b"project", "project/venv/demo.py": source})
    else:
        filename, path, payload = "app.py", "app.py", source

    def unexpected_model_request(request):
        pytest.fail("Uploaded files must stay local")

    app = create_app(database, transport=httpx.MockTransport(unexpected_model_request))
    with TestClient(app, base_url="http://localhost") as client:
        response = client.post("/api/tasks/upload", files={"file": (filename, payload)})
        assert response.status_code == 202
        created = response.json()
        assert created["upload_name"] == filename and created["mode"] == "sast"
        url = f"/api/tasks/{created['id']}"
        scan = _wait(client, url)
        assert scan["status"] == "succeeded", scan["error"]
        assert scan["scanned_files"] == [path]
        (finding,) = scan["findings"]
        assert finding["path"] == path and not finding["repairable"]
        assert client.get(f"{url}/findings/{finding['id']}/context").json() is None
        assert _repair(client, scan).status_code == 409
        assert client.get("/api/tasks").json()[0]["upload_name"] == filename

    with TestClient(create_app(database), base_url="http://localhost") as client:
        report = client.get(f"{url}/report").json()
        assert report["task"]["upload_name"] == filename
        assert report["snapshot_sha256"] == {path: sha256(source).hexdigest()}
    with JobStore(database).connect() as connection:
        assert connection.execute("SELECT payload FROM uploads").fetchone()["payload"] is None


@pytest.mark.parametrize(("mode", "archive"), [("llm", False), ("hybrid", True)])
def test_upload_model_modes(tmp_path, monkeypatch, mode, archive):
    monkeypatch.setenv("LLM_WEB_API_BASE", "https://model.example.test/v1")
    monkeypatch.setenv("LLM_WEB_MODEL", "test-model")
    monkeypatch.setenv("LLM_WEB_API_KEY", "test-model-key")
    source = (FIXTURE_ROOT / "hardcoded-credential" / "positive" / "app.py").read_bytes()
    filename, path = ("project.zip", "src/app.py") if archive else ("app.py", "app.py")
    payload = _zip({path: source, "README.md": b"project"}) if archive else source
    requests = []

    def respond(request):
        context = json.loads(json.loads(request.content)["messages"][1]["content"])
        requests.append(context)
        body = {
            "findings": [{"cwe_id": "CWE-798", "path": path, "start_line": 4, "end_line": 4}]
        }
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(body)}}]})

    app = create_app(tmp_path / "jobs.sqlite3", transport=httpx.MockTransport(respond))
    with TestClient(app, base_url="http://localhost") as client:
        response = client.post(
            "/api/tasks/upload", data={"mode": mode}, files={"file": (filename, payload)}
        )
        assert response.status_code == 202
        assert response.json()["mode"] == mode
        url = f"/api/tasks/{response.json()['id']}"
        scan = _wait(client, url)
        assert scan["status"] == "succeeded", scan["error"]
        assert scan["mode"] == mode and scan["scanned_files"] == [path]
        (finding,) = scan["findings"]
        expected = ["llm"] if mode == "llm" else ["semgrep", "llm"]
        assert finding.get("sources", [finding["source"]]) == expected
        assert _repair(client, scan).status_code == 409
        assert client.get(f"{url}/report").json()["task"]["mode"] == mode

    (context,) = requests
    assert context["files"] == {path: source.decode().replace("course-fixture-placeholder", "REDACTED")}
    assert ("static_findings" in context) == (mode == "hybrid")


def test_upload_rejects_invalid_scan_mode(tmp_path):
    with TestClient(create_app(tmp_path / "jobs.sqlite3"), base_url="http://localhost") as client:
        response = client.post(
            "/api/tasks/upload", data={"mode": "unknown"}, files={"file": ("app.py", b"pass")}
        )
        assert response.status_code == 400
        assert client.get("/api/tasks").json() == []


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b"invalid zip", "ZIP 文件损坏"),
        (_zip({"README.md": b"docs"}), "没有可扫描的 Python 文件"),
        (_zip({"../app.py": b"pass"}), "无效路径"),
        (_zip({"app.py": b" " * 1_000_001}), "不能超过 1 MB"),
    ],
)
def test_upload_reports_invalid_zip(tmp_path, payload, message):
    with TestClient(create_app(tmp_path / "jobs.sqlite3"), base_url="http://localhost") as client:
        response = client.post("/api/tasks/upload", files={"file": ("project.zip", payload)})
        assert response.status_code == 202
        scan = _wait(client, f"/api/tasks/{response.json()['id']}")
        assert scan["status"] == "failed" and message in scan["error"]


@pytest.mark.parametrize(
    ("filename", "payload", "status"),
    [
        ("app.js", b"const x = 1", 400),
        ("app.py", b"", 400),
        ("app.py", b" " * 1_000_001, 413),
        ("project.zip", b" " * (11 * 1024 * 1024), 413),
    ],
)
def test_upload_rejects_unsupported_files_and_sizes(tmp_path, filename, payload, status):
    with TestClient(create_app(tmp_path / "jobs.sqlite3"), base_url="http://localhost") as client:
        assert client.post("/api/tasks/upload", files={"file": (filename, payload)}).status_code == status
        assert client.get("/api/tasks").json() == []


@pytest.mark.parametrize("mode", ["sast", "llm", "hybrid"])
def test_scan_modes_and_traceable_report(tmp_path, model_transport, mode):
    with TestClient(
        create_app(tmp_path / "jobs.sqlite3", transport=model_transport),
        base_url="http://localhost",
    ) as client:
        response = client.get("/api/samples")
        assert len(response.json()) == 12
        assert set(response.json()[0]) == {"id", "cwe_id"}
        scan = _scan(client, mode=mode)
        assert scan["status"] == "succeeded"
        (finding,) = scan["findings"]
        assert finding["id"] == 1 and finding["repairable"]
        assert finding["severity"] == "medium"
        expected = {"sast": ["semgrep"], "llm": ["llm"], "hybrid": ["semgrep", "llm"]}
        assert finding.get("sources", [finding["source"]]) == expected[mode]
        download = client.get(f"/api/tasks/{scan['id']}/report")
        assert download.headers["content-disposition"] == 'attachment; filename="scan.json"'
        assert download.json()["task"]["mode"] == mode
        assert len(download.json()["snapshot_sha256"]["app.py"]) == 64
        assert download.json()["findings"][0].get("evidence") == finding.get("evidence")
        context_url = f"/api/tasks/{scan['id']}/findings/{finding['id']}/context"
        context = client.get(context_url).json()
        assert context["lines"][finding["start_line"] - context["start_line"]] == 'api_token = "REDACTED"'
        assert client.get(f"/api/tasks/{scan['id']}/findings/999/context").status_code == 404
        with JobStore(tmp_path / "jobs.sqlite3").connect() as connection:
            connection.execute("UPDATE jobs SET snapshot = '{}' WHERE id = ?", (scan["id"],))
        assert client.get(context_url).json() is None
        assert client.get("/api/tasks").json()[0]["finding_count"] == 1


@pytest.mark.parametrize(
    ("sample_id", "cwe", "reason", "severity"),
    [
        ("command-injection-positive", "CWE-78", "untrusted_shell_command", "critical"),
        ("cross-site-scripting-positive", "CWE-79", "unescaped_trusted_html", "medium"),
        ("unsafe-deserialization-positive", "CWE-502", "untrusted_pickle_input", "critical"),
    ],
)
def test_new_cwes_expose_hybrid_evidence_but_have_no_repair_case(tmp_path, monkeypatch, sample_id, cwe, reason, severity):
    monkeypatch.setenv("LLM_WEB_API_BASE", "https://model.example.test/v1")
    monkeypatch.setenv("LLM_WEB_MODEL", "test-model")
    monkeypatch.setenv("LLM_WEB_API_KEY", "test-model-key")

    def respond(request):
        context = json.loads(json.loads(request.content)["messages"][1]["content"])
        (static,) = context["static_findings"]
        assert static["cwe_id"] == cwe
        item = {"cwe_id": cwe, "path": "app.py", "start_line": 9, "end_line": 9, "reason": reason}
        content = json.dumps({"findings": [item]})
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    app = create_app(tmp_path / "jobs.sqlite3", transport=httpx.MockTransport(respond))
    with TestClient(app, base_url="http://localhost") as client:
        scan = _scan(client, sample_id, "hybrid")
        assert scan["status"] == "succeeded", scan["error"]
        (finding,) = scan["findings"]
        assert finding["severity"] == severity and not finding["repairable"]
        static, model = finding["evidence"]
        assert static["source"] == "semgrep" and model["reason_code"] == reason
        assert _repair(client, scan).status_code == 409
        report = client.get(f"/api/tasks/{scan['id']}/report").json()
        assert report["findings"][0]["evidence"] == finding["evidence"]


def test_legacy_reports_get_cwe_severity_and_task_uses_highest_known_rating(tmp_path):
    database = tmp_path / "jobs.sqlite3"
    store = JobStore(database)
    store.initialize()
    task = store.create_scan(POSITIVE, "hybrid")
    assert store.claim()["id"] == task["id"]
    cwes = ["CWE-798", "CWE-89", "CWE-22", "CWE-9999", "CWE-798"]
    store.finish(
        task["id"],
        "succeeded",
        report={
            "schema_version": 1,
            "scanned_files": ["app.py"],
            "findings": [{"cwe_id": cwe} for cwe in cwes],
        },
    )
    empty = store.create_scan(NEGATIVE, "sast")
    assert store.claim()["id"] == empty["id"]
    store.finish(
        empty["id"], "succeeded", report={"schema_version": 1, "scanned_files": [], "findings": []}
    )

    with TestClient(create_app(database), base_url="http://localhost") as client:
        no_findings, mixed = client.get("/api/tasks").json()
        assert (no_findings["finding_count"], no_findings["severity"]) == (0, None)
        assert (mixed["finding_count"], mixed["severity"]) == (len(cwes), "critical")
        url = f"/api/tasks/{task['id']}"
        for path in (url, f"{url}/report"):
            findings = client.get(path).json()["findings"]
            assert [finding["severity"] for finding in findings] == [
                "medium", "critical", "high", None, "medium"
            ]


def test_workbench_catalogs_settings_and_approved_download(tmp_path, model_transport):
    database = tmp_path / "workbench.sqlite3"
    requests = []

    def respond(request):
        requests.append(request)
        return model_transport.handle_request(request)

    def validate(_sources, _patch, _finding):
        return Verification("passed", "protection", checks={stage: {"status": "passed"} for stage in STAGES})

    with TestClient(create_app(database, transport=httpx.MockTransport(respond), validate=validate),
                    base_url="http://localhost") as client:
        preview = client.get("/api/workbench-preview").json()
        assert preview["finding"]["cwe_id"] == "CWE-798"
        assert "course-fixture-placeholder" not in json.dumps(preview)
        archive = client.get("/api/evaluation/archive").json()
        assert archive["detection"]["summary"]["hybrid"]["total"] == 36
        assert client.get("/api/evaluation/report/frozen").json()["split"] == "evaluation"
        assert archive["repairs"]["sast"]["started_repair"] == 3
        assert archive["repairs"]["sast"]["generated"] == 2
        repair_report = client.get("/api/evaluation/report/repair")
        assert repair_report.json()["summary"]["sast"]["validated"] == 2
        assert "repair-validation.json" in repair_report.headers["content-disposition"]
        settings = client.get("/api/settings").json()
        assert len(settings["rules"]) == 6

        saved = client.put("/api/settings", json={
            "default_mode": "sast", "report_cwes": ["CWE-798"],
            "model_override": {
                "base_url": "https://local-profile.example.test/v1", "model": "session-model",
                "api_key": "session-only-placeholder", "max_tokens": 1024,
            },
        })
        assert saved.status_code == 200 and "session-only-placeholder" not in saved.text
        assert saved.json()["model"]["key_configured"]
        assert client.put("/api/settings", json={
            "default_mode": "sast", "report_cwes": ["CWE-798"],
            "model_override": {"base_url": "https://different.example.test", "model": "other"},
        }).status_code == 400
        scan = _scan(client, mode="llm")
        (finding,) = client.get("/api/findings").json()
        assert finding["task_id"] == scan["id"] and finding["id"] == 1 and finding["latest_repair"] is None
        assert scan["metadata"]["report_cwes"] == ["CWE-798"]
        repair_id = _repair(client, scan).json()["id"]
        _wait(client, f"/api/repairs/{repair_id}")
        (candidate,) = client.get("/api/repairs").json()
        assert candidate["id"] == repair_id and candidate["finding"]["cwe_id"] == "CWE-798"
        assert client.get(f"/api/repairs/{repair_id}/patch").status_code == 409
        assert client.put(f"/api/repairs/{repair_id}/review", json={"decision": "approved"}).status_code == 200
        assert client.get("/api/findings").json()[0]["latest_repair"]["review"] == "approved"
        assert client.get(f"/api/repairs/{repair_id}/patch").status_code == 200

        scope = client.put("/api/settings", json={"default_mode": "sast", "report_cwes": ["CWE-22"]})
        assert scope.status_code == 200
        filtered = _scan(client, mode="llm")
        assert filtered["status"] == "succeeded" and filtered["findings"] == []
        assert len(client.get("/api/findings").json()) == 1
    assert all(request.url.host == "local-profile.example.test" for request in requests)
    assert all(json.loads(request.content)["max_tokens"] == 1024 for request in requests)

    with TestClient(create_app(database), base_url="http://localhost") as client:
        settings = client.get("/api/settings").json()
        assert settings["default_mode"] == "sast" and settings["report_cwes"] == ["CWE-22"]
        assert settings["model"]["source"] == "environment"


def test_development_evaluation_is_queued_once_and_persists(tmp_path, model_transport, monkeypatch):
    started, release = Event(), Event()
    database = tmp_path / "evaluation.sqlite3"

    def evaluate(*, client):
        started.set()
        assert release.wait(5)
        return {"split": "development", "summary": {}}

    monkeypatch.setattr("llm_web.jobs.evaluate", evaluate)
    with TestClient(create_app(database, transport=model_transport), base_url="http://localhost") as client:
        assert client.get("/api/evaluation/runs").json() is None
        response = client.post("/api/evaluation/runs", json={})
        assert response.status_code == 202
        try:
            assert started.wait(5)
            assert client.post("/api/evaluation/runs", json={}).status_code == 409
        finally:
            release.set()
        run = _wait(client, "/api/evaluation/runs")
        assert run["status"] == "succeeded" and run["id"] == response.json()["id"]
    with TestClient(create_app(database), base_url="http://localhost") as client:
        assert client.get("/api/evaluation/report/development").json()["split"] == "development"


def test_repair_deduplicates_and_review_gates_exact_patch_download(tmp_path, model_transport):
    verifying, release = Event(), Event()

    def validate(snapshot, patch, finding):
        verifying.set()
        assert release.wait(10)
        return Verification(
            "passed", "protection", checks={stage: {"status": "passed"} for stage in STAGES}
        )

    database = tmp_path / "jobs.sqlite3"
    with TestClient(
        create_app(database, transport=model_transport, validate=validate),
        base_url="http://localhost",
    ) as client:
        scan = _scan(client, mode="llm")
        response = _repair(client, scan)
        assert response.status_code == 202
        url = f"/api/repairs/{response.json()['id']}"
        try:
            assert verifying.wait(10)
            assert _repair(client, scan).json()["id"] == response.json()["id"]
            assert client.get(f"{url}/report").status_code == 409
        finally:
            release.set()
        completed = _wait(client, url)
        assert completed["status"] == "succeeded"
        assert client.get(f"{url}/patch").status_code == 409
        assert client.get("/api/tasks").json()[0]["pending_reviews"] == 1
        assert (
            client.put(f"{url}/review", json={"decision": "approved"}).json()["review"]
            == "approved"
        )
        assert client.put(f"{url}/review", json={"decision": "approved"}).status_code == 200
        assert client.put(f"{url}/review", json={"decision": "rejected"}).status_code == 409
        assert client.get(f"{url}/patch").text == completed["patch"]
        assert client.get(f"{url}/report").json()["task"]["review"] == "approved"

    with TestClient(create_app(database), base_url="http://localhost") as client:
        assert client.get(f"{url}/patch").text == completed["patch"]
        assert client.get(f"/api/tasks/{scan['id']}").json()["repairs"][0]["review"] == "approved"


def test_failed_repair_can_be_resubmitted_and_rejected_patch_stays_locked(
    tmp_path, model_transport
):
    results = iter(
        [
            Verification(
                "failed", "behavior", "业务回归失败。", {"behavior": {"status": "failed"}}
            ),
            Verification("passed", "protection"),
        ]
    )
    app = create_app(
        tmp_path / "jobs.sqlite3", transport=model_transport, validate=lambda *_: next(results)
    )
    with TestClient(app, base_url="http://localhost") as client:
        scan = _scan(client, mode="llm")
        first_url = f"/api/repairs/{_repair(client, scan).json()['id']}"
        failed = _wait(client, first_url)
        assert failed["error"] == "业务回归失败。" and failed["stage"] == "behavior"
        assert (
            client.get(f"{first_url}/report").json()["attempts"][0]["checks"]["behavior"]["status"]
            == "failed"
        )
        assert client.put(f"{first_url}/review", json={"decision": "approved"}).status_code == 409
        second_url = f"/api/repairs/{_repair(client, scan).json()['id']}"
        assert second_url != first_url and _wait(client, second_url)["status"] == "succeeded"
        assert (
            client.put(f"{second_url}/review", json={"decision": "rejected"}).json()["review"]
            == "rejected"
        )
        assert client.get(f"{second_url}/patch").status_code == 409


def test_invalid_inputs_same_origin_and_restart_recovery(tmp_path, model_transport):
    database = tmp_path / "jobs.sqlite3"
    store = JobStore(database)
    store.initialize()
    interrupted = store.create_scan(POSITIVE, "llm")["id"]
    assert store.claim()["id"] == interrupted
    queued = store.create_scan(NEGATIVE, "llm")["id"]
    with TestClient(
        create_app(database, transport=model_transport), base_url="http://localhost"
    ) as client:
        assert client.get(f"/api/tasks/{interrupted}").json()["stage"] == "interrupted"
        assert _wait(client, f"/api/tasks/{queued}")["findings"] == []
        assert (
            client.post("/api/tasks", json={"sample_id": "../app", "mode": "sast"}).status_code
            == 404
        )
        assert (
            client.post("/api/tasks", json={"sample_id": POSITIVE, "mode": "other"}).status_code
            == 422
        )
        assert (
            client.post(f"/api/tasks/{queued}/repairs", json={"finding_id": 1}).status_code == 404
        )
        assert (
            client.post(
                "/api/tasks",
                json={"sample_id": POSITIVE, "mode": "sast"},
                headers={"Origin": "https://unrelated.invalid"},
            ).status_code
            == 403
        )
        assert client.get("/api/samples", headers={"Host": "unrelated.invalid"}).status_code == 400
