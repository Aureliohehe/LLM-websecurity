import hashlib
import json
import subprocess
import sys
import httpx
import pytest

from llm_web.__main__ import main
from llm_web.repair import repair, supports_repair
from llm_web.samples import FIXTURE_ROOT, development_samples
from llm_web.verification import STAGES, Verification, verify_in_docker

SAMPLES = [
    sample for sample in development_samples() if sample.location and supports_repair(sample, sample.cwe_id)
]
POSITIVE = FIXTURE_ROOT / "hardcoded-credential" / "positive"


@pytest.fixture(autouse=True)
def model_environment(monkeypatch):
    monkeypatch.setenv("LLM_WEB_API_BASE", "https://model.example.test/v1")
    monkeypatch.setenv("LLM_WEB_MODEL", "test-model")
    monkeypatch.setenv("LLM_WEB_API_KEY", "test-key")


def _scan_report(sample, tmp_path, **overrides):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps({
        "schema_version": 1, "scanned_files": list(sample.file_sha256),
        "findings": [{**sample.location, "cwe_id": sample.cwe_id, "source": "semgrep", **overrides}],
    }), encoding="utf-8")
    return path


def _response(source, path="app.py"):
    return httpx.Response(200, json={
        "choices": [{"message": {"content": json.dumps({"path": path, "source": source})}}],
        "usage": {"total_tokens": 20},
    })


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda sample: sample.sample_id)
def test_candidate_patch_applies_to_original_snapshot(sample, tmp_path):
    report = _scan_report(sample, tmp_path)
    original = sample.directory / "app.py"
    safe = sample.directory.parent / "negative" / "app.py"

    def respond(request):
        context = json.loads(json.loads(request.content)["messages"][1]["content"])
        assert context["finding"]["cwe_id"] == sample.cwe_id
        assert "course-fixture-placeholder" not in context["files"]["app.py"]
        return _response(safe.read_text())

    def validate(snapshot, patch, finding):
        assert snapshot["app.py"] == original.read_text()
        copy = tmp_path / "app.py"
        copy.write_text(snapshot["app.py"])
        subprocess.run(["git", "apply", "-"], cwd=tmp_path, input=patch, text=True, check=True)
        assert copy.read_text() == safe.read_text()
        return Verification("passed", "protection")

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        result = repair(sample.directory, report, 0, client=client, validate=validate)
    assert result.report["status"] == "pending_review"
    assert result.report["candidate_attempt"] == 1
    assert result.report["attempts"][0]["tokens"] == {"total_tokens": 20}
    assert hashlib.sha256(original.read_bytes()).hexdigest() == sample.file_sha256["app.py"]


def test_retry_keeps_original_snapshot_and_records_failure(tmp_path):
    sample = next(sample for sample in SAMPLES if sample.directory == POSITIVE)
    original = (sample.directory / "app.py").read_text()
    safe_source = (sample.directory.parent / "negative" / "app.py").read_text()
    contexts = []

    def respond(request):
        contexts.append(json.loads(json.loads(request.content)["messages"][1]["content"]))
        return _response(safe_source)

    def validate(snapshot, patch, finding):
        assert snapshot["app.py"] == original
        if len(contexts) == 1:
            return Verification("failed", "syntax", "语法检查失败。", retryable=True)
        return Verification("passed", "protection")

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        result = repair(sample.directory, _scan_report(sample, tmp_path), 0, client=client, validate=validate)
    assert contexts[0]["files"] == contexts[1]["files"]
    assert contexts[1]["feedback"]["stage"] == "syntax"
    assert [attempt["status"] for attempt in result.report["attempts"]] == ["failed", "passed"]


@pytest.mark.parametrize(
    ("stage", "expected_feedback"),
    [
        ("behavior", 'A valid name must return the file under "reports"'),
        ("protection", "exists outside that directory"),
    ],
)
def test_path_traversal_repair_describes_the_failed_check(tmp_path, stage, expected_feedback):
    sample = next(sample for sample in SAMPLES if sample.cwe_id == "CWE-22")
    safe_source = (sample.directory.parent / "negative" / "app.py").read_text()
    contexts = []

    def respond(request):
        contexts.append(json.loads(json.loads(request.content)["messages"][1]["content"]))
        return _response(safe_source)

    def validate(snapshot, patch, finding):
        if len(contexts) == 1:
            return Verification("failed", stage, "check failed", retryable=True)
        return Verification("passed", "protection")

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        result = repair(sample.directory, _scan_report(sample, tmp_path), 0, client=client, validate=validate)

    first, second = contexts
    assert 'send_from_directory("reports", request.args.get("name", ""))' in first["protection_requirement"]
    assert "feedback" not in first
    assert second["files"] == first["files"]
    assert second["feedback"]["stage"] == stage
    assert expected_feedback in second["feedback"]["message"]
    assert result.report["status"] == "pending_review"


@pytest.mark.parametrize("second_response_valid", [True, False])
def test_retries_invalid_model_json_once(tmp_path, second_response_valid):
    sample = next(sample for sample in SAMPLES if sample.directory == POSITIVE)
    safe_source = (sample.directory.parent / "negative" / "app.py").read_text()
    contexts = []
    validated = []

    def respond(request):
        contexts.append(json.loads(json.loads(request.content)["messages"][1]["content"]))
        if len(contexts) == 2 and second_response_valid:
            return _response(safe_source)
        return httpx.Response(200, json={"choices": [{"message": {"content": "invalid JSON"}}]})

    def validate(snapshot, patch, finding):
        validated.append(patch)
        return Verification("passed", "protection")

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        result = repair(sample.directory, _scan_report(sample, tmp_path), 0, client=client, validate=validate)

    assert len(contexts) == 2
    assert "feedback" not in contexts[0]
    assert contexts[0]["files"] == contexts[1]["files"]
    assert contexts[1]["feedback"]["stage"] == "model"
    first, second = result.report["attempts"]
    assert (first["stage"], first["status"]) == ("model", "failed")
    assert first["error"] == "模型返回了无效的 JSON。"
    if second_response_valid:
        assert result.report["status"] == "pending_review"
        assert result.report["candidate_attempt"] == 2
        assert second["status"] == "passed"
        assert result.patch and validated == [result.patch]
    else:
        assert (result.report["stage"], result.report["status"]) == ("model", "failed")
        assert (second["stage"], second["status"]) == ("model", "failed")
        assert result.patch is None
        assert validated == []


@pytest.mark.parametrize("status_code", [401, 403])
def test_does_not_retry_model_authentication_failure(tmp_path, status_code):
    sample = next(sample for sample in SAMPLES if sample.directory == POSITIVE)

    def reject_validation(*args):
        pytest.fail("Authentication failures must not reach validation")

    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(status_code))) as client:
        result = repair(sample.directory, _scan_report(sample, tmp_path), 0, client=client, validate=reject_validation)

    assert result.patch is None
    assert (result.report["stage"], result.report["status"]) == ("model", "failed")
    attempt, = result.report["attempts"]
    assert attempt["error"] == f"模型认证失败，HTTP {status_code}。"


def test_rejects_invalid_path_before_docker_and_limits_retries(tmp_path):
    sample = next(sample for sample in SAMPLES if sample.directory == POSITIVE)

    def reject(*args):
        pytest.fail("Invalid candidates must not reach validation")

    with httpx.Client(transport=httpx.MockTransport(lambda _: _response("unrelated\n", "other.py"))) as client:
        result = repair(sample.directory, _scan_report(sample, tmp_path), 0, client=client, validate=reject)
    assert result.patch is None
    assert [attempt["stage"] for attempt in result.report["attempts"]] == ["candidate", "candidate"]


def test_out_of_range_finding_never_reaches_model(tmp_path):
    sample = next(sample for sample in SAMPLES if sample.directory == POSITIVE)
    report = _scan_report(sample, tmp_path, end_line=999)

    def reject(request):
        pytest.fail("Invalid findings must not reach the model")

    with httpx.Client(transport=httpx.MockTransport(reject)) as client:
        result = repair(sample.directory, report, 0, client=client)
    assert result.report["stage"] == "input"
    assert result.report["attempts"] == []


def test_detection_only_sample_cannot_request_cli_repair(tmp_path):
    sample = next(sample for sample in development_samples() if sample.sample_id == "command-injection-positive")

    def reject(request):
        pytest.fail("Samples without validation cases must not reach the repair model.")

    with httpx.Client(transport=httpx.MockTransport(reject)) as client:
        result = repair(sample.directory, _scan_report(sample, tmp_path), 0, client=client)
    assert result.report["stage"] == "input"
    assert result.report["attempts"] == []


def test_cli_preserves_artifacts_when_docker_unavailable(tmp_path, monkeypatch, capsys):
    sample = next(sample for sample in SAMPLES if sample.directory == POSITIVE)
    output = tmp_path / "output"
    safe_source = (sample.directory.parent / "negative" / "app.py").read_text()
    from llm_web import __main__
    from llm_web import verification

    client = httpx.Client(transport=httpx.MockTransport(lambda _: _response(safe_source)))
    monkeypatch.setattr(__main__.httpx, "Client", lambda: client)
    monkeypatch.setattr(verification, "_docker", lambda: None)
    monkeypatch.setattr(sys, "argv", [
        "llm_web", "repair", str(sample.directory), "--report", str(_scan_report(sample, tmp_path)),
        "--output-dir", str(output),
    ])
    assert main() == 1
    result = json.loads(capsys.readouterr().out)
    assert result == json.loads((output / "repair.json").read_text())
    assert result["stage"] == "infrastructure"
    assert len(result["attempts"]) == 1
    assert (output / "candidate.patch").is_file()


def test_docker_timeout_records_running_step_and_cleans_up(monkeypatch):
    from llm_web import verification

    commands = []

    def run(command, **kwargs):
        commands.append(command)
        if command[1] == "run":
            assert "--network=none" in command and "--read-only" in command
            raise subprocess.TimeoutExpired(command, 1, output=b'{"stage":"apply","status":"running"}\n')
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(verification, "_docker", lambda: "docker")
    monkeypatch.setattr(verification.subprocess, "run", run)
    result = verify_in_docker({"app.py": "pass\n"}, "patch", {})
    assert result.status == "timeout" and result.stage == "apply"
    assert list(result.checks) == list(STAGES)
    assert result.checks["apply"]["status"] == "timeout"
    assert commands[1] == ["docker", "rm", "--force", commands[0][commands[0].index("--name") + 1]]
