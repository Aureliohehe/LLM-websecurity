import json
import sys
from dataclasses import replace

import httpx
import pytest

from llm_web.__main__ import main
from llm_web.detection import DetectionError, detect, merge_findings
from llm_web.evaluation import evaluate
from llm_web.model import PROMPT_VERSION
from llm_web.samples import FIXTURE_ROOT, development_samples

POSITIVE = FIXTURE_ROOT / "hardcoded-credential" / "positive"
USAGE = {"prompt_tokens": 50, "completion_tokens": 15, "total_tokens": 65}
MODEL_ENVIRONMENT = ("DEEPSEEK_API_KEY", "LLM_WEB_API_BASE", "LLM_WEB_MODEL", "LLM_WEB_API_KEY")


@pytest.fixture
def model_environment(monkeypatch):
    monkeypatch.setenv("LLM_WEB_API_BASE", "https://model.example.test/v1")
    monkeypatch.setenv("LLM_WEB_MODEL", "test-model")
    monkeypatch.setenv("LLM_WEB_API_KEY", "test-placeholder-key")


def _response(findings):
    return httpx.Response(
        200,
        json={
            "choices": [
                {"message": {"content": json.dumps({"findings": findings})}, "finish_reason": "stop"}
            ],
            "usage": USAGE,
        },
    )


def _finding(cwe_id="CWE-798", path="app.py", start_line=4, end_line=4):
    return {"cwe_id": cwe_id, "path": path, "start_line": start_line, "end_line": end_line}


def test_llm_sends_redacted_sources_and_validates_report(model_environment):
    def respond(request):
        assert request.url == "https://model.example.test/v1/chat/completions"
        assert request.headers["Authorization"] == "Bearer test-placeholder-key"
        payload = json.loads(request.content)
        assert payload["model"] == "test-model"
        assert set(payload) == {"model", "messages"}
        context = json.loads(payload["messages"][1]["content"])
        assert set(context) == {"files"}
        source = context["files"]["app.py"]
        assert "course-fixture-placeholder" not in source
        assert '"REDACTED"' in source.splitlines()[3]
        # The same finding may occur twice or carry arbitrary untrusted text.
        finding = {**_finding(), "message": "course-fixture-placeholder", "reason": "untrusted_path"}
        return _response([finding, finding])

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        result = detect(POSITIVE, "llm", client=client)
    (finding,) = result.report["findings"]
    assert finding["source"] == "llm"
    assert finding["rule_id"] == "llm-source-review"
    assert "message" not in finding["evidence"][0]
    assert "course-fixture-placeholder" not in json.dumps(result.report)
    assert result.model_name == "test-model"
    assert result.tokens == USAGE


@pytest.mark.parametrize("mode", ["llm", "hybrid"])
def test_deepseek_uses_official_endpoint_and_json_mode(monkeypatch, mode):
    for key in MODEL_ENVIRONMENT:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-deepseek-key")

    def respond(request):
        assert request.url == "https://api.deepseek.com/chat/completions"
        assert request.headers["Authorization"] == "Bearer test-deepseek-key"
        payload = json.loads(request.content)
        assert payload["model"] == "deepseek-flash"
        assert payload["response_format"] == {"type": "json_object"}
        assert payload["thinking"] == {"type": "disabled"}
        assert "course-fixture-placeholder" not in payload["messages"][1]["content"]
        return _response([_finding()])

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        result = detect(POSITIVE, mode, client=client)
    assert result.model_name == "deepseek-flash"
    assert result.tokens == USAGE


def test_deepseek_key_is_not_used_for_a_custom_endpoint(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "test-deepseek-key")
    monkeypatch.setenv("LLM_WEB_API_BASE", "http://127.0.0.1:8000/v1")
    monkeypatch.setenv("LLM_WEB_MODEL", "custom-model")
    monkeypatch.delenv("LLM_WEB_API_KEY", raising=False)

    def unexpected_request(request):
        pytest.fail("A custom endpoint was called without its own key.")

    with httpx.Client(transport=httpx.MockTransport(unexpected_request)) as client:
        with pytest.raises(DetectionError, match="LLM_WEB_API_KEY"):
            detect(POSITIVE, "llm", client=client)


def test_hybrid_keeps_static_location_and_distinct_findings(model_environment):
    def respond(request):
        context = json.loads(json.loads(request.content)["messages"][1]["content"])
        (static,) = context["static_findings"]
        assert static["start_line"] == static["end_line"] == 4
        return _response([
            {**_finding(start_line=3, end_line=5), "reason": "literal_credential"},
            _finding(start_line=4, end_line=5),
            _finding("CWE-22"),
        ])

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        result = detect(POSITIVE, "hybrid", client=client)
    by_cwe = {finding["cwe_id"]: finding for finding in result.report["findings"]}
    static = by_cwe["CWE-798"]
    assert static["rule_id"] == "python-hardcoded-credential"
    assert static["sources"] == ["semgrep", "llm"]
    assert (static["start_line"], static["end_line"]) == (4, 4)
    assert [(item["source"], item["start_line"], item["end_line"]) for item in static["evidence"]] == [
        ("semgrep", 4, 4), ("llm", 3, 5), ("llm", 4, 5)
    ]
    assert static["evidence"][1]["reason_code"] == "literal_credential"
    assert "字面量" in static["evidence"][1]["message"]
    assert by_cwe["CWE-22"]["source"] == "llm"


def test_merge_disjoint_findings_and_keep_static_only_alerts():
    static = {**_finding(), "source": "semgrep", "rule_id": "a", "message": "static"}
    disjoint = {
        **_finding(start_line=8, end_line=8),
        "source": "llm", "rule_id": "llm-source-review", "message": "model",
    }
    assert merge_findings([static], [disjoint]) == [static, disjoint]


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (lambda: httpx.Response(401, text="secret body"), "认证失败"),
        (lambda: httpx.Response(200, text="invalid JSON"), "无效的 JSON"),
        (lambda: _response([_finding(path="../other.py")]), "无效的 CWE"),
        (lambda: _response([_finding(end_line=999)]), "无效的 CWE"),
        (lambda: _response([_finding(cwe_id="CWE-9999")]), "无效的 CWE"),
    ],
)
def test_model_http_and_report_errors(response, message, model_environment):
    with httpx.Client(transport=httpx.MockTransport(lambda request: response())) as client:
        with pytest.raises(DetectionError, match=message) as failure:
            detect(POSITIVE, "llm", client=client)
    assert failure.value.stage == "llm"
    assert "secret body" not in str(failure.value)


def test_model_timeout_fails_explicitly(model_environment):
    def fail(request):
        raise httpx.ReadTimeout("synthetic timeout", request=request)

    with httpx.Client(transport=httpx.MockTransport(fail)) as client:
        with pytest.raises(DetectionError, match="模型请求超时"):
            detect(POSITIVE, "llm", client=client)


def test_unapproved_or_changed_directory_never_sent(tmp_path, monkeypatch, model_environment):
    changed = tmp_path / "changed"
    changed.mkdir()
    (changed / "app.py").write_text("# Changed course fixture\n", encoding="utf-8")

    def unexpected_request(request):
        pytest.fail("Unapproved source was sent to the model client.")

    with httpx.Client(transport=httpx.MockTransport(unexpected_request)) as client:
        with pytest.raises(DetectionError, match="已登记"):
            detect(changed, "llm", client=client)
        sample = next(item for item in development_samples() if item.directory == POSITIVE)
        monkeypatch.setattr(
            "llm_web.model.development_samples",
            lambda: [replace(sample, directory=changed)],
        )
        with pytest.raises(DetectionError, match="与已审核版本不一致"):
            detect(changed, "llm", client=client)


def test_batch_records_three_modes_and_separates_failures(model_environment):
    def respond(request):
        context = json.loads(json.loads(request.content)["messages"][1]["content"])
        source = context["files"]["app.py"]
        if "send_from_directory" in source and "static_findings" not in context:
            return httpx.Response(429)
        for marker, finding in [
            ('"REDACTED"', _finding()),
            ('cursor.execute(f"', _finding("CWE-89", start_line=10, end_line=10)),
            ("return send_file(", _finding("CWE-22", start_line=11, end_line=11)),
            ("Markup(request.args.get", _finding("CWE-79", start_line=9, end_line=9)),
            ("shell=True", _finding("CWE-78", start_line=9, end_line=9)),
            ("pickle.loads", _finding("CWE-502", start_line=9, end_line=9)),
        ]:
            if marker in source:
                return _response([finding])
        return _response([])

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        report = evaluate(client=client)
    assert len(report["runs"]) == 36
    all_success = {"TP": 6, "FP": 0, "TN": 6, "FN": 0, "failed": 0, "total": 12}
    assert report["summary"]["sast"] == report["summary"]["hybrid"] == all_success
    assert report["summary"]["llm"] == {**all_success, "TN": 5, "failed": 1}
    assert report["metrics"]["sast"]["f1"] == 1
    assert report["metrics"]["sast"]["token_usage"]["total_tokens"] == {"runs": 12, "total": 0}
    assert report["metrics"]["llm"]["scored"] == 11
    assert report["metrics"]["llm"]["planned"] == 12
    assert report["metrics"]["llm"]["coverage"] == pytest.approx(11 / 12)
    assert report["metrics"]["llm"]["token_usage"]["total_tokens"] == {
        "runs": 11, "total": 11 * USAGE["total_tokens"]
    }
    path_traversal = report["by_cwe"]["llm"]["CWE-22"]
    assert (path_traversal["TP"], path_traversal["failed"], path_traversal["total"]) == (1, 1, 2)
    assert path_traversal["false_positive_rate"] is None
    assert len(report["provenance"]["sample_sha256"]) == 12
    assert len(report["provenance"]["dataset_sha256"]) == 64
    common = report["common_success"]
    assert common["planned_samples"] == 12 and common["scored_samples"] == 11
    assert "path-traversal-negative" not in common["sample_ids"]
    for mode in report["summary"]:
        assert common["by_mode"][mode]["TN"] == 5
        assert common["by_mode"][mode]["total"] == 11
    (failure,) = [run for run in report["runs"] if run["status"] == "failed"]
    assert failure["stage"] == "llm"
    assert "report" not in failure
    assert failure["prompt_version"] == PROMPT_VERSION
    assert failure["model"] == "test-model"
    assert failure["tokens"] is None
    hybrid = next(run for run in report["runs"] if run["mode"] == "hybrid")
    assert hybrid["tokens"] == USAGE


def test_evaluate_cli_writes_report_and_returns_failure(monkeypatch, capsys):
    for key in MODEL_ENVIRONMENT:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(sys, "argv", ["llm_web", "evaluate", "--mode", "llm"])
    assert main() == 1
    result = json.loads(capsys.readouterr().out)
    assert result["summary"]["llm"]["failed"] == 12
    assert result["metrics"]["llm"]["f1"] is None
    assert result["metrics"]["llm"]["mean_elapsed_ms"] is None
