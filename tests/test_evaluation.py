import json
import sys
from hashlib import sha256

import httpx
import pytest

from llm_web import samples
from llm_web.__main__ import main
from llm_web.detection import DetectionError, detect
from llm_web.evaluation import evaluate
from llm_web.scanner import ScanError


@pytest.fixture
def registry(tmp_path, monkeypatch):
    monkeypatch.setattr(samples, "FIXTURE_ROOT", tmp_path)
    manifest = tmp_path / "example" / "manifest.json"
    entries = []
    for split in samples.SPLITS:
        directory = manifest.parent / split
        directory.mkdir(parents=True)
        code = f'value = "{split}"\n'.encode()
        (directory / "app.py").write_bytes(code)
        entries.append({
            "sample_id": f"sample-{split}", "project_id": f"project-{split}",
            "split": split, "directory": split, "cwe_id": "CWE-798",
            "has_defect": False, "location": None,
            "file_sha256": {"app.py": sha256(code).hexdigest()},
        })
    manifest.write_text(json.dumps(entries), encoding="utf-8")
    return manifest, entries


def test_evaluation_split_uses_only_registered_sources(registry, monkeypatch):
    manifest, _ = registry
    assert [item.sample_id for item in samples.development_samples()] == ["sample-development"]
    monkeypatch.setenv("LLM_WEB_API_BASE", "https://model.example.test/v1")
    monkeypatch.setenv("LLM_WEB_MODEL", "test-model")
    monkeypatch.setenv("LLM_WEB_API_KEY", "test-placeholder-key")
    contexts = []

    def respond(request):
        contexts.append(json.loads(json.loads(request.content)["messages"][1]["content"]))
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"findings": []}'}}]})

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        with pytest.raises(DetectionError, match="课程开发样本"):
            detect(manifest.parent / "evaluation", "llm", client=client)
        report = evaluate(("llm",), split="evaluation", client=client)

    assert report["split"] == "evaluation"
    assert report["summary"]["llm"]["TN"] == 1
    assert report["common_success"] is None
    assert report["runs"][0]["sample_id"] == "sample-evaluation"
    assert contexts == [{"files": {"app.py": 'value = "evaluation"\n'}}]


@pytest.mark.parametrize(("fault", "message"), [
    ("cross_split_project", "不能跨集合"),
    ("duplicate_id", "编号或目录重复"),
    ("directory_escape", "目录越界"),
    ("digest_mismatch", "内容与已审核版本不一致"),
    ("out_of_range", "标注文件或行区间无效"),
    ("label_mismatch", "标签与位置标注不一致"),
])
def test_preflight_rejects_invalid_data_before_processing_samples(registry, monkeypatch, fault, message):
    manifest, (development, evaluation) = registry
    entries = [development, evaluation]
    if fault == "cross_split_project":
        evaluation["project_id"] = development["project_id"]
    elif fault == "duplicate_id":
        evaluation["sample_id"] = development["sample_id"]
    elif fault == "directory_escape":
        evaluation["directory"] = "../outside"
    else:
        invalid = {**evaluation, "sample_id": "sample-evaluation-invalid", "directory": "invalid"}
        directory = manifest.parent / "invalid"
        directory.mkdir()
        (directory / "app.py").write_bytes((manifest.parent / "evaluation" / "app.py").read_bytes())
        entries.append(invalid)
        if fault == "digest_mismatch":
            invalid["file_sha256"] = {"app.py": "0" * 64}
        elif fault == "out_of_range":
            invalid.update(has_defect=True, location={"path": "app.py", "start_line": 2, "end_line": 2})
        else:
            invalid["has_defect"] = True
    manifest.write_text(json.dumps(entries), encoding="utf-8")

    def unexpected_detection(*args, **kwargs):
        pytest.fail("No detection may start before validating all selected samples.")

    monkeypatch.setattr("llm_web.evaluation.detect", unexpected_detection)
    with pytest.raises(ScanError, match=message):
        evaluate(split="evaluation")


def test_cli_rejects_empty_explicit_evaluation_split(registry, monkeypatch, capsys):
    manifest, entries = registry
    manifest.write_text(json.dumps(entries[:1]), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["llm_web", "evaluate", "--split", "evaluation", "--mode", "sast"])
    assert main() == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "未找到已登记的 evaluation 样本" in output.err
