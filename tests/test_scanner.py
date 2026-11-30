import json
import subprocess
import sys
from pathlib import Path

import pytest

from llm_web import scanner
from llm_web.__main__ import main

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "hardcoded-credential"
SAMPLES = [
    (manifest.parent, sample)
    for manifest in sorted(FIXTURES.parent.glob("*/manifest.json"))
    for sample in json.loads(manifest.read_text(encoding="utf-8"))
    if sample["split"] == "development"
]
PLACEHOLDER = "course-fixture-placeholder"


@pytest.mark.parametrize(
    ("fixture", "sample"), SAMPLES, ids=[sample["sample_id"] for _, sample in SAMPLES]
)
def test_scan_fixture_from_cli(fixture, sample):
    command = [sys.executable, "-m", "llm_web", "scan", str(fixture / sample["directory"])]
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    report = json.loads(result.stdout)

    assert result.stderr == ""
    assert PLACEHOLDER not in result.stdout
    assert report["schema_version"] == 1
    assert report["scanned_files"] == ["app.py"]
    if sample["has_defect"]:
        (finding,) = report["findings"]
        assert finding["cwe_id"] == sample["cwe_id"]
        assert finding["source"] == "semgrep"
        if sample["cwe_id"] == "CWE-798":
            assert finding["rule_id"] == "python-hardcoded-credential"
        assert {key: finding[key] for key in sample["location"]} == sample["location"]
    else:
        assert report["findings"] == []


def test_scan_scope_and_stable_order(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    fixture_source = (FIXTURES / "positive" / "app.py").read_text(encoding="utf-8")
    nested = project / "inside folder"
    nested.mkdir()
    for directory in (project / ".venv", project / "venv", project / "__pycache__"):
        directory.mkdir()
        (directory / "skip.py").write_text(fixture_source, encoding="utf-8")
    (project / "a.py").write_text(fixture_source, encoding="utf-8")
    (nested / "b file.py").write_text(fixture_source, encoding="utf-8")
    (project / "notes.txt").write_text(fixture_source, encoding="utf-8")
    (project / "outside.py").symlink_to(FIXTURES / "positive" / "app.py")
    (project / "outside-dir").symlink_to(FIXTURES / "positive", target_is_directory=True)

    report = scanner.scan_project(project)
    assert report == scanner.scan_project(project)
    paths = ["a.py", "inside folder/b file.py"]
    assert report["scanned_files"] == paths
    assert [finding["path"] for finding in report["findings"]] == paths


def test_non_sql_execute_call_is_not_reported(tmp_path):
    (tmp_path / "app.py").write_text('runner.execute(f"process {job}")\n', encoding="utf-8")
    assert scanner.scan_project(tmp_path)["findings"] == []


@pytest.mark.parametrize(
    ("directory", "message"),
    [("missing", "项目目录"), ("empty", "没有可扫描的 Python 文件")],
)
def test_failed_input_exits_without_a_report(tmp_path, directory, message, monkeypatch, capsys):
    (tmp_path / "empty").mkdir()
    monkeypatch.setattr(sys, "argv", ["llm_web", "scan", str(tmp_path / directory)])
    assert main() == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert message in output.err


@pytest.mark.parametrize("times_out", [True, False], ids=["timeout", "nonzero"])
def test_runner_failures_exit_without_disclosing_source(times_out, monkeypatch, capsys):
    def fail(command, *, timeout, **kwargs):
        assert timeout == scanner.SCAN_TIMEOUT_SECONDS
        if times_out:
            raise subprocess.TimeoutExpired(command, timeout, stderr=PLACEHOLDER)
        return subprocess.CompletedProcess(command, 2, stdout="", stderr=PLACEHOLDER)

    monkeypatch.setattr(scanner.subprocess, "run", fail)
    monkeypatch.setattr(sys, "argv", ["llm_web", "scan", str(FIXTURES / "positive")])
    assert main() == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert ("超过" if times_out else "退出码 2") in output.err
    assert PLACEHOLDER not in output.err


@pytest.mark.parametrize(
    ("raw_report", "message"),
    [
        ("invalid JSON", "无效的 JSON"),
        ('{"errors": [{"message": "parse error"}]}', "报告了扫描错误"),
        ('{"errors": [], "paths": {"scanned": []}, "results": []}', "未完整扫描"),
    ],
)
def test_invalid_or_partial_scan_report_fails(raw_report, message, monkeypatch):
    monkeypatch.setattr(scanner, "_run_semgrep", lambda root, targets: raw_report)
    with pytest.raises(scanner.ScanError, match=message):
        scanner.scan_project(FIXTURES / "positive")
