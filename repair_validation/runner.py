import ast
import difflib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from time import perf_counter

from llm_web.scanner import ScanError, scan_static

TESTS = Path(__file__).with_name("checks.py")


def _event(stage: str, status: str, started: float | None = None) -> None:
    event = {"stage": stage, "status": status}
    if started is not None:
        event["elapsed_ms"] = round((perf_counter() - started) * 1000)
    print(json.dumps(event), flush=True)


def _static_clean(before: Path, after: Path, targets: list[str], finding: dict) -> bool:
    baseline = scan_static(before, targets)
    rescanned = scan_static(after, targets)
    path = finding["path"]
    old_lines = (before / path).read_text(encoding="utf-8").splitlines()
    new_lines = (after / path).read_text(encoding="utf-8").splitlines()
    match = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    old_line_by_new_line = {
        new + offset + 1: old + offset + 1
        for old, new, size in match.get_matching_blocks()
        for offset in range(size)
    }
    unchanged_alerts = set()
    for alert in baseline:
        selected = (
            alert["path"] == path and alert["cwe_id"] == finding["cwe_id"]
            and alert["start_line"] <= finding["end_line"]
            and finding["start_line"] <= alert["end_line"]
        )
        if not selected:
            unchanged_alerts.add((alert["path"], alert["rule_id"], alert["start_line"], alert["end_line"]))
    for alert in rescanned:
        start, end = alert["start_line"], alert["end_line"]
        if alert["path"] == path:
            mapped = [old_line_by_new_line.get(line) for line in range(start, end + 1)]
            start, end = mapped[0], mapped[-1]
            if start is None or end is None or mapped != list(range(start, end + 1)):
                return False
        if (alert["path"], alert["rule_id"], start, end) not in unchanged_alerts:
            return False
    return True


def _tests(source: Path, cwe: str, check: str, temp: Path) -> bool:
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-c", "/dev/null", "-p", "no:cacheprovider", str(TESTS), "-k", check],
        cwd=temp,
        env={**os.environ, "REPAIR_SOURCE": str(source), "REPAIR_CWE": cwe},
        timeout=25,
        capture_output=True,
        check=False,
    )
    if result.returncode not in (0, 1):
        raise RuntimeError("Validator tests did not complete")
    return result.returncode == 0


def _syntax_ok(root: Path, targets: list[str]) -> bool:
    try:
        for path in targets:
            ast.parse((root / path).read_text(encoding="utf-8"))
    except SyntaxError:
        return False
    return True


def _validate(workspace: Path) -> int:
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|*") as archive:
        archive.extractall(workspace, filter="data")
    before = workspace / "before"
    after = workspace / "after"
    finding = json.loads((workspace / "finding.json").read_text(encoding="utf-8"))
    path, cwe = finding["path"], finding["cwe_id"]
    targets = sorted(file.relative_to(before).as_posix() for file in before.rglob("*.py"))
    shutil.copytree(before, after)
    checks = {
        "baseline": lambda: _tests(before / path, cwe, "behavior", workspace),
        "apply": lambda: subprocess.run(
            ["git", "apply", "--whitespace=nowarn", "--include", path, str(workspace / "candidate.patch")],
            cwd=after, capture_output=True, timeout=10, check=False,
        ).returncode == 0 and (after / path).read_bytes() != (before / path).read_bytes(),
        "syntax": lambda: _syntax_ok(after, targets),
        "static": lambda: _static_clean(before, after, targets, finding),
        "behavior": lambda: _tests(after / path, cwe, "behavior", workspace),
        "protection": lambda: _tests(after / path, cwe, "protection", workspace),
    }
    for stage, check in checks.items():
        started = perf_counter()
        _event(stage, "running")
        try:
            passed = check()
        except subprocess.TimeoutExpired:
            _event(stage, "timeout", started)
            return 2
        except ScanError as error:
            status = "timeout" if isinstance(error.__cause__, subprocess.TimeoutExpired) else "error"
            _event(stage, status, started)
            return 2
        except (OSError, RuntimeError):
            _event(stage, "error", started)
            return 2
        _event(stage, "passed" if passed else "failed", started)
        if not passed:
            return 1
    return 0


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="repair-") as directory:
        sys.exit(_validate(Path(directory)))
