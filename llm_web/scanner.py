import json
import os
import subprocess
import sys
from pathlib import Path
from typing import NotRequired, TypedDict

RULE_PATH = Path(__file__).resolve().parent / "rules"
SCAN_TIMEOUT_SECONDS = 60
IGNORED_DIRECTORIES = {
    ".git",
    ".mypy_cache",
    ".nox",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    "__pycache__",
    "node_modules",
    "venv",
}


class ScanError(Exception):
    """The requested scan could not be completed."""


class FindingEvidence(TypedDict):
    source: str
    start_line: int
    end_line: int
    rule_id: str
    message: NotRequired[str]
    reason_code: NotRequired[str]


class Finding(TypedDict):
    cwe_id: str
    path: str
    start_line: int
    end_line: int
    source: str
    rule_id: str
    message: str
    sources: NotRequired[list[str]]
    evidence: NotRequired[list[FindingEvidence]]


class ScanReport(TypedDict):
    schema_version: int
    scanned_files: list[str]
    findings: list[Finding]


def _walk_failed(error: OSError) -> None:
    raise ScanError("无法读取项目目录。") from error


def _project_files(root: Path) -> list[str]:
    files = []
    for directory, subdirectories, names in root.walk(on_error=_walk_failed):
        subdirectories[:] = [
            name for name in subdirectories if name not in IGNORED_DIRECTORIES
        ]
        for name in names:
            if not name.endswith(".py"):
                continue
            path = directory / name
            if not path.is_symlink() and path.is_file():
                files.append(path.relative_to(root).as_posix())
    return sorted(files)


def _run_semgrep(root: Path, targets: list[str]) -> str:
    executable = Path(sys.executable).with_name(
        "semgrep.exe" if os.name == "nt" else "semgrep"
    )
    command = [
        str(executable),
        "scan",
        "--config",
        str(RULE_PATH),
        "--json",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--disable-nosem",
        "--no-rewrite-rule-ids",
        "--",
        *targets,
    ]
    try:
        result = subprocess.run(
            command,
            cwd=root,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=SCAN_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        raise ScanError(f"Semgrep 扫描超过 {SCAN_TIMEOUT_SECONDS} 秒。") from error
    except FileNotFoundError as error:
        raise ScanError("找不到 Semgrep，请在当前 Python 环境安装依赖。") from error
    except OSError as error:
        raise ScanError("无法启动 Semgrep。") from error

    if result.returncode != 0:
        # Semgrep diagnostics can contain source snippets.
        raise ScanError(f"Semgrep 扫描失败，退出码 {result.returncode}。")
    return result.stdout


def _parse_findings(raw_report: str, targets: list[str]) -> list[Finding]:
    try:
        report = json.loads(raw_report)
        if report["errors"]:
            raise ScanError("Semgrep 报告了扫描错误。")
        scanned_files = {Path(path).as_posix() for path in report["paths"]["scanned"]}
        if scanned_files != set(targets):
            raise ScanError("Semgrep 未完整扫描选中的 Python 文件。")

        findings: list[Finding] = []
        for match in report["results"]:
            path = Path(match["path"]).as_posix()
            if path not in scanned_files:
                raise ScanError("Semgrep 返回了扫描范围之外的告警。")
            findings.append(
                Finding(
                    cwe_id=match["extra"]["metadata"]["cwe_id"],
                    path=path,
                    start_line=match["start"]["line"],
                    end_line=match["end"]["line"],
                    source="semgrep",
                    rule_id=match["check_id"],
                    message=match["extra"]["message"],
                )
            )
        return sorted(
            findings,
            key=lambda item: (
                item["path"], item["start_line"], item["end_line"], item["rule_id"]
            ),
        )
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise ScanError("Semgrep 返回了无效的 JSON 报告。") from error


def prepare_project(project: Path) -> tuple[Path, list[str]]:
    """Resolve the project and list the regular Python files to review."""
    try:
        if project.is_symlink() or not project.is_dir():
            raise ScanError("请选择有效的项目目录。")
        root = project.resolve(strict=True)
        targets = _project_files(root)
    except OSError as error:
        raise ScanError("无法读取项目目录。") from error
    if not targets:
        raise ScanError("目录中没有可扫描的 Python 文件。")

    return root, targets


def scan_static(root: Path, targets: list[str]) -> list[Finding]:
    return _parse_findings(_run_semgrep(root, targets), targets)


def scan_project(project: Path) -> ScanReport:
    """Scan the regular Python files in a local project directory."""
    root, targets = prepare_project(project)
    findings = scan_static(root, targets)
    return ScanReport(schema_version=1, scanned_files=targets, findings=findings)
