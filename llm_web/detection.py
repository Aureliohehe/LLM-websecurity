from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter

import httpx

from . import model, scanner
from .scanner import Finding, FindingEvidence, ScanError, ScanReport

MODES = ("sast", "llm", "hybrid")


class DetectionError(ScanError):
    def __init__(
        self,
        message: str,
        stage: str,
        elapsed_ms: int | None,
        model_name: str | None,
    ) -> None:
        super().__init__(message)
        self.stage = stage
        self.elapsed_ms = elapsed_ms
        self.model_name = model_name


@dataclass(frozen=True)
class Detection:
    report: ScanReport
    elapsed_ms: int
    model_name: str | None
    tokens: dict[str, int] | None


def _primary_evidence(finding: Finding) -> FindingEvidence:
    return FindingEvidence(
        source=finding["source"], rule_id=finding["rule_id"], message=finding["message"],
        start_line=finding["start_line"], end_line=finding["end_line"],
    )


def merge_findings(static: list[Finding], generated: list[Finding]) -> list[Finding]:
    merged = static.copy()
    for finding in generated:
        best_index = None
        best_overlap = 0
        for index, candidate in enumerate(static):
            if (finding["path"], finding["cwe_id"]) != (candidate["path"], candidate["cwe_id"]):
                continue
            overlap = min(finding["end_line"], candidate["end_line"]) - max(
                finding["start_line"], candidate["start_line"]
            ) + 1
            if overlap > best_overlap:
                best_index, best_overlap = index, overlap
        if best_index is None:
            merged.append(finding)
        else:
            current = merged[best_index]
            evidence = current.get("evidence") or [_primary_evidence(current)]
            model_evidence = finding.get("evidence") or [_primary_evidence(finding)]
            merged[best_index] = {
                **current,
                "sources": ["semgrep", "llm"],
                "evidence": [*evidence, *model_evidence],
            }
    return sorted(
        merged,
        key=lambda item: (item["path"], item["start_line"], item["end_line"], item["rule_id"]),
    )


def detect(
    project: Path,
    mode: str,
    *,
    client: httpx.Client | None = None,
    source_loader: Callable[[Path, list[str]], dict[str, str]] = model.approved_sources,
    model_config: model.ModelConfig | None = None,
) -> Detection:
    if mode not in MODES:
        raise ValueError(f"Unsupported detection mode: {mode}")
    stage = "preprocess"
    started = None
    config = None
    tokens: dict[str, int] | None = {
        "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0
    }
    try:
        root, targets = scanner.prepare_project(project)
        started = perf_counter()
        findings = []
        if mode in ("sast", "hybrid"):
            stage = "sast"
            findings = scanner.scan_static(root, targets)
        if mode in ("llm", "hybrid"):
            stage = "llm"
            sources = source_loader(root, targets)
            config = model_config or model.ModelConfig.from_environment()
            hints = findings if mode == "hybrid" else None
            if client is None:
                with httpx.Client() as active_client:
                    reviewed, tokens = model.review(active_client, config, sources, hints)
            else:
                reviewed, tokens = model.review(client, config, sources, hints)
            findings = merge_findings(findings, reviewed)
    except ScanError as error:
        elapsed = None if started is None else round((perf_counter() - started) * 1000)
        raise DetectionError(
            str(error), stage, elapsed, config.model if config else None
        ) from error
    return Detection(
        report=ScanReport(schema_version=1, scanned_files=targets, findings=findings),
        elapsed_ms=round((perf_counter() - started) * 1000),
        model_name=config.model if config else None,
        tokens=tokens,
    )
