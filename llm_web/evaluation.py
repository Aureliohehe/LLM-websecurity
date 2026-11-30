from hashlib import sha256
from importlib.metadata import version
from statistics import mean

import httpx

from .detection import MODES, DetectionError, detect
from .model import PROMPT_VERSION
from .samples import Sample, development_samples
from .scanner import RULE_PATH, Finding


def _outcome(sample: Sample, findings: list[Finding]) -> str:
    relevant = [finding for finding in findings if finding["cwe_id"] == sample.cwe_id]
    location = sample.location
    if location is None:
        return "FP" if relevant else "TN"
    for finding in relevant:
        if (
            finding["path"] == location["path"]
            and finding["start_line"] <= location["end_line"]
            and location["start_line"] <= finding["end_line"]
        ):
            return "TP"
    return "FN"


def _metrics(runs: list[dict], counts: dict[str, int]) -> dict:
    tp, fp, tn, fn = (counts[key] for key in ("TP", "FP", "TN", "FN"))
    scored = tp + fp + tn + fn
    elapsed = [run["elapsed_ms"] for run in runs if run["status"] == "ok"]
    token_usage = {}
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        values = [run["tokens"][key] for run in runs if key in (run["tokens"] or {})]
        token_usage[key] = {"total": sum(values) if values else None, "runs": len(values)}
    return {
        "scored": scored,
        "accuracy": (tp + tn) / scored if scored else None,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "mean_elapsed_ms": round(mean(elapsed), 2) if elapsed else None,
        "token_usage": token_usage,
    }


def evaluate(
    modes: tuple[str, ...] = MODES, *, client: httpx.Client | None = None
) -> dict:
    samples = development_samples()
    runs = []
    summary, metrics, by_cwe = {}, {}, {}
    cwes = sorted({sample.cwe_id for sample in samples})
    for mode in modes:
        counts = dict.fromkeys(("TP", "FP", "TN", "FN", "failed", "total"), 0)
        cwe_counts = {cwe: counts.copy() for cwe in cwes}
        mode_runs = []
        for sample in samples:
            run = {
                "mode": mode,
                "sample_id": sample.sample_id,
                "cwe_id": sample.cwe_id,
                "expected_location": sample.location,
                "prompt_version": PROMPT_VERSION if mode in ("llm", "hybrid") else None,
            }
            try:
                result = detect(sample.directory, mode, client=client)
            except DetectionError as error:
                outcome = "failed"
                run.update(
                    status="failed",
                    stage=error.stage,
                    error=str(error),
                    elapsed_ms=error.elapsed_ms,
                    model=error.model_name,
                    tokens=None,
                )
            else:
                outcome = _outcome(sample, result.report["findings"])
                run.update(
                    status="ok",
                    outcome=outcome,
                    elapsed_ms=result.elapsed_ms,
                    model=result.model_name,
                    tokens=result.tokens,
                    report=result.report,
                )
            for group in (counts, cwe_counts[sample.cwe_id]):
                group[outcome] += 1
                group["total"] += 1
            mode_runs.append(run)
        runs.extend(mode_runs)
        summary[mode] = counts
        metrics[mode] = _metrics(mode_runs, counts)
        by_cwe[mode] = {
            cwe: {**cwe_counts[cwe], **_metrics(
                [run for run in mode_runs if run["cwe_id"] == cwe], cwe_counts[cwe]
            )}
            for cwe in cwes
        }
    return {
        "split": "development",
        "provenance": {
            "semgrep_version": version("semgrep"),
            "rule_sha256": {
                path.relative_to(RULE_PATH).as_posix(): sha256(path.read_bytes()).hexdigest()
                for path in sorted(RULE_PATH.rglob("*.yml"))
            },
            "sample_sha256": {sample.sample_id: sample.file_sha256 for sample in samples},
        },
        "summary": summary,
        "metrics": metrics,
        "by_cwe": by_cwe,
        "runs": runs,
    }
