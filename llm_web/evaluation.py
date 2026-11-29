import httpx

from .detection import MODES, DetectionError, detect
from .model import PROMPT_VERSION
from .samples import Sample, development_samples
from .scanner import Finding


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


def evaluate(
    modes: tuple[str, ...] = MODES, *, client: httpx.Client | None = None
) -> dict:
    samples = development_samples()
    runs = []
    summary = {}
    for mode in modes:
        counts = {"TP": 0, "FP": 0, "TN": 0, "FN": 0, "failed": 0, "total": len(samples)}
        summary[mode] = counts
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
                counts["failed"] += 1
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
                counts[outcome] += 1
                run.update(
                    status="ok",
                    outcome=outcome,
                    elapsed_ms=result.elapsed_ms,
                    model=result.model_name,
                    tokens=result.tokens,
                    report=result.report,
                )
            runs.append(run)
    return {"split": "development", "summary": summary, "runs": runs}
