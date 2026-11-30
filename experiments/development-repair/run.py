"""Run fixed-input and end-to-end repair trials on reviewed development samples."""

import argparse
import json
import subprocess
from collections import Counter
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from statistics import mean
from time import perf_counter

import httpx

from llm_web import model, repair, verification
from llm_web.detection import MODES, DetectionError, detect
from llm_web.samples import Sample, development_samples

SAMPLE_IDS = ("path-traversal-positive", "sql-injection-positive", "hardcoded-credential-positive")
TOKEN_FIELDS = ("prompt_tokens", "completion_tokens", "total_tokens")


def matching_index(sample: Sample, report: dict) -> int | None:
    location = sample.location
    return next((
        index for index, finding in enumerate(report["findings"])
        if finding["cwe_id"] == sample.cwe_id and finding["path"] == location["path"]
        and finding["start_line"] <= location["end_line"]
        and finding["end_line"] >= location["start_line"]
    ), None)


def repair_case(sample: Sample, report: dict, index: int, client: httpx.Client) -> dict:
    start = perf_counter()
    result = repair.repair_from_report(sample.directory, report, index, client=client)
    validated_patch = None
    if result.report["status"] == "pending_review":
        patch = result.patch
        if not patch or result.report["attempts"][-1]["status"] != "passed":
            raise RuntimeError("A candidate returned pending review without a validated patch.")
        validated_patch = {"sha256": sha256(patch.encode()).hexdigest(), "diff": patch}
    return {
        "elapsed_ms": round((perf_counter() - start) * 1000),
        "report": result.report,
        "validated_patch": validated_patch,
    }


def run_case(sample: Sample, mode: str | None, client: httpx.Client, config: model.ModelConfig) -> dict:
    case = {
        "sample_id": sample.sample_id, "cwe_id": sample.cwe_id, "annotation": sample.location,
        "mode": mode, "input_origin": "manual_annotation" if mode is None else "detector",
        "detection": None, "repair": None,
    }
    if mode is None:
        # The repair API expects the location fields of a detector finding.
        report = {
            "schema_version": 1, "scanned_files": sorted(sample.file_sha256),
            "findings": [{**sample.location, "cwe_id": sample.cwe_id, "source": "semgrep"}],
        }
        index = 0
    else:
        try:
            result = detect(sample.directory, mode, client=client, model_config=config)
        except DetectionError as error:
            return {**case, "outcome": "detection_failed", "detection": {
                "stage": error.stage, "error": str(error), "elapsed_ms": error.elapsed_ms, "tokens": None,
            }}
        report = result.report
        index = matching_index(sample, report)
        case["detection"] = {
            "elapsed_ms": result.elapsed_ms, "tokens": result.tokens, "report": report,
            "matching_finding_index": index,
        }
        if index is None:
            return {**case, "outcome": "missed"}

    outcome = repair_case(sample, report, index, client)
    return {**case, "repair": outcome, "outcome": "validated" if outcome["validated_patch"] else "repair_failed"}


def token_totals(records: list[dict]) -> dict:
    totals = {}
    for key in TOKEN_FIELDS:
        values = [record["tokens"][key] for record in records if key in (record["tokens"] or {})]
        totals[key] = {"total": sum(values) if values else None, "records": len(values)}
    return totals


def summarize(cases: list[dict], planned: int) -> dict:
    counts = Counter(case["outcome"] for case in cases)
    detections = [case["detection"] for case in cases if case["detection"] is not None]
    repairs = [case["repair"] for case in cases if case["repair"] is not None]
    attempts = [entry for case in repairs for entry in case["report"]["attempts"]]
    behavior = Counter(entry["checks"]["behavior"]["status"] for entry in attempts)
    reached = sum(count for status, count in behavior.items() if status != "not_run")
    failures = Counter(case["report"]["stage"] for case in repairs if case["validated_patch"] is None)
    detection_elapsed = [item["elapsed_ms"] for item in detections if item["elapsed_ms"] is not None]
    return {
        "planned": planned, "recorded": len(cases), "started_repair": len(repairs),
        "validated": counts["validated"], "repair_failed": counts["repair_failed"],
        "missed": counts["missed"], "detection_failed": counts["detection_failed"],
        "validated_per_planned": counts["validated"] / planned,
        "repair_failure_stages": dict(sorted(failures.items())),
        "patch_attempts": len(attempts),
        "behavior": {
            "reached": reached, "passed": behavior["passed"], "timed_out": behavior["timeout"],
            "pass_rate": behavior["passed"] / reached if reached else None,
        },
        "mean_detection_ms": round(mean(detection_elapsed), 2) if detection_elapsed else None,
        "mean_repair_ms": round(mean(item["elapsed_ms"] for item in repairs), 2) if repairs else None,
        "detection_tokens": token_totals(detections), "repair_tokens": token_totals(attempts),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new output directory")
    args = parser.parse_args()
    registry = {sample.sample_id: sample for sample in development_samples()}
    samples = [registry[sample_id] for sample_id in SAMPLE_IDS]
    if not all(sample.location and repair.supports_repair(sample, sample.cwe_id) for sample in samples):
        raise RuntimeError("All repair samples must have a verified validation case and an annotation.")
    config = model.ModelConfig.from_environment()
    docker = verification._docker()
    if docker is None:
        raise RuntimeError("Docker Engine is unavailable.")
    docker_version = subprocess.check_output([docker, "version", "--format", "{{.Server.Version}}"], text=True).strip()
    image = subprocess.check_output([docker, "image", "inspect", verification.IMAGE, "--format", "{{.Id}}"], text=True).strip()
    args.output.mkdir(parents=True)
    output = args.output / "report.json"
    temporary_output = args.output / ".report.json.tmp"
    report = {
        "schema_version": 1, "split": "development", "status": "running",
        "provenance": {
            "sample_sha256": {sample.sample_id: sample.file_sha256 for sample in samples},
            "semgrep_version": version("semgrep"), "docker_version": docker_version,
            "verification_image": image, "model": config.model, "request_parameters": config.request_parameters(),
            "detection_prompt_version": model.PROMPT_VERSION, "repair_prompt_version": repair.PROMPT_VERSION,
            "verification_timeout_seconds": verification.TIMEOUT_SECONDS,
        },
        "cases": [],
    }

    def checkpoint() -> None:
        temporary_output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temporary_output.replace(output)

    checkpoint()
    groups = (None, *MODES)
    with httpx.Client() as client:
        for mode in groups:
            for sample in samples:
                result = run_case(sample, mode, client, config)
                report["cases"].append(result)
                checkpoint()
                print(f"{mode or 'fixed_input'} / {sample.sample_id}: {result['outcome']}", flush=True)

    report["summary"] = {
        mode or "fixed_input": summarize([case for case in report["cases"] if case["mode"] == mode], len(samples))
        for mode in groups
    }
    report["status"] = "complete"
    checkpoint()


if __name__ == "__main__":
    main()
