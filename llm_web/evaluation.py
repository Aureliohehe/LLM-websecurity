import json
from dataclasses import replace
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from statistics import mean
from tempfile import TemporaryDirectory

import httpx

from .detection import MODES, DetectionError, detect
from .model import PROMPT_VERSION, REQUEST_TIMEOUT_SECONDS, SYSTEM_PROMPT, ModelConfig, redact_sources
from .samples import Sample, read_sample_sources, registered_samples
from .scanner import RULE_PATH, SCAN_TIMEOUT_SECONDS, Finding, ScanError, prepare_project

MODULE_ROOT = Path(__file__).resolve().parent
DEFAULT_FREEZE = MODULE_ROOT.parent / "experiments" / "frozen-evaluation" / "freeze.json"
PROTOCOL_FILES = ("detection.py", "evaluation.py", "model.py", "samples.py", "scanner.py")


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
        "planned": counts["total"],
        "scored": scored,
        "coverage": scored / counts["total"] if counts["total"] else None,
        "accuracy": (tp + tn) / scored if scored else None,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "mean_elapsed_ms": round(mean(elapsed), 2) if elapsed else None,
        "token_usage": token_usage,
    }


def _stage_samples(samples: list[Sample], directory: Path) -> list[Sample]:
    staged = []
    for index, sample in enumerate(samples):
        _, targets = prepare_project(sample.directory)
        sources = read_sample_sources(sample, targets)
        if sample.location is not None:
            path = sample.location.get("path")
            start = sample.location.get("start_line")
            end = sample.location.get("end_line")
            if (
                not isinstance(path, str)
                or path not in sources
                or type(start) is not int
                or type(end) is not int
                or not 1 <= start <= end <= len(sources[path].splitlines())
            ):
                raise ScanError(f"课程样本的标注文件或行区间无效：{sample.sample_id}。")
        root = directory / str(index)
        for path, text in sources.items():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text.encode("utf-8"))
        staged.append(replace(sample, directory=root))
    return staged


def _common_success(modes: tuple[str, ...], samples: list[Sample], runs: list[dict]) -> dict | None:
    if len(modes) < 2:
        return None
    successful = {
        mode: {run["sample_id"] for run in runs if run["mode"] == mode and run["status"] == "ok"}
        for mode in modes
    }
    common = set.intersection(*successful.values())
    by_mode = {}
    for mode in modes:
        selected = [run for run in runs if run["mode"] == mode and run["sample_id"] in common]
        counts = dict.fromkeys(("TP", "FP", "TN", "FN", "failed", "total"), 0)
        counts["total"] = len(selected)
        for run in selected:
            counts[run["outcome"]] += 1
        by_mode[mode] = {**counts, **_metrics(selected, counts)}
    return {
        "sample_ids": sorted(common),
        "planned_samples": len(samples),
        "scored_samples": len(common),
        "coverage": len(common) / len(samples),
        "by_mode": by_mode,
    }


def _provenance(samples: list[Sample]) -> dict:
    return {
        "semgrep_version": version("semgrep"),
        "rule_sha256": {
            path.relative_to(RULE_PATH).as_posix(): sha256(path.read_bytes()).hexdigest()
            for path in sorted(RULE_PATH.rglob("*")) if path.suffix in {".yml", ".yaml"}
        },
        "sample_sha256": {sample.sample_id: sample.file_sha256 for sample in samples},
        "prompt_version": PROMPT_VERSION,
        "prompt_sha256": sha256(SYSTEM_PROMPT.encode()).hexdigest(),
        "dataset_sha256": sha256(json.dumps([
            {
                "id": sample.sample_id,
                "project_id": sample.project_id,
                "cwe_id": sample.cwe_id,
                "location": sample.location,
                "files": sample.file_sha256,
            }
            for sample in sorted(samples, key=lambda item: item.sample_id)
        ], sort_keys=True).encode()).hexdigest(),
    }


def _freeze_record(samples: list[Sample], config: ModelConfig) -> dict:
    return {
        "schema_version": 1,
        "split": "evaluation",
        "sample_count": len(samples),
        "modes": list(MODES),
        "provenance": _provenance(samples),
        "protocol_sha256": {name: sha256((MODULE_ROOT / name).read_bytes()).hexdigest() for name in PROTOCOL_FILES},
        "model": {
            "name": config.model,
            "endpoint_sha256": sha256(str(config.endpoint).encode()).hexdigest(),
            "request_parameters": config.request_parameters(),
            "timeout_seconds": REQUEST_TIMEOUT_SECONDS,
        },
        "scan_timeout_seconds": SCAN_TIMEOUT_SECONDS,
    }


def _verify_freeze(samples: list[Sample], config: ModelConfig, freeze_path: Path) -> dict:
    try:
        expected = json.loads(freeze_path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise ScanError(f"未找到冻结记录：{freeze_path}。") from error
    except (OSError, ValueError) as error:
        raise ScanError(f"无法读取冻结记录：{freeze_path}。") from error
    if not isinstance(expected, dict):
        raise ScanError("冻结记录格式无效。")

    current = _freeze_record(samples, config)
    changed = []
    for key in sorted(expected.keys() | current.keys()):
        if expected.get(key) == current.get(key):
            continue
        before, after = expected.get(key), current.get(key)
        if isinstance(before, dict) and isinstance(after, dict):
            changed.extend(f"{key}.{field}" for field in sorted(before.keys() | after.keys())
                           if before.get(field) != after.get(field))
        else:
            changed.append(key)
    if changed:
        raise ScanError(f"冻结配置已变化：{', '.join(changed)}。")
    return current


def freeze_evaluation(output: Path) -> dict:
    samples = registered_samples("evaluation")
    with TemporaryDirectory(prefix="llm-web-freeze-") as directory:
        staged = _stage_samples(samples, Path(directory).resolve())
        record = _freeze_record(staged, ModelConfig.from_environment(require_api_key=False))
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("x", encoding="utf-8") as stream:
            json.dump(record, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
    except FileExistsError as error:
        raise ScanError(f"冻结记录已存在：{output}。请为新版本指定新的路径。") from error
    except OSError as error:
        raise ScanError(f"无法写入冻结记录：{output}。") from error
    return record


def _evaluate(
    samples: list[Sample], modes: tuple[str, ...], split: str, client: httpx.Client | None,
    model_config: ModelConfig | None, provenance: dict,
) -> dict:
    by_root = {sample.directory: sample for sample in samples}

    def load_sources(root: Path, targets: list[str]) -> dict[str, str]:
        sample = by_root.get(root)
        if sample is None:
            raise ScanError("本轮评估未登记该样本。")
        return redact_sources(read_sample_sources(sample, targets))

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
                "project_id": sample.project_id,
                "cwe_id": sample.cwe_id,
                "expected_location": sample.location,
                "prompt_version": PROMPT_VERSION if mode in ("llm", "hybrid") else None,
            }
            try:
                result = detect(sample.directory, mode, client=client, source_loader=load_sources, model_config=model_config)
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
        "split": split,
        "provenance": provenance,
        "summary": summary,
        "metrics": metrics,
        "by_cwe": by_cwe,
        "common_success": _common_success(modes, samples, runs),
        "runs": runs,
    }


def evaluate(
    modes: tuple[str, ...] = MODES, *, split: str = "development", client: httpx.Client | None = None,
    freeze_path: Path = DEFAULT_FREEZE, check_only: bool = False,
) -> dict:
    if check_only and split != "evaluation":
        raise ScanError("仅可对 evaluation 集合检查冻结配置。")
    samples = registered_samples(split)
    with TemporaryDirectory(prefix="llm-web-evaluation-") as directory:
        staged = _stage_samples(samples, Path(directory).resolve())
        if split == "development":
            return _evaluate(staged, modes, split, client, None, _provenance(staged))
        config = ModelConfig.from_environment(require_api_key=False)
        frozen = _verify_freeze(staged, config, freeze_path)
        if check_only:
            return {**frozen, "status": "verified"}
        if any(mode in {"llm", "hybrid"} for mode in modes) and not config.api_key:
            config = ModelConfig.from_environment()
        report = _evaluate(staged, modes, split, client, config, frozen["provenance"])
        report["freeze"] = frozen
        return report
