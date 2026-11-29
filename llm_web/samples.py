import json
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict

from .scanner import ScanError

FIXTURE_ROOT = Path(__file__).resolve().parents[1] / "fixtures"


class Location(TypedDict):
    path: str
    start_line: int
    end_line: int


@dataclass(frozen=True)
class Sample:
    sample_id: str
    directory: Path
    cwe_id: str
    location: Location | None
    file_sha256: dict[str, str]


def development_samples() -> list[Sample]:
    samples = []
    try:
        for manifest in sorted(FIXTURE_ROOT.glob("*/manifest.json")):
            entries = json.loads(manifest.read_text(encoding="utf-8"))
            for entry in entries:
                if entry["split"] != "development":
                    continue
                directory = manifest.parent / entry["directory"]
                if directory.resolve().parent != manifest.parent:
                    raise ScanError("开发样本目录越界。")
                samples.append(
                    Sample(
                        sample_id=entry["sample_id"],
                        directory=directory,
                        cwe_id=entry["cwe_id"],
                        location=entry["location"],
                        file_sha256=entry["file_sha256"],
                    )
                )
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ScanError("无法读取开发样本标注。") from error
    if not samples:
        raise ScanError("未找到开发样本。")
    return samples
