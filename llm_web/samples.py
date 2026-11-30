import json
import re
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import TypedDict

from .scanner import ScanError

FIXTURE_ROOT = Path(__file__).resolve().parents[1] / "fixtures"
SPLITS = ("development", "evaluation")


class Location(TypedDict):
    path: str
    start_line: int
    end_line: int


@dataclass(frozen=True)
class Sample:
    sample_id: str
    project_id: str
    directory: Path
    cwe_id: str
    location: Location | None
    file_sha256: dict[str, str]


def registered_samples(split: str) -> list[Sample]:
    if split not in SPLITS:
        raise ScanError("未知的课程样本集合。")
    samples = []
    project_splits: dict[str, str] = {}
    sample_ids: set[str] = set()
    directories: set[Path] = set()
    try:
        for manifest in sorted(FIXTURE_ROOT.glob("*/manifest.json")):
            if manifest.is_symlink() or manifest.parent.is_symlink():
                raise ScanError("课程样本清单不能使用符号链接。")
            entries = json.loads(manifest.read_text(encoding="utf-8"))
            for entry in entries:
                sample_id, project_id, entry_split = (entry[key] for key in ("sample_id", "project_id", "split"))
                valid_ids = all(
                    isinstance(value, str) and value.strip() and value == value.strip()
                    for value in (sample_id, project_id)
                )
                if not valid_ids or entry_split not in SPLITS:
                    raise ScanError("课程样本的编号、项目或集合无效。")
                if project_splits.setdefault(project_id, entry_split) != entry_split:
                    raise ScanError(f"同一课程项目不能跨集合：{project_id}。")
                relative = Path(entry["directory"])
                directory = manifest.parent / relative
                if relative.is_absolute() or len(relative.parts) != 1 or directory.is_symlink() or relative.name == "..":
                    raise ScanError("课程样本目录越界或使用了符号链接。")
                if sample_id in sample_ids or directory in directories:
                    raise ScanError(f"课程样本编号或目录重复：{sample_id}。")
                sample_ids.add(sample_id)
                directories.add(directory)
                if entry_split == split:
                    cwe_id = entry["cwe_id"]
                    if not isinstance(cwe_id, str) or not re.fullmatch(r"CWE-[1-9][0-9]*", cwe_id):
                        raise ScanError(f"课程样本的 CWE 编号无效：{sample_id}。")
                    location = entry["location"]
                    has_location = location is not None
                    if entry["has_defect"] is not has_location or (
                        location is not None and not isinstance(location, dict)
                    ):
                        raise ScanError(f"课程样本标签与位置标注不一致：{sample_id}。")
                    samples.append(Sample(
                        sample_id=sample_id, project_id=project_id, directory=directory,
                        cwe_id=cwe_id, location=location, file_sha256=entry["file_sha256"],
                    ))
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ScanError("无法读取课程样本标注。") from error
    if not samples:
        raise ScanError(f"未找到已登记的 {split} 样本。")
    return samples


def development_samples() -> list[Sample]:
    return registered_samples("development")


def read_sample_sources(sample: Sample, targets: list[str]) -> dict[str, str]:
    if not isinstance(sample.file_sha256, dict) or set(sample.file_sha256) != set(targets):
        raise ScanError(f"课程样本的文件清单与已审核版本不一致：{sample.sample_id}。")
    sources = {}
    for path in targets:
        try:
            raw = (sample.directory / path).read_bytes()
            content = raw.decode("utf-8")
        except (OSError, UnicodeError) as error:
            raise ScanError(f"无法读取课程样本源码：{sample.sample_id}。") from error
        if sha256(raw).hexdigest() != sample.file_sha256[path]:
            raise ScanError(f"课程样本内容与已审核版本不一致：{sample.sample_id}。")
        sources[path] = content
    return sources
