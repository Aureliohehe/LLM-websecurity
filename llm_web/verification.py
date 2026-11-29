import io
import json
import shutil
import subprocess
import tarfile
from dataclasses import dataclass, field
from typing import Callable
from uuid import uuid4

IMAGE = "llm-web-repair:local"
STAGES = ("baseline", "apply", "syntax", "static", "behavior", "protection")
TIMEOUT_SECONDS = 180


@dataclass(frozen=True)
class Verification:
    status: str
    stage: str
    message: str = ""
    checks: dict = field(default_factory=dict)
    retryable: bool = False


Validator = Callable[[dict[str, str], str, dict], Verification]


def _docker() -> str | None:
    for executable in ("docker", "docker.exe"):
        path = shutil.which(executable)
        if path is None:
            continue
        try:
            result = subprocess.run(
                [path, "version", "--format", "{{.Server.Version}}"],
                capture_output=True, timeout=10, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if result.returncode == 0 and result.stdout.strip():
            return path
    return None


def _bundle(snapshot: dict[str, str], patch: str, finding: dict) -> bytes:
    buffer = io.BytesIO()
    files = {f"before/{path}": source for path, source in snapshot.items()}
    files.update({"candidate.patch": patch, "finding.json": json.dumps(finding)})
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in files.items():
            data = content.encode("utf-8")
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = 0o600
            archive.addfile(entry, io.BytesIO(data))
    return buffer.getvalue()


def _checks(output: bytes) -> dict:
    checks: dict = {stage: {"status": "not_run"} for stage in STAGES}
    for line in output.splitlines():
        try:
            event = json.loads(line)
            stage, status = event["stage"], event["status"]
        except (ValueError, KeyError, TypeError):
            continue
        if stage in STAGES and status in ("running", "passed", "failed", "error", "timeout"):
            checks[stage] = {"status": status}
            if type(event.get("elapsed_ms")) is int and event["elapsed_ms"] >= 0:
                checks[stage]["elapsed_ms"] = event["elapsed_ms"]
    return checks


def verify_in_docker(snapshot: dict[str, str], patch: str, finding: dict) -> Verification:
    docker = _docker()
    if docker is None:
        return Verification("failed", "infrastructure", "无法连接 Docker Engine。", _checks(b""))

    name = f"llm-web-repair-{uuid4().hex}"
    command = [
        docker, "run", "--rm", "--interactive", "--pull=never", "--name", name,
        "--network=none", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m,mode=1777",
        "--user", "65534:65534", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--cpus=1", "--memory=512m", "--pids-limit=64", IMAGE,
    ]
    try:
        result = subprocess.run(
            command, input=_bundle(snapshot, patch, finding), capture_output=True,
            timeout=TIMEOUT_SECONDS, check=False,
        )
    except subprocess.TimeoutExpired as error:
        try:
            subprocess.run([docker, "rm", "--force", name], capture_output=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass
        checks = _checks(error.stdout or b"")
        stage = next((stage for stage in STAGES if checks[stage]["status"] == "running"), "infrastructure")
        if stage in checks:
            checks[stage]["status"] = "timeout"
        return Verification("timeout", stage, "容器验证超时。", checks)
    except OSError:
        return Verification("failed", "infrastructure", "无法启动 Docker 验证。", _checks(b""))

    checks = _checks(result.stdout)
    if result.returncode == 0 and all(check["status"] == "passed" for check in checks.values()):
        return Verification("passed", "protection", checks=checks)
    for stage, check in checks.items():
        if check["status"] == "failed" and stage == "baseline":
            return Verification("failed", stage, "原样本未通过业务回归基线。", checks)
        if check["status"] == "failed":
            return Verification("failed", stage, f"候选补丁未通过 {stage} 检查。", checks, retryable=True)
        if check["status"] == "timeout":
            return Verification("timeout", stage, f"{stage} 检查超时。", checks)
        if check["status"] == "running":
            check["status"] = "error"
    return Verification("failed", "infrastructure", "验证容器或固定测试执行失败，请检查本地验证镜像与 Docker 状态。", checks)
