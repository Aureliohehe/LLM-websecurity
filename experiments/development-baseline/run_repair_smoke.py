"""Exercise the two repair outcomes through the Web API in temporary databases."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

import httpx
from fastapi.testclient import TestClient

from llm_web.web import create_app

SAMPLE = "hardcoded-credential-positive"


def completed(client: TestClient, url: str) -> dict:
    deadline = monotonic() + 490
    while monotonic() < deadline:
        task = client.get(url).raise_for_status().json()
        if task["status"] in {"succeeded", "failed"}:
            return task
        sleep(0.25)
    raise TimeoutError(f"Task did not finish: {url}")


def invalid_candidate(request: httpx.Request) -> httpx.Response:
    context = json.loads(json.loads(request.content)["messages"][1]["content"])
    source = context["files"]["app.py"].replace('api_token = "REDACTED"', "api_token =")
    content = json.dumps({"path": "app.py", "source": source})
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


def save_report(client: TestClient, url: str, path: Path) -> dict:
    report = client.get(url).raise_for_status().json()
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def run_case(output: Path, *, controlled_failure: bool) -> bool:
    name, mode = ("failed", "sast") if controlled_failure else ("approved", "hybrid")
    transport = httpx.MockTransport(invalid_candidate) if controlled_failure else None
    with TemporaryDirectory(prefix="llm-web-baseline-") as directory:
        app = create_app(Path(directory) / "jobs.sqlite3", transport=transport)
        with TestClient(app, base_url="http://localhost") as client:
            scan = client.post("/api/tasks", json={"sample_id": SAMPLE, "mode": mode})
            scan_url = f"/api/tasks/{scan.raise_for_status().json()['id']}"
            scan_task = completed(client, scan_url)
            save_report(client, f"{scan_url}/report", output / f"{name}-scan.json")
            finding = next((item for item in scan_task["findings"] if item["repairable"]), None)
            if finding is None:
                print(f"{name}: no repairable finding ({scan_task['error']})")
                return False
            repair = client.post(f"{scan_url}/repairs", json={"finding_id": finding["id"]})
            repair_url = f"/api/repairs/{repair.raise_for_status().json()['id']}"
            repaired = completed(client, repair_url)
            blocked = client.get(f"{repair_url}/patch").status_code == 409

            if not controlled_failure and repaired["status"] == "succeeded" and blocked:
                client.put(f"{repair_url}/review", json={"decision": "approved"}).raise_for_status()
                patch = client.get(f"{repair_url}/patch").raise_for_status()
                if patch.content != repaired["patch"].encode():
                    raise RuntimeError("Downloaded patch differs from the reviewed candidate.")
                (output / "approved.patch").write_bytes(patch.content)

            report = save_report(client, f"{repair_url}/report", output / f"{name}-repair.json")
            print(f"{name}: {report['task']['status']} / {report['task']['stage']}")
            if controlled_failure:
                return blocked and repaired["status"] == "failed" and repaired["stage"] == "syntax"
            return report["task"]["review"] == "approved"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="directory for the scan and repair artifacts")
    args = parser.parse_args()
    args.output.mkdir(parents=True)
    approved = run_case(args.output, controlled_failure=False)
    failed = run_case(args.output, controlled_failure=True)
    return 0 if approved and failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
