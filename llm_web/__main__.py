import argparse
import json
import sys
from pathlib import Path

from .scanner import ScanError, scan_project


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m llm_web")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan a local Python project")
    scan.add_argument("project", type=Path)
    args = parser.parse_args()

    try:
        report = scan_project(args.project)
    except ScanError as error:
        print(f"扫描失败：{error}", file=sys.stderr)
        return 1

    json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
