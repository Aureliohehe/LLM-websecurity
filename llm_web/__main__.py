import argparse
import json
import sys
from pathlib import Path

import httpx

from .detection import MODES, detect
from .evaluation import DEFAULT_FREEZE, evaluate, freeze_evaluation
from .repair import repair
from .samples import SPLITS
from .scanner import ScanError


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m llm_web")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="review a local Python project")
    scan.add_argument("project", type=Path)
    scan.add_argument("--mode", choices=MODES, default="sast")
    batch = commands.add_parser("evaluate", help="evaluate a registered sample split")
    batch.add_argument("--mode", choices=("all", *MODES), default="all")
    batch.add_argument("--split", choices=SPLITS, default="development")
    batch.add_argument("--freeze-file", type=Path, default=DEFAULT_FREEZE)
    batch.add_argument("--check-only", action="store_true", help="verify an evaluation freeze without running detection")
    freeze = commands.add_parser("freeze-evaluation", help="record the checked evaluation split and configuration")
    freeze.add_argument("--output", type=Path, default=DEFAULT_FREEZE)
    fix = commands.add_parser("repair", help="generate and verify a candidate patch for one finding")
    fix.add_argument("project", type=Path)
    fix.add_argument("--report", type=Path, required=True)
    fix.add_argument("--finding-index", type=int, default=0)
    fix.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    try:
        if args.command == "scan":
            report = detect(args.project, args.mode).report
            exit_code = 0
        elif args.command == "evaluate":
            report = evaluate(
                MODES if args.mode == "all" else (args.mode,), split=args.split,
                freeze_path=args.freeze_file, check_only=args.check_only,
            )
            exit_code = int(not args.check_only and any(mode["failed"] for mode in report["summary"].values()))
        elif args.command == "freeze-evaluation":
            report = freeze_evaluation(args.output)
            exit_code = 0
        else:
            if args.output_dir.resolve().is_relative_to(args.project.resolve()):
                raise ScanError("修复输出目录须位于样本目录之外。")
            try:
                args.output_dir.mkdir()
            except OSError as error:
                raise ScanError("无法创建修复输出目录，请指定一个新的目录。") from error
            with httpx.Client() as client:
                result = repair(args.project, args.report, args.finding_index, client=client)
            report = result.report
            try:
                if result.patch is not None:
                    (args.output_dir / "candidate.patch").write_text(result.patch, encoding="utf-8", newline="\n")
                (args.output_dir / "repair.json").write_text(
                    json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
                )
            except OSError as error:
                raise ScanError("无法写入修复结果。") from error
            exit_code = int(report["status"] != "pending_review")
    except ScanError as error:
        print(f"扫描失败：{error}", file=sys.stderr)
        return 1

    json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
    print()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
