"""Project 5 — one reusable routine, driven by a small CLI.

Project 4 spelled the whole workflow out inline. Here it is a single call:

    result = security_watch(config)

Run:   python run.py scan --offline
       python run.py watch --interval 30
       python run.py report --last
Test:  pytest
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from reporting import latest_report, print_summary
from routine import WatchConfig, security_watch

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REVIEW = 0, 1, 2, 3


def config_from_args(args) -> WatchConfig:
    return WatchConfig(
        workdir=args.workdir,
        interval_seconds=getattr(args, "interval", 30),
        cooldown_hours=args.cooldown_hours,
        cpu_sample=args.cpu_sample,
        offline=args.offline,
    )


def exit_code_for(status: str) -> int:
    return EXIT_OK if status == "OK" else EXIT_REVIEW


def cmd_scan(args) -> int:
    result = security_watch(config_from_args(args))
    if args.json:
        print(json.dumps(result.report, indent=2, default=str))
    else:
        print_summary(result.report)
        print(f"\nreport: {result.report_path}")
    return exit_code_for(result.status)


def cmd_watch(args) -> int:
    config = config_from_args(args)
    print("Security Watcher — Project 5 (read-only, advisory)")
    print(f"workdir: {config.resolved_workdir()}   interval: {args.interval}s")
    print("Ctrl+C to stop.")

    cycles, last_status = 0, "OK"
    try:
        while True:
            result = security_watch(config)
            print_summary(result.report)
            last_status = result.status
            cycles += 1
            if args.max_cycles and cycles >= args.max_cycles:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print(f"\n\nstopped by operator after {cycles} cycle(s). State is saved. "
              f"Nothing on this machine was modified.")
        return EXIT_OK

    print(f"\ncompleted {cycles} cycle(s).")
    return exit_code_for(last_status)


def cmd_report(args) -> int:
    path = Path(args.name) if args.name else latest_report(args.workdir)
    if path is None or not Path(path).exists():
        print("no report found — run a scan first.", file=sys.stderr)
        return EXIT_ERROR
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_summary(report)
        print(f"\nfile: {path}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="run.py",
                                     description="Project 5 — reusable security routine")
    parser.add_argument("--workdir", type=Path, default=Path("watcher-data"))
    parser.add_argument("--cooldown-hours", type=int, default=24)
    parser.add_argument("--cpu-sample", type=float, default=0.3)
    parser.add_argument("--offline", action="store_true", help="skip both AI stages")
    parser.add_argument("--json", action="store_true", help="machine-readable output")

    subs = parser.add_subparsers(dest="command", required=True)
    subs.add_parser("scan", help="run one complete cycle and exit").set_defaults(fn=cmd_scan)

    watch = subs.add_parser("watch", help="repeat the cycle on a heartbeat")
    watch.add_argument("--interval", type=int, default=30)
    watch.add_argument("--max-cycles", type=int, default=0, help="0 means run until stopped")
    watch.set_defaults(fn=cmd_watch)

    report = subs.add_parser("report", help="print a saved report")
    report.add_argument("--last", action="store_true", default=True)
    report.add_argument("--name", help="path to a specific report file")
    report.set_defaults(fn=cmd_report)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except KeyboardInterrupt:
        print("\ninterrupted.", file=sys.stderr)
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
