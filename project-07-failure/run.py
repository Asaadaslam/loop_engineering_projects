"""Project 7 — failure and recovery.

Every failure mode the requirement names can be reproduced on demand:

    python run.py --simulate-failure groq_unavailable scan
    WATCHER_FAULT=state_corrupt python run.py scan
    python run.py selftest              (runs all nine, offline, and reports)

The claim being demonstrated is narrow: the watcher survives, records what broke,
recovers where recovery is safe, keeps the local observations, and never lets a scan
it could not trust look like a clean one.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from events import HEARTBEAT, EventLoop, default_sources
from failures import FAULTS, FaultInjector
from reporting import latest_report, print_summary
from routine import WatchConfig, security_watch

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REVIEW = 0, 1, 2, 3


def config_from_args(args, fault: str | None = None) -> WatchConfig:
    return WatchConfig(
        workdir=args.workdir,
        cooldown_hours=args.cooldown_hours,
        cpu_sample=args.cpu_sample,
        offline=args.offline,
        faults=FaultInjector.from_environment(fault or args.simulate_failure),
    )


def exit_code_for(status: str) -> int:
    return EXIT_OK if status == "OK" else EXIT_REVIEW


def cmd_scan(args) -> int:
    result = security_watch(config_from_args(args), event_source=HEARTBEAT)
    if args.json:
        print(json.dumps(result.report, indent=2, default=str))
    else:
        print_summary(result.report)
        print(f"\nreport: {result.report_path or '(could not be written)'}")
    return exit_code_for(result.status)


def cmd_watch(args) -> int:
    config = config_from_args(args)
    print(f"heartbeat mode — every {args.interval}s. Ctrl+C to stop.")
    cycles, last = 0, "OK"
    try:
        while True:
            result = security_watch(config, event_source=HEARTBEAT)
            print_summary(result.report)
            last, cycles = result.status, cycles + 1
            if args.max_cycles and cycles >= args.max_cycles:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print(f"\n\nstopped after {cycles} cycle(s). Nothing was modified.")
        return EXIT_OK
    return exit_code_for(last)


def cmd_events(args) -> int:
    config = config_from_args(args)
    last = {"status": "OK"}

    def on_event(event) -> None:
        print(f"\n>>> EVENT [{event.kind}] {event.detail}")
        result = security_watch(config, event_source=event.kind)
        print_summary(result.report)
        last["status"] = result.status

    loop = EventLoop(default_sources(Path(args.trigger)), poll_seconds=args.poll)
    print(f"event mode — touch {args.trigger} to wake the agent. Ctrl+C to stop.\n")
    try:
        fired = loop.run(on_event, max_events=args.max_events, max_polls=args.max_polls)
    except KeyboardInterrupt:
        print(f"\n\nstopped after {loop.polls} poll(s).")
        return EXIT_OK
    print(f"\n{loop.polls} poll(s), {fired} event(s).")
    return exit_code_for(last["status"])


def cmd_selftest(args) -> int:
    """Run every documented fault and report how the system behaved under each."""
    print("failure self-test — every documented fault, injected deterministically.")
    print("(offline: the AI stages are stubbed out except where the fault is about them)\n")

    args.offline = False
    rows, all_survived = [], True

    for fault in sorted(FAULTS):
        workdir = Path(args.workdir) / "selftest" / fault
        try:
            result = security_watch(
                WatchConfig(workdir=workdir, cpu_sample=0.0,
                            faults=FaultInjector(fault), offline=True),
                event_source="selftest",
            )
            survived = True
            status, failures = result.status, len(result.failures)
            stages = ",".join(sorted({f["stage"] for f in result.failures})) or "-"
            kept = "yes" if result.report["observations"]["total"] > 0 else "no"
        except Exception as exc:  # a crash here is the thing this command exists to catch
            survived, all_survived = False, False
            status, failures, stages, kept = f"CRASHED: {exc}", 0, "-", "-"

        rows.append((fault, "survived" if survived else "CRASHED", status, failures,
                     stages, kept))

    width = max(len(r[0]) for r in rows)
    print(f"  {'FAULT':<{width}}  {'OUTCOME':<9}  {'STATUS':<19}  {'#F':>2}  "
          f"{'STAGES':<22}  OBSERVED")
    for fault, outcome, status, failures, stages, kept in rows:
        print(f"  {fault:<{width}}  {outcome:<9}  {status:<19}  {failures:>2}  "
              f"{stages:<22}  {kept}")

    clean = [r for r in rows if r[2] == "OK"]
    print(f"\n  {len(rows)} fault(s) injected · {len(rows) - len(clean)} correctly refused "
          f"to report a clean scan")
    if clean:
        print(f"  !! {len(clean)} fault(s) produced a falsely clean scan: "
              f"{', '.join(r[0] for r in clean)}")
    return EXIT_OK if all_survived and not clean else EXIT_ERROR


def cmd_report(args) -> int:
    path = Path(args.name) if args.name else latest_report(args.workdir)
    if path is None or not Path(path).exists():
        print("no report found — run a scan first.", file=sys.stderr)
        return EXIT_ERROR
    print_summary(json.loads(Path(path).read_text(encoding="utf-8")))
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="run.py", description="Project 7 — failure and recovery")
    parser.add_argument("--workdir", type=Path, default=Path("watcher-data"))
    parser.add_argument("--cooldown-hours", type=int, default=24)
    parser.add_argument("--cpu-sample", type=float, default=0.3)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--simulate-failure", choices=sorted(FAULTS), default=None,
                        help="inject a failure mode (also settable via WATCHER_FAULT)")

    subs = parser.add_subparsers(dest="command", required=True)
    subs.add_parser("scan").set_defaults(fn=cmd_scan)

    watch = subs.add_parser("watch")
    watch.add_argument("--interval", type=int, default=30)
    watch.add_argument("--max-cycles", type=int, default=0)
    watch.set_defaults(fn=cmd_watch)

    events = subs.add_parser("events")
    events.add_argument("--poll", type=float, default=5.0)
    events.add_argument("--trigger", default="watcher-data/trigger")
    events.add_argument("--max-events", type=int, default=0)
    events.add_argument("--max-polls", type=int, default=0)
    events.set_defaults(fn=cmd_events)

    subs.add_parser("selftest", help="inject every fault and report").set_defaults(fn=cmd_selftest)

    report = subs.add_parser("report")
    report.add_argument("--last", action="store_true", default=True)
    report.add_argument("--name")
    report.set_defaults(fn=cmd_report)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except ValueError as exc:
        print(f"usage error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("\ninterrupted.", file=sys.stderr)
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
