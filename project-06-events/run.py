"""Project 6 — heartbeat and event, side by side.

    heartbeat:  wait 30s  ->  full scan (~9s)          ->  usually finds nothing
    event:      poll 5s   ->  cheap hash (~68ms)       ->  scan ONLY when it changed

Run:   python run.py events --max-events 2
       python run.py compare            (measures the two costs on this machine)
       python run.py scan --offline
Test:  pytest
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from events import HEARTBEAT, EventLoop, default_sources
from observer import cheap_snapshot_hash
from reporting import latest_report, print_summary
from routine import WatchConfig, security_watch

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REVIEW = 0, 1, 2, 3


def config_from_args(args) -> WatchConfig:
    return WatchConfig(
        workdir=args.workdir,
        cooldown_hours=args.cooldown_hours,
        cpu_sample=args.cpu_sample,
        offline=args.offline,
    )


def exit_code_for(status: str) -> int:
    return EXIT_OK if status == "OK" else EXIT_REVIEW


def cmd_scan(args) -> int:
    result = security_watch(config_from_args(args), event_source=HEARTBEAT)
    print_summary(result.report) if not args.json else print(
        json.dumps(result.report, indent=2, default=str))
    return exit_code_for(result.status)


def cmd_watch(args) -> int:
    config = config_from_args(args)
    print(f"heartbeat mode — a full cycle every {args.interval}s. Ctrl+C to stop.")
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
    """Wake only when something actually happens."""
    config = config_from_args(args)
    trigger = Path(args.trigger)
    last = {"status": "OK"}

    print("event mode — the agent sleeps until something changes.")
    print(f"  trigger file : {trigger}   (touch it to wake the agent)")
    print(f"  snapshot poll: every {args.poll}s, ~68ms per poll")
    print("Ctrl+C to stop.\n")

    def on_event(event) -> None:
        print(f"\n>>> EVENT [{event.kind}] {event.detail}")
        result = security_watch(config, event_source=event.kind)
        print_summary(result.report)
        last["status"] = result.status

    loop = EventLoop(default_sources(trigger), poll_seconds=args.poll)
    try:
        fired = loop.run(on_event, max_events=args.max_events, max_polls=args.max_polls)
    except KeyboardInterrupt:
        print(f"\n\nstopped after {loop.polls} poll(s). Nothing was modified.")
        return EXIT_OK

    print(f"\n{loop.polls} poll(s), {fired} event(s), "
          f"{fired} cycle(s) — the other {loop.polls - fired} polls cost nothing.")
    return exit_code_for(last["status"])


def cmd_compare(args) -> int:
    """Measure the two costs on this machine. The gap is the whole lesson."""
    print("measuring on this host...\n")

    start = time.time()
    cheap_snapshot_hash()
    poll_cost = time.time() - start

    start = time.time()
    result = security_watch(config_from_args(args), event_source="heartbeat")
    scan_cost = time.time() - start

    print(f"  cheap event poll : {poll_cost * 1000:8.1f} ms")
    print(f"  full scan cycle  : {scan_cost * 1000:8.1f} ms")
    print(f"  ratio            : {scan_cost / poll_cost:8.1f}x\n")

    per_hour_heartbeat = 3600 / max(args.interval, 1) * scan_cost
    per_hour_event = 3600 / max(args.poll, 1) * poll_cost
    print(f"  heartbeat every {args.interval}s : {per_hour_heartbeat:7.1f} s of work per idle hour")
    print(f"  event poll every {args.poll}s     : {per_hour_event:7.1f} s of work per idle hour")
    print("\n  Same coverage. The event path only pays for a scan when something changed.")
    return exit_code_for(result.status)


def cmd_report(args) -> int:
    path = Path(args.name) if args.name else latest_report(args.workdir)
    if path is None or not Path(path).exists():
        print("no report found — run a scan first.", file=sys.stderr)
        return EXIT_ERROR
    print_summary(json.loads(Path(path).read_text(encoding="utf-8")))
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="run.py", description="Project 6 — event-driven watching")
    parser.add_argument("--workdir", type=Path, default=Path("watcher-data"))
    parser.add_argument("--cooldown-hours", type=int, default=24)
    parser.add_argument("--cpu-sample", type=float, default=0.3)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--json", action="store_true")

    subs = parser.add_subparsers(dest="command", required=True)
    subs.add_parser("scan").set_defaults(fn=cmd_scan)

    watch = subs.add_parser("watch", help="heartbeat mode")
    watch.add_argument("--interval", type=int, default=30)
    watch.add_argument("--max-cycles", type=int, default=0)
    watch.set_defaults(fn=cmd_watch)

    events = subs.add_parser("events", help="event-driven mode")
    events.add_argument("--poll", type=float, default=5.0)
    events.add_argument("--trigger", default="watcher-data/trigger",
                        help="touch this file to wake the agent")
    events.add_argument("--max-events", type=int, default=0)
    events.add_argument("--max-polls", type=int, default=0)
    events.set_defaults(fn=cmd_events)

    compare = subs.add_parser("compare", help="measure heartbeat vs event cost here")
    compare.add_argument("--interval", type=int, default=30)
    compare.add_argument("--poll", type=float, default=5.0)
    compare.set_defaults(fn=cmd_compare)

    report = subs.add_parser("report")
    report.add_argument("--last", action="store_true", default=True)
    report.add_argument("--name")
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
