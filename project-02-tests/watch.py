"""Project 2 — the same watch loop, now with detection separated from observation.

Behaviourally close to Project 1. The change that matters is structural: `detection`
no longer knows how to look at a machine, so it can be proven correct with mocked data.

Run:   python watch.py --once
Test:  pytest
"""

from __future__ import annotations

import argparse
import sys
import time

from detection import RuleConfig, detect_all
from models import NOT_PROOF
from observer import observe


def scan_once(cfg: RuleConfig, top: int, cpu_sample: float) -> int:
    started = time.time()
    snapshot = observe(cpu_sample=cpu_sample)
    findings = detect_all(snapshot.processes, cfg)

    print(f"\n─── scan {time.strftime('%Y-%m-%d %H:%M:%S')} "
          f"({time.time() - started:.2f}s) ───")
    print(f"processes observed: {snapshot.total_seen}   "
          f"with unreadable fields: {snapshot.unreadable}   indicators: {len(findings)}")

    busiest = sorted(snapshot.processes, key=lambda o: o.cpu_percent or 0.0, reverse=True)[:top]
    print(f"\ntop {top} by CPU:")
    print(f"  {'PID':>7}  {'NAME':<26} {'CPU%':>6} {'RSS MB':>8}  USER")
    for o in busiest:
        rss = f"{o.memory_rss / 1048576:.1f}" if o.memory_rss else "?"
        print(f"  {o.pid:>7}  {o.name[:26]:<26} {o.cpu_percent or 0.0:>6.1f} "
              f"{rss:>8}  {o.username or '?'}")

    actionable = [(o, i) for o, i in findings if i.severity != "info"]
    if actionable:
        print(f"\n{len(actionable)} indicator(s) — worth a human look, not a verdict:")
        for obs, ind in actionable:
            print(f"  [{ind.severity.upper():<6}] {ind.rule_id}: {ind.title}")
            print(f"           {ind.evidence}")
            if obs.cmdline:
                print(f"           cmdline: {obs.cmdline[:120]}")
        print(f"\n  {NOT_PROOF}")
    else:
        print("\nno actionable indicators this scan.")

    gaps = len(findings) - len(actionable)
    if gaps:
        print(f"({gaps} evidence gap(s) recorded — processes we were not allowed to read.)")
    return len(actionable)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Project 2 — watcher with a testable detector")
    parser.add_argument("--interval", type=int, default=30, help="seconds between scans")
    parser.add_argument("--once", action="store_true", help="scan once and exit")
    parser.add_argument("--top", type=int, default=8, help="rows in the CPU table")
    parser.add_argument("--cpu-sample", type=float, default=0.3,
                        help="seconds to wait between CPU samples (0 disables)")
    args = parser.parse_args(argv)

    if args.interval < 1:
        parser.error("--interval must be at least 1 second")

    cfg = RuleConfig.from_environment()
    print("Security Watcher — Project 2 (read-only)")
    print(f"interval: {args.interval}s   rules: {len(__import__('detection').RULES)}   "
          f"temp dirs: {', '.join(cfg.temp_dirs)}")
    print("Ctrl+C to stop.")

    cycles = 0
    try:
        while True:
            scan_once(cfg, args.top, args.cpu_sample)
            cycles += 1
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print(f"\n\nstopped by operator after {cycles} scan(s). "
              f"Nothing on this machine was modified.")
        return 0

    print(f"\ncompleted {cycles} scan(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
