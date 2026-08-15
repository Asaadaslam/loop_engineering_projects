"""Project 3 — the watcher now remembers.

New here: state.json survives restarts, every observation is classified NEW / KNOWN /
CHANGED, and an unchanged indicator stops re-alerting after the first report.

Run:   python watch.py --once
       python watch.py --once            # again: everything is now KNOWN
Test:  pytest
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from detection import RuleConfig, detect
from memory import (
    CHANGED,
    NEW,
    append_progress,
    identity_of,
    load_state,
    save_state,
    summarise,
    utcnow,
)
from models import NOT_PROOF
from observer import observe


def scan_once(workdir: Path, cfg: RuleConfig, cpu_sample: float, cooldown: int) -> int:
    started = time.time()
    loaded = load_state(workdir)
    state = loaded.state
    if loaded.failure:
        print(f"SCAN NOTE\n  Reason: {loaded.failure['reason']}\n"
              f"  Action: {loaded.failure['action']}")
        state.add_failure(loaded.failure)

    snapshot = observe(cpu_sample=cpu_sample)
    classifications = state.classify(snapshot.processes)
    counts = summarise(classifications)

    reported, suppressed = [], 0
    for c in classifications:
        for indicator in detect(c.observation, cfg):
            if state.should_report(c.identity, indicator.rule_id, cooldown_hours=cooldown):
                reported.append((c, indicator))
            else:
                suppressed += 1

    state.record_scan(classifications)
    save_state(workdir, state)

    actionable = [(c, i) for c, i in reported if i.severity != "info"]
    print(f"\n─── scan {time.strftime('%Y-%m-%d %H:%M:%S')} "
          f"(#{state.scan_count}, {time.time() - started:.2f}s) ───")
    print(f"observed {snapshot.total_seen}   "
          f"new {counts[NEW]}   changed {counts[CHANGED]}   known {counts['KNOWN']}")
    print(f"indicators reported {len(actionable)}   suppressed as unchanged {suppressed}")

    if actionable:
        print("\nworth a human look, not a verdict:")
        for c, ind in actionable:
            marker = c.change_type if c.change_type != "KNOWN" else "known"
            print(f"  [{ind.severity.upper():<6}] [{marker:<7}] {ind.rule_id}: {ind.title}")
            print(f"           {ind.evidence}")
            if c.change_type == CHANGED and c.previous_exe:
                print(f"           previously at: {c.previous_exe}")
        print(f"\n  {NOT_PROOF}")
    else:
        print("\nnothing new to report.")

    append_progress(
        workdir,
        f"{utcnow()} · scan #{state.scan_count} · observed {snapshot.total_seen} · "
        f"new {counts[NEW]} · changed {counts[CHANGED]} · "
        f"reported {len(actionable)} · suppressed {suppressed}",
    )
    return len(actionable)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Project 3 — watcher with persistent memory")
    parser.add_argument("--interval", type=int, default=30, help="seconds between scans")
    parser.add_argument("--once", action="store_true", help="scan once and exit")
    parser.add_argument("--workdir", type=Path, default=Path("watcher-data"),
                        help="where state.json, progress.md and reports live")
    parser.add_argument("--cooldown-hours", type=int, default=24,
                        help="how long an unchanged indicator stays suppressed")
    parser.add_argument("--cpu-sample", type=float, default=0.3)
    args = parser.parse_args(argv)

    if args.interval < 1:
        parser.error("--interval must be at least 1 second")

    workdir = args.workdir.resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    cfg = RuleConfig.from_environment()

    print("Security Watcher — Project 3 (read-only)")
    print(f"workdir: {workdir}")
    print(f"interval: {args.interval}s   cooldown: {args.cooldown_hours}h")
    print("Ctrl+C to stop.")

    cycles = 0
    try:
        while True:
            scan_once(workdir, cfg, args.cpu_sample, args.cooldown_hours)
            cycles += 1
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print(f"\n\nstopped by operator after {cycles} scan(s). State is saved. "
              f"Nothing on this machine was modified.")
        return 0

    print(f"\ncompleted {cycles} scan(s). State in {workdir / 'state.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
