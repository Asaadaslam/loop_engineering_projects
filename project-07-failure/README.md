# Project 7 — Failure and Recovery

> **Loop Engineering question:** Can the autonomous system survive failure?

## What was built

`failures.py`: nine injectable faults covering every failure mode the requirement names,
plus a `routine.py` where every stage is wrapped so a failure is detected, recorded,
recovered from where safe, and carried into the report.

## Why it exists

An unattended agent is only trustworthy if you know what it does when things break. The
dangerous outcome is not a crash — it is a scan that quietly reports OK after failing.

## The Loop Engineering concept

**Recovery is a feature, and features need tests.** Every fault is reproducible from an
environment variable, so the recovery path is exercised deterministically and no
genuinely hostile process ever has to be created.

## How to run it

```bash
pytest                                              # 190 tests
python run.py selftest                              # all nine faults, tabulated
python run.py --simulate-failure groq_unavailable scan
WATCHER_FAULT=state_corrupt python run.py scan
```

## Acceptance criteria

- [x] The watcher survives recoverable errors
- [x] Failures are recorded in state and in the report
- [x] AI or network failure does not destroy local observations
- [x] Uncertainty never becomes a false HIGH-confidence conclusion

## What changed from the previous project

Every stage of `security_watch()` is now individually wrapped. `build_snapshot` is
defensive against malformed records. `run.py` gains `--simulate-failure` and `selftest`.

## What building it actually surfaced

**Two faults produced a falsely clean scan.** `missing_exe` and `unexpected_process_data`
degrade the observation without raising anything, so nothing was recorded and the cycle
reported OK — the exact failure the requirement warns about.

Degradation that does not raise has to be *measured*. The observer now counts records
whose fields are present but the wrong type (distinct from merely unreadable), and the
routine records an observe-stage failure for any malformed record, or when executable
paths are unreadable for more than 25% of processes. The threshold is calibrated against
a real unprivileged run: **1.0% exe unreadable, 0 malformed**.

`selftest` now shows all nine faults surviving and all nine correctly refusing to report
a clean scan.

---

Part of the [Security Watcher Loop](../README.md). Read-only and advisory — it never
terminates, deletes, quarantines, or executes anything.
