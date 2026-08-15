# Project 5 — Reusable Security Routine

> **Loop Engineering question:** Can the workflow become reusable?

## What was built

`routine.py` with `security_watch(config) -> CycleResult`, and `reporting.py` which
writes one timestamped JSON report per cycle and prints the human summary.

## Why it exists

Project 4's flow worked but existed only inside a CLI handler. You could not call it
from a test, from an event handler, or twice in a row. Making it one function is what
lets stages 6, 7 and 8 exist at all.

## The Loop Engineering concept

**A loop body you can call is a loop body you can test.** `observe_fn` and `backend` are
injected, so the entire workflow runs end to end over synthetic processes and canned AI
responses — which is exactly how the Project 8 acceptance scenario drives it.

## How to run it

```bash
pytest                                  # 120 tests
python run.py --offline scan
python run.py watch --interval 30
python run.py report --last
```

## Acceptance criteria

- [x] One routine executes the complete workflow
- [x] The routine is safe to run repeatedly
- [x] reports/ gains exactly one timestamped JSON report per cycle
- [x] Nothing outside the working directory is ever written

## What changed from the previous project

The inline flow became `security_watch()`. Reports moved to disk under a versioned
schema. A `run.py` CLI with `scan` / `watch` / `report` replaced the single-purpose
script.

## What building it actually surfaced

Two cycles inside the same second collided on a filename and one report silently
overwrote the other. Report writing now finds a free name before writing.

The report is written **before** state is saved, so a crash between the two still leaves
the operator this cycle's evidence. And a test asserts the workdir only ever contains
`state.json`, `progress.md` and `reports/` — the read-only claim, checked rather than
promised.

---

Part of the [Security Watcher Loop](../README.md). Read-only and advisory — it never
terminates, deletes, quarantines, or executes anything.
