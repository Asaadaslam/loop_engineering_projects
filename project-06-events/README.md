# Project 6 — Event-Driven Watching

> **Loop Engineering question:** Can an event wake the system?

## What was built

`events.py` with two read-only sources — a watched trigger file's mtime, and a cheap
process-snapshot hash — plus an `EventLoop` that polls them and hands back events without
knowing anything about the workflow.

## Why it exists

A heartbeat asks "has anything changed?" every N seconds and pays for a full scan to
find out. On an idle machine that is almost all waste.

## The Loop Engineering concept

**Heartbeat and event are not styles, they are costs.** Measured on this machine:

| | cost | per idle hour |
|---|---|---|
| cheap event poll (name+exe) | ~68–110 ms | 79 s at a 5s poll |
| full scan cycle | ~7.4–9.2 s | 889 s at a 30s heartbeat |

Same coverage. The event path only pays for a scan when something actually changed —
`python run.py compare` measures both on your hardware.

## How to run it

```bash
pytest
python run.py compare                      # measure the gap here
python run.py events --poll 5              # then touch watcher-data/trigger
python run.py events --max-events 1
```

## Acceptance criteria

- [x] An external event demonstrably triggers the workflow
- [x] The event handler is read-only
- [x] No kernel-level or filesystem-driver complexity is introduced
- [x] An unchanged system produces no cycle and no cost

## What changed from the previous project

New `events.py` and `cheap_snapshot_hash()`. Reports now record which source woke the
cycle. `run.py` gains `events` and `compare`.

## What building it actually surfaced

Benchmarking picked the poll's attribute list: `['name','exe']` costs 68 ms, but adding
`create_time` costs **1,429 ms** — 20x more, for a field the hash does not need.

The trigger-file handler never writes, moves, or truncates the file it watches; a test
asserts the content, mtime and size are all unchanged after five polls, and that no new
file appears beside it. The last-seen mtime lives in memory, so an unchanged file never
re-fires.

---

Part of the [Security Watcher Loop](../README.md). Read-only and advisory — it never
terminates, deletes, quarantines, or executes anything.
