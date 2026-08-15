# Project 3 — Persistent Memory

> **Loop Engineering question:** Can it remember?

## What was built

`memory.py`: an atomically-written JSON state file, identity and characteristic hashing,
NEW / KNOWN / CHANGED classification, a cooldown that stops an unchanged indicator
re-alerting, and an append-only `progress.md`.

## Why it exists

A watcher without memory re-discovers the world every 30 seconds. It cannot tell you
what is *new*, which is the only question that matters, and it will re-report the same
finding forever until you stop reading its output.

## The Loop Engineering concept

**State is what turns a script into an agent.** Everything downstream — what to send to
an AI, what to alert on, what to suppress — is derived from the difference between now
and last time.

## How to run it

```bash
pytest
python watch.py --once     # first run: everything is NEW
python watch.py --once     # second run: everything is KNOWN
```

## Acceptance criteria

- [x] State survives program restarts
- [x] Previous observations are available to later runs
- [x] Repeated unchanged activity stops generating duplicate alerts
- [x] progress.md records the agent's progression

## What changed from the previous project

New `memory.py`; `watch.py` now loads state, classifies, suppresses, and saves. Alerts
carry a NEW / CHANGED / known marker and a CHANGED process shows its previous path.

## What building it actually surfaced

**97 of 300 processes reported CHANGED ten seconds apart.** Two bugs, one symptom.

Identity is `(name, username)`, which one process family shares — thirty
`msedgewebview2.exe` instances collapse onto one identity. State stored a *single*
characteristics value per identity, so each instance overwrote the last and the whole
family flapped every scan. State now holds a bounded *set* of instance shapes.

Second, the characteristics hash included `cmdline`, and browsers embed per-launch
handles and GUIDs in their arguments. Command line is now evidence, not a fingerprint —
it still reaches the analyst, it just no longer decides what counts as drift.

After both fixes the same two runs report 299 NEW then 299 KNOWN, 0 CHANGED.

---

Part of the [Security Watcher Loop](../README.md). Read-only and advisory — it never
terminates, deletes, quarantines, or executes anything.
