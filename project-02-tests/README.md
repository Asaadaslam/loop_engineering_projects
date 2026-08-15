# Project 2 — Deterministic Security Tests

> **Loop Engineering question:** Can it prove its detection logic works?

## What was built

The detector split out of the observer: `models.py` (shared shapes, no dependencies),
`observer.py` (the only module that imports psutil), `detection.py` (pure rule functions),
and a 35-test suite driven entirely by mocked process dictionaries.

## Why it exists

"The AI says it works" is not evidence. Neither is "it ran and didn't crash." A
detection rule is a claim about the world, and a claim you cannot test is a claim you
cannot trust — especially one that will later be fed to a model that is happy to agree
with you.

## The Loop Engineering concept

**Verification has to be independent of the thing being verified.** The rules were moved
somewhere they cannot touch psutil, the clock, the network, or the disk, which is what
makes them provable from a dictionary rather than a live machine.

## How to run it

```bash
pytest                 # 35 tests
python watch.py --once
```

## Acceptance criteria

- [x] The suite runs with one command and passes
- [x] Every rule has a positive and a negative test with a stated expected result
- [x] A detection change that breaks expected behaviour fails the suite
- [x] No test creates a real suspicious process

## What changed from the previous project

Detection moved out of `watch.py` into its own module and grew a fifth rule
(`missing-executable-path`, severity `info` — an evidence gap, not a suspicion).
`RuleConfig` makes temp directories an injected parameter, so a test can assert on a
Windows path while running anywhere.

## What building it actually surfaced

**The system-binary rule never fired.** It compared an absolute path against a directory
*fragment* with `startswith`, so `C:\Windows\System32\svchost.exe` never matched
`\windows\system32` — the drive letter got in the way. The negative test caught it
immediately; on a live machine it would have failed silently forever.

The suite also carries the requirement document's two worked examples verbatim, and six
real Windows binary names as regression pins against the Project 1 false-positive storm.

---

Part of the [Security Watcher Loop](../README.md). Read-only and advisory — it never
terminates, deletes, quarantines, or executes anything.
