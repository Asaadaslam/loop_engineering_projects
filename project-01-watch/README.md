# Project 1 — Basic Watch Loop

> **Loop Engineering question:** Can the system repeatedly observe?

## What was built

A single file, `watch.py`, that enumerates every process it is allowed to see, applies
four deterministic heuristics, prints what it found, and stops cleanly on Ctrl+C. The
scan interval is configurable and defaults to 30 seconds.

## Why it exists

Before anything else can be true, the system has to be able to look at the machine
repeatedly without falling over and without changing anything. Everything in stages 2-8
is a refinement of this loop; none of it matters if this part is unreliable.

## The Loop Engineering concept

**The loop is the product.** Not the analysis, not the AI — the fact that it runs again,
and again, and survives being interrupted. A tool that runs once is a script.

## How to run it

```bash
python watch.py --once            # one scan, then exit
python watch.py --interval 30     # keep going until Ctrl+C
python watch.py --once --top 15   # show more of the CPU table
```

## Acceptance criteria

- [x] Runs continuously and performs repeated scans
- [x] Stops safely on Ctrl+C with a closing summary and no traceback
- [x] Produces useful process information: pid, name, exe, ppid, cpu, memory, cmdline, user
- [x] Never claims a triggered heuristic proves malware

## What changed from the previous project

Nothing — this is the first stage.

## What building it actually surfaced

**73 indicators on a clean machine.** The first version of the "random-looking name" rule
matched any 12-or-more-character alphanumeric name, so `msedgewebview2.exe`,
`SecurityHealthService.exe` and `RtkAudUService64.exe` were all flagged. Length is not
entropy. The rule was rewritten to look for actual absence of linguistic structure — a
hex blob, no vowels at all, or mostly digits — and the same scan then produced **1**
indicator.

**`ProgramData` is not a suspicious directory.** It flagged Windows Defender. The
user-writable rule was narrowed to Downloads, Desktop, Public and the recycle bin.

**Every CPU reading was 0.0.** psutil returns a meaningless first sample per process,
because a percentage needs two. The observer now primes, waits, then reads.

---

Part of the [Security Watcher Loop](../README.md). Read-only and advisory — it never
terminates, deletes, quarantines, or executes anything.
