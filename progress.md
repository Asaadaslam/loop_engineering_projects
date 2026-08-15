# Security Watcher Loop — Progress

The agent's own progress log. Each stage records what was built, what it proved, and what
it surfaced that was not visible from the stage before.

Per-run cycle logs are written to `<workdir>/progress.md` by the running agent — this
file is the build-level record.

---

## Stage 1 — Basic Watch Loop · `project-01-watch/`

**Built.** Single-file `watch.py`: read-only process enumeration, four heuristics,
configurable interval, clean Ctrl+C exit.

**Proved.** The loop runs repeatedly, stops safely, and reports pid / name / exe / ppid /
cpu / memory / cmdline / user.

**Surfaced.**
- The "random-looking name" rule matched any 12+ character alphanumeric name. It flagged
  `msedgewebview2.exe`, `SecurityHealthService.exe`, `RtkAudUService64.exe` and 60 more —
  **73 indicators on a clean machine**. Length is not entropy. Rewritten to detect the
  absence of linguistic structure (hex blob / no vowels / mostly digits) → **1 indicator**.
- The user-writable-directory rule flagged `C:\ProgramData\...\MsMpEng.exe` — Windows
  Defender. Narrowed to Downloads, Desktop, Public, recycle bin.
- Every CPU figure was `0.0`: psutil's first per-process sample is meaningless by design.
  The observer now primes, waits, then reads.

---

## Stage 2 — Deterministic Security Tests · `project-02-tests/`

**Built.** `models.py` / `observer.py` / `detection.py` split, plus 35 tests over mocked
process dictionaries. `RuleConfig` injects temp directories so tests are host-independent.

**Proved.** Every rule has a positive and a negative case. A structural test enumerates
the rule registry, so adding a rule without both cases fails the suite.

**Surfaced.**
- **The system-binary impersonation rule could never fire.** It compared an absolute path
  against a directory fragment using `startswith`, so `C:\Windows\System32\svchost.exe`
  never matched `\windows\system32` — the drive letter defeated it. Caught by the negative
  test on the first run; on a live machine it would have failed silently forever.
- Six real Windows binary names are now regression pins against the Stage 1 storm.

---

## Stage 3 — Persistent Memory · `project-03-memory/`

**Built.** `memory.py`: atomic JSON state, identity + characteristics hashing,
NEW/KNOWN/CHANGED, alert cooldown, append-only `progress.md`.

**Proved.** State survives restarts; a second run recognises everything as KNOWN; an
unchanged indicator is suppressed after its first report.

**Surfaced.**
- **97 of 300 processes reported CHANGED ten seconds apart.** Two bugs behind one symptom:
  1. Identity is `(name, username)`, which one process *family* shares — thirty
     `msedgewebview2.exe` instances collapse onto one identity. State stored a single
     characteristics value, so each instance overwrote the last and the family flapped
     every scan. Now a bounded **set** of instance shapes per identity.
  2. The characteristics hash included `cmdline`, and browsers embed per-launch handles
     and GUIDs in their arguments. Command line is now **evidence, not a fingerprint**.
- After both fixes: 299 NEW → 299 KNOWN, 0 CHANGED.

---

## Stage 4 — Maker / Checker · `project-04-maker-checker/`

**Built.** `ai.py` (evidence selection, redaction, two strict-schema Groq stages) and
`boundary.py` (the deterministic human-review boundary).

**Proved.** The first AI response is never authoritative. The checker runs on a different
model with a different prompt and cannot see the analyst's prompt. 100 tests, no network.

**Surfaced.**
- The downgrade-only rule is **enforced in code**, not requested in a prompt:
  `final = min(analyst, checker)`. A checker that tries to escalate is clamped *and* the
  attempt becomes a reason for human review.
- Schema validation runs on top of Groq's strict mode rather than trusting it. A
  schema-invalid response is a recorded failure, never a half-populated assessment.
- Offline runs report confidence **0.0** — deterministic rules found something, but
  nothing reasoned about it, and saying otherwise would be the exact false-confidence
  failure the requirement warns against.

---

## Stage 5 — Reusable Routine · `project-05-routine/`

**Built.** `security_watch(config) -> CycleResult`, `reporting.py`, versioned JSON reports,
a `scan`/`watch`/`report` CLI.

**Proved.** One call runs the whole workflow; it is safe to run repeatedly; a test asserts
the workdir only ever contains `state.json`, `progress.md` and `reports/`.

**Surfaced.**
- Two cycles inside the same second collided on a report filename and one silently
  overwrote the other. Report writing now finds a free name first.
- The report is written **before** state is saved, so a crash between the two still leaves
  the operator this cycle's evidence.

---

## Stage 6 — Event-Driven Watching · `project-06-events/`

**Built.** `events.py` — trigger-file mtime source, cheap snapshot-hash source, and an
`EventLoop` that knows nothing about the workflow.

**Proved.** Touching the trigger file wakes exactly one cycle. An unchanged machine
produces polls and no cycles. Measured on a 300-process host:

| | cost | work per idle hour |
|---|---|---|
| cheap poll (`name`+`exe`) | ~68–110 ms | 79 s at a 5 s poll |
| full scan cycle | ~7.4–9.2 s | 889 s at a 30 s heartbeat |

**Surfaced.**
- Benchmarking chose the poll's attribute list: `['name','exe']` costs 68 ms, but adding
  `create_time` costs **1,429 ms** — 20x more for a field the hash does not need.
- The trigger handler never writes, moves, or truncates the file it watches. A test
  asserts content, mtime and size are unchanged after five polls.

---

## Stage 7 — Failure and Recovery · `project-07-failure/`

**Built.** `failures.py` with nine injectable faults; every stage of `security_watch()`
individually wrapped; a defensive `build_snapshot`.

**Proved.** All nine faults survive, are attributed to the right stage, reach persistent
state, preserve local observations, and refuse to report a clean scan.

**Surfaced.**
- **Two faults produced a falsely clean scan.** `missing_exe` and
  `unexpected_process_data` degrade the observation without raising anything, so nothing
  was recorded and the cycle reported OK — precisely the outcome the requirement calls out.
- Degradation that does not raise has to be **measured**. The observer now counts records
  whose fields are *present but the wrong type* (distinct from unreadable), and the routine
  records an observe-stage failure for any malformed record, or when executable paths are
  unreadable for more than 25% of processes.
- The threshold is calibrated against a real unprivileged run: **1.0% exe unreadable, 0
  malformed** — so it does not fire on a healthy machine.

---

## Stage 8 — Final Autonomous Loop · `project-08-final/`

**Built.** The `securitywatcher` package, a seven-command CLI, 255 tests, the
seventeen-step acceptance scenario, and an AST-level read-only posture check.

**Proved.** The full acceptance scenario runs end to end: initial observation → state
saved → second observation recognises KNOWN → a new suspicious process is detected →
redacted evidence reaches the analyst → the checker reviews and downgrades → a final risk
is produced by Python → a report is saved → memory updated → a simulated failure occurs →
it is recorded → observations survive → `NEEDS HUMAN REVIEW` → the loop continues.

**Surfaced.**
- The read-only guarantee is now **mechanically enforced**: the suite parses every module
  and fails on a banned call, a banned import, a destructive `os.*` call, or `rmtree`. It
  also proves only `observer.py` imports psutil and only `ai.py` can reach the network.
- **`slc audit` found a real data-exposure bug the tests had not.** `redact()` only
  collapsed the *current* operator's home directory, so a path under a different account
  (`C:\Users\someone_else\...`) reached Groq with that account name intact. Fixed across
  all five stages carrying `ai.py`.

---

## Live verification against the real Groq API

Everything above is proven offline with a stubbed backend. The AI path was also run once
against the live API, on a real 297-process host, and the maker/checker behaved exactly
as designed on evidence nobody wrote in advance.

The deterministic rules flagged one thing: `chrome.exe -> cmd.exe`.

**Analyst → LOW (0.45).** It recognised the command line as Malwarebytes' native
messaging host and explained the chain plausibly.

**Checker → LOW, disagrees.** It refused the reasoning rather than the conclusion:

- unsupported claim: *"known mechanism for security products to communicate with browsers"*
- unsupported claim: *"malicious intent less certain"*
- missing evidence: digital signature of `mbambgnativemsg.exe`
- missing evidence: provenance of the Chrome extension id
- missing evidence: documented benign behaviour of that host

**Final → LOW, confidence 0.40, `NEEDS HUMAN REVIEW`** — because 0.40 falls below the
0.45 floor, and because the checker found unsupported claims.

This is the case the whole design exists for. The analyst's answer was fluent, specific,
and probably even correct — and it asserted things the evidence in front of it did not
establish. A single-model pipeline would have reported LOW and moved on. Note also what
the checker did *not* do: it did not escalate. It lowered confidence and demanded
evidence, which is the only authority it has.

---

## Spec health

| Command | Result |
|---|---|
| `slc doctor` | **PASS** — 61 files conform |
| `slc audit` (1st) | 5 findings — 1 security, 4 clarity/architecture |
| `slc audit` (2nd) | 3 findings, all **introduced by the first round of fixes** |
| `slc audit` (3rd) | **Clean** |

The second round is the point. SLC's own guidance says to re-run after fixing because a
fix can introduce a finding of its own — and it did: adding `max_exe_gap_rate` to the
resilience spec left it undeclared in `WatchConfig`, and adding `event_source` to the
report contract left the `Report` ARCH model disagreeing with its own contract.

All 24 SLC tasks are `done` in `spec/backend_specs/tasks/task_index.md`.

---

## Standing constraints

These never change, at any stage:

- Read-only with respect to the monitored machine.
- The AI is never the final authority.
- The checker may only downgrade risk.
- Uncertainty is reported as `NEEDS HUMAN REVIEW`, never resolved by guessing.
- Detection rules produce indicators, never proof of malware.
- HIGH risk means a human decides. It never means act.
