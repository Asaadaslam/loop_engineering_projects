# Security Watcher Loop

A read-only, advisory defensive security-monitoring agent, built across **eight
cumulative Loop Engineering stages** — spec-driven with [SLC](https://www.npmjs.com/package/@wewiselabs/slc),
implemented in Python, reasoning with [Groq](https://console.groq.com).

```
                 HEARTBEAT / EVENT
                        |
                        v
                 SYSTEM OBSERVER
                        |
                        v
                 DETECTION RULES
                        |
                        v
                 NEW / CHANGED?
                    /       \
                  NO         YES
                  |           |
               RECORD      GROQ ANALYST
                              |
                              v
                         AI CHECKER
                              |
                    +---------+---------+
                    |                   |
                  SAFE            UNCERTAIN/HIGH
                    |                   |
                    v                   v
                 RECORD          HUMAN REVIEW
                    |
                    v
                 MEMORY
                    |
                    v
                  WAIT
                    |
                    +---------> LOOP
```

## What this is — and is not

It watches local process activity, applies deterministic rules, reasons about what is
**new or changed** with a two-stage AI maker/checker, remembers what it has seen,
survives failure, and escalates anything uncertain to you.

It is **not** an antivirus, an EDR, a malware remover, or an offensive tool. It is
**read-only** with respect to the monitored machine: it never terminates a process,
deletes a file, changes a setting, disables anything, or executes what it observed. It
writes only inside its own working directory.

That claim is enforced mechanically, not promised —
[`test_readonly_posture.py`](project-08-final/tests/test_readonly_posture.py) parses
every module and fails the build on a banned call or import.

When it cannot produce a trustworthy assessment, it says so:

```
NEEDS HUMAN REVIEW
```

**HIGH risk never means "act".** It means a human decides what happens next.

## Start here

New to the repo? Read **[SETUP_ACTIONS_REQUIRED.md](SETUP_ACTIONS_REQUIRED.md)** — it is
the only file that needs anything from you (a free Groq API key, about two minutes).

```bash
cd project-08-final
pip install -e .

python -m securitywatcher --offline scan   # works with no key at all
python -m securitywatcher scan             # with a key: full analyst + checker
python -m securitywatcher watch            # unattended heartbeat loop
python -m securitywatcher events           # wake only when something changes
```

## The eight stages

Each is a self-contained, runnable snapshot of the same system. They do not import from
one another, so any stage can be read and run alone.

| # | Stage | Loop Engineering question | Tests |
|---|---|---|---|
| [1](project-01-watch/) | Basic Watch Loop | Can the system repeatedly observe? | — |
| [2](project-02-tests/) | Deterministic Security Tests | Can it prove its detection logic works? | 35 |
| [3](project-03-memory/) | Persistent Memory | Can it remember? | 59 |
| [4](project-04-maker-checker/) | Maker / Checker Analysis | Can one AI analyze and another check? | 100 |
| [5](project-05-routine/) | Reusable Security Routine | Can the workflow become reusable? | 120 |
| [6](project-06-events/) | Event-Driven Watching | Can an event wake the system? | 134 |
| [7](project-07-failure/) | Failure and Recovery | Can it survive failure? | 190 |
| [8](project-08-final/) | Final Autonomous Loop | Can all of it run as one safe loop? | 255 |

Each stage README documents what was built, why, which concept it demonstrates, how to
run it, its acceptance criteria, what changed from the stage before — and **what
building it actually surfaced**, which is the part worth reading.

## What building it surfaced

Loop Engineering is supposed to catch things. It did:

| Stage | Found by | What was wrong |
|---|---|---|
| 1 | Running it | The "random name" rule matched on **length**, not entropy — 73 indicators on a clean machine, including Windows Defender. Rewritten: **1**. |
| 1 | Running it | Every CPU reading was `0.0`. psutil's first sample per process is meaningless by design. |
| 2 | A negative test | The system-binary rule compared an absolute path to a directory *fragment* with `startswith` — it could never fire. On a live machine it would have failed silently forever. |
| 3 | Second run | **97 of 300 processes reported CHANGED** ten seconds apart. One identity covers many instances, and the fingerprint hashed per-launch command lines. |
| 5 | A test | Two cycles in one second overwrote each other's report. |
| 6 | Benchmarking | Adding `create_time` to the event poll costs **20x** more than the fields it needs. |
| 7 | The fault matrix | Two faults produced a **falsely clean scan** — degradation that raises nothing has to be measured, not caught. |
| 8 | `slc audit` | `redact()` only covered the *current* user's home, so another account's profile path reached Groq intact. |

## Architecture

Seven boundaries, kept separate on purpose:

| Concern | Module | Constraint |
|---|---|---|
| Observation | `observer.py` | The only module that imports psutil |
| Detection | `detection.py` | Pure functions — no psutil, clock, network or disk |
| Memory | `memory.py` | Atomic writes; corrupt state is quarantined, never parsed |
| AI reasoning | `ai.py` | The only module that can reach the network |
| Validation | `boundary.py` | Plain Python. The AI is never the authority |
| Orchestration | `routine.py` | One idempotent `security_watch()` call |
| Resilience | `failures.py` | Nine injectable faults; no fault may look clean |

Two rules the code enforces rather than requests of a model:

- `final_risk = min(analyst_risk, checker_risk)` — **the checker may only downgrade.**
  An AI that can raise its own alarm level is the authority, whatever the prompt says.
- HIGH risk, thin confidence, a failed stage, or an unsupported claim → **NEEDS HUMAN REVIEW.**

## Heartbeat vs event, measured

On a 300-process Windows host:

| | cost | work per idle hour |
|---|---|---|
| cheap event poll (`name`+`exe`) | ~68–110 ms | **79 s** at a 5 s poll |
| full scan cycle | ~7.4–9.2 s | **889 s** at a 30 s heartbeat |

Same coverage, ~11x less idle work. Measure it on your own hardware:

```bash
python -m securitywatcher compare
```

## The spec

[`spec/`](spec/) is an SLC 1.7 tree — 61 files, validated by `slc doctor`, audited clean
by `slc audit`. It is the source of truth: **code that disagrees with the contract is
wrong.**

```
spec/
├── SPEC.md              # the router — read this first
├── CONTEXT.md           # goal and non-goals
├── CONSTRAINTS.md       # hard limits
├── SECURITY.md          # the security law
├── MEMORY.md            # frozen decisions
└── backend_specs/
    ├── arch/            # 8 modules
    ├── contract/        # CLI, state.json, reports, AI schemas
    ├── plan/            # the 8 phases
    └── tasks/           # 24 tasks, statuses in task_index.md
```

```bash
slc doctor        # validate the tree
slc db            # the data model the ARCH describes
slc audit --emit  # security/architecture review
```

`slc audit` ran three times: five findings, then three more *introduced by the fixes*,
then clean. Both fix rounds are in the git history.

There is no `frontend_specs/` — this is a local CLI agent with no UI. That deviation is
recorded as a decision in [`spec/MEMORY.md`](spec/MEMORY.md), as the SLC structure law
requires.

## Requirements

- Python 3.11+
- `psutil` (process facts), `groq` (AI reasoning), `pytest` (tests)
- A Groq API key — free tier is enough. See
  [SETUP_ACTIONS_REQUIRED.md](SETUP_ACTIONS_REQUIRED.md).
- Node 22+ only if you want to run the `slc` CLI yourself

Everything works without a key. You get local observations, deterministic detection,
memory, reports and `NEEDS HUMAN REVIEW` — just no AI reasoning.

## Running the tests

```bash
# every stage, from its own directory
cd project-08-final && pytest      # 255 tests, ~7s, fully offline
```

No test touches the network or creates a suspicious process. The Groq backend is a
protocol; the suite substitutes a fake that returns whatever the test needs — including
malformed, adversarial and confidently-wrong responses.

## Licence

MIT. Educational defensive tooling. Run it on machines you are responsible for.
