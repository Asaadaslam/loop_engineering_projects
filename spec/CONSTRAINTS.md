# CONSTRAINTS — Reality Anchor

```slc
@block CONSTRAINTS hard_limits
priority: critical
intent: "Hard limits that override every plan, task and architecture decision"
scope: global
depends_on: none

content:
  language: "Python 3.11+ (developed on 3.13)"
  runtime_deps: ["psutil", "groq"]
  test_deps: ["pytest"]
  stdlib_first: true
  ai_provider: "Groq"
  orchestration_spec: "SLC"
  rust: "Not used — no isolated observation component showed a clear technical benefit over psutil. Recorded in MEMORY.md."
@end
```

## TECH

- Language: Python 3.11+ — orchestration, observation, detection, state, reporting.
- Runtime libraries: `psutil` (process/system facts), `groq` (AI reasoning). Nothing else.
- Tests: `pytest` with mocked process data only.
- Spec/orchestration language: SLC. Specs live in `spec/` and are validated by `slc doctor`.
- Prefer the standard library. No web framework, no ORM, no task queue, no scheduler daemon.

## SCALE

- One machine, one operator, one process. Typical load: 150–500 processes per scan.
- Default heartbeat: 30 seconds, configurable.
- At most one analyst call and one checker call per scan cycle.
- Evidence sent to Groq is capped (default 12 candidate processes) to bound tokens and cost.
- Local state and reports are bounded; old entries are trimmed, never allowed to grow forever.

## HARD RULES

- The system is READ-ONLY with respect to the monitored machine. It writes only inside its own
  working directory (`state.json`, `reports/`, `progress.md`, logs).
- No `psutil.Process.kill()`, `terminate()`, `suspend()`, `resume()`, or `nice()` anywhere.
- No `subprocess`, `os.system`, `os.remove`, or `shutil.rmtree` against anything the agent observed.
- The AI is never the final authority. Deterministic Python code owns the human-review boundary.
- The checker may only downgrade risk, never raise it.
- A failed or untrustworthy scan is reported as `NEEDS HUMAN REVIEW`, never as a clean scan.
- Missing information is reported as missing. It is never inferred, filled in, or invented.
