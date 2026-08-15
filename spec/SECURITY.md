# SECURITY — Global Security Law

This file overrides convenience, speed and creativity. Violations abort execution and are reported.

```slc
@block CONSTRAINTS security_law
priority: critical
intent: "Security rules binding on all code in this repository"
scope: global
depends_on: none

content:
  posture: "read-only observer"
  forbidden_capabilities:
    - "process termination or suspension"
    - "file deletion or quarantine"
    - "registry / startup / persistence modification"
    - "execution of any observed binary"
    - "download or install of external software"
    - "privilege escalation"
    - "self-concealment or log tampering"
    - "disabling security software"
  ai_boundary: "AI output is advisory evidence. It never triggers an action."
@end
```

## BACKEND RULES

- The observer uses read-only `psutil` APIs. Any write-capable API is banned by CI grep.
- A `PermissionError`/`AccessDenied` is recorded as an evidence gap, never retried with elevation.
- Executable paths are read as strings. No file is ever opened, hashed by execution, or run.
- All agent-owned writes stay under the configured working directory. Paths are resolved and
  checked to be inside it before any write.
- The scan loop must be interruptible: `KeyboardInterrupt` exits cleanly and flushes state.
- Bounded retries with backoff on network calls. No unbounded retry loop.

## AI RULES

- Evidence sent to Groq is redacted first: usernames are replaced with `{USER}`, home directory
  paths are collapsed to `{HOME}`. No API keys, tokens, or file contents ever leave the machine.
- Both AI stages use strict JSON-schema structured output. A response that fails schema validation
  is a failure, not a result.
- The analyst and checker run as two separate calls with two separate system prompts, and by
  default two different models, so the checker is not merely re-reading its own reasoning.
- The checker may lower `final_risk`. Code enforces `final = min(analyst_risk, checker_risk)`.
- `HIGH` final risk always sets `needs_human_review = true`.
- Confidence below the configured floor sets `needs_human_review = true`.

## API RULES

- `backend_specs/contract/` is authoritative for the state file, report file, CLI surface, and both
  AI schemas. Code that disagrees with the contract is wrong.
- Report and state files carry `schema_version`. An unknown version is quarantined, not parsed.
- A malformed state file is moved aside as `state.corrupt.<ts>.json` and a fresh state is started;
  the event is recorded as a failure and the scan is marked degraded.

## REDACTION RULES

- No real names in any spec file.
- No credentials or tokens in plain text.
- No internal URLs or IPs.
- Use `{PLACEHOLDER}` format for all sensitive values.
- The Groq key is read from the `{GROQ_API_KEY}` environment variable only. It is never written to
  state, reports, logs, or specs.
