# CONTRACT — CLI Surface

```slc
@block CONTRACT cli_contract
priority: critical
intent: "Authoritative command-line surface, flags and exit codes"
scope: module
depends_on: [backend_specs/arch/orchestration.md#orchestration_module]

content:
  entry: "python -m securitywatcher"

  commands:
    - scan:
        summary: "Run exactly one security_watch cycle and exit"
        flags: ["--workdir PATH", "--offline", "--simulate-failure NAME", "--json"]
    - watch:
        summary: "Heartbeat loop — repeat security_watch every interval until interrupted"
        flags: ["--interval SECONDS (default 30)", "--max-cycles N", "--workdir PATH", "--offline"]
    - events:
        summary: "Event-driven mode — wake only on a trigger-file change or a snapshot-hash change"
        flags: ["--poll SECONDS (default 5)", "--max-events N", "--trigger PATH", "--workdir PATH"]
    - status:
        summary: "Print current memory summary — scan count, tracked processes, last risk, open failures"
        flags: ["--workdir PATH", "--json"]
    - report:
        summary: "Print the most recent report, or one selected by name"
        flags: ["--last", "--name FILE", "--workdir PATH"]
    - selftest:
        summary: "Inject every documented fault in turn and report whether any produced a falsely clean scan"
        flags: ["--workdir PATH"]
    - compare:
        summary: "Measure this host's cheap event poll against a full scan cycle — the heartbeat-versus-event cost gap"
        flags: ["--interval SECONDS", "--poll SECONDS", "--workdir PATH"]

  global_flags:
    - "--confidence-floor FLOAT (default 0.45)"
    - "--max-candidates N (default 12)"
    - "--cooldown-hours N (default 24)"
    - "--cpu-sample SECONDS (default 0.3; 0 disables CPU figures)"
    - "--version"

  exit_codes:
    - 0: "cycle completed, status OK"
    - 1: "unexpected internal error"
    - 2: "invalid usage"
    - 3: "cycle completed but status is DEGRADED or NEEDS HUMAN REVIEW"

  stdout_contract:
    - "Human-readable by default; strict JSON when --json is passed"
    - "The literal string NEEDS HUMAN REVIEW appears whenever the boundary is triggered"
    - "Failures print as: SCAN FAILED / Reason: / Action: / Status:"

  environment:
    - GROQ_API_KEY: "{GROQ_API_KEY} — required for AI stages; absent means offline mode"
    - WATCHER_ANALYST_MODEL: "default openai/gpt-oss-120b"
    - WATCHER_CHECKER_MODEL: "default openai/gpt-oss-20b"
    - WATCHER_FAULT: "fault injection name, testing only"
@end
```
