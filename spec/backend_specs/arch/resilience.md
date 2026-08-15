# ARCH — Resilience

```slc
@block ARCH resilience_module
priority: critical
intent: "Detect, record and recover from failure without ever faking a successful scan"
scope: module
depends_on: [backend_specs/arch/orchestration.md#orchestration_module]

content:
  data_model:
    - Failure:
        stage: enum[observe, detect, state_load, state_save, analyst, checker, report, event]
        reason: string
        detail: string
        action: string
        recoverable: bool
        at: timestamp
    - FaultInjector:
        fault: enum[none, process_denied, missing_exe, state_corrupt, report_corrupt, groq_unavailable, network_timeout, invalid_ai_response, unexpected_process_data, filesystem_error]
        source: "WATCHER_FAULT environment variable or --simulate-failure"

  flows:
    - handle: "detect the failure -> record it into the cycle and into state -> recover if the recovery is safe -> continue the loop -> mark the cycle DEGRADED"
    - escalate: "any failure that prevents a trustworthy assessment forces status NEEDS HUMAN REVIEW"
    - log: "SCAN FAILED / Reason / Action / Status, in that order, to stderr and into the report"
    - state_corrupt: "move the file to state.corrupt.<ts>.json, start fresh, record the failure; the operator can still inspect the original"
    - degraded_observation: "an observation can succeed while being too blind to trust, which raises no exception and so must be MEASURED. Any malformed record, or an executable path unreadable for more than max_exe_gap_rate of processes (default 25%), records an observe-stage failure and forces NEEDS HUMAN REVIEW. Baseline on a normal unprivileged run of a 300-process host: 0 malformed, 1.0% exe unreadable."
    - blind_cycle: "if no snapshot was taken at all, memory is left untouched rather than recording every remembered process as gone, and the cycle reports risk UNKNOWN with source none"

  boundaries:
    - "The system must never silently continue as though a failed scan succeeded."
    - "Missing information is never invented to fill a schema field."
    - "An AI or network failure must not destroy local observations — the report is written regardless."
    - "Recovery never widens privilege and never retries with elevation."
@end
```
