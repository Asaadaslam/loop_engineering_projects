# CONTRACT — reports/*.json

```slc
@block CONTRACT report_contract
priority: critical
intent: "Authoritative schema for a single scan report"
scope: module
depends_on: [backend_specs/arch/reporting.md#reporting_module]

content:
  path: "<workdir>/reports/<YYYY-MM-DD_HHMMSS>.json"
  schema_version: 1

  schema:
    schema_version: int
    scan_id: string
    timestamp: timestamp
    host:
      platform: string
      python: string
      agent_version: string
    event_source: "heartbeat | trigger_file | snapshot_change | selftest"
    observations:
      total: int
      unreadable: int
      new: int
      changed: int
      known: int
      suppressed: int
      snapshot_hash: "string or null — null when no snapshot could be taken"
    indicators:
      - identity: string
        name: string
        change_type: "NEW or CHANGED"
        rule_id: string
        severity: string
        title: string
        evidence: string
        note: string
    analyst: "AnalystAssessment object or null"
    checker: "CheckerReview object or null"
    final:
      risk: "LOW | MEDIUM | HIGH | UNKNOWN"
      confidence: float
      needs_human_review: bool
      recommended_action: string
      source: "checker | analyst | deterministic | none"
    failures:
      - at: timestamp
        stage: string
        reason: string
        action: string
        recoverable: bool
    status: "OK | DEGRADED | NEEDS HUMAN REVIEW"

  rules:
    - "A report is always written, even when both AI stages failed."
    - "analyst and checker are null when the stage did not run or did not return valid output. They are never partially invented."
    - "status is NEEDS HUMAN REVIEW whenever final.needs_human_review is true."
    - "Reports are append-only artifacts. The agent never rewrites or deletes an existing report."
@end
```
