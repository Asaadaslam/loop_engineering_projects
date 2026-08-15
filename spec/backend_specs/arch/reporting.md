# ARCH — Reporting

```slc
@block ARCH reporting_module
priority: high
intent: "Structured reports, deterministic final-risk resolution, and the human-review boundary"
scope: module
depends_on: [backend_specs/arch/checker.md#checker_module]

content:
  data_model:
    - FinalAssessment:
        risk: enum[LOW, MEDIUM, HIGH, UNKNOWN]
        confidence: float
        needs_human_review: bool
        recommended_action: string
        source: enum[checker, analyst, deterministic, none]
    - Report:
        schema_version: int
        scan_id: string
        timestamp: timestamp
        event_source: string
        host: map
        observations: map
        indicators: list[Indicator]
        analyst: AnalystAssessment | null
        checker: CheckerReview | null
        final: FinalAssessment
        failures: list[Failure]
        status: enum[OK, DEGRADED, NEEDS HUMAN REVIEW]

  flows:
    - resolve: "clamp analyst against checker -> apply the human-review boundary -> set source to whichever stage actually produced the value"
    - boundary: "needs_human_review is true when risk is HIGH, or confidence < floor, or either AI stage failed, or the checker flagged unsupported claims or missing evidence"
    - write: "reports/<YYYY-MM-DD_HHMMSS>.json, written atomically; a human-readable summary also goes to stdout"
    - progress: "progress.md is appended with one line per cycle — timestamp, counts, final risk, status"

  boundaries:
    - "HIGH risk means NEEDS HUMAN REVIEW. It never means take action."
    - "A report is written even when every AI stage failed — local observations are never lost."
    - "A report never states a conclusion neither AI stage returned."
    - "No secret, key, or raw username is ever written into a report."
@end
```
