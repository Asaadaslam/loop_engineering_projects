# PLAN — Phase 2: Deterministic Security Tests

```slc
@block PLAN plan_phase_2
priority: critical
intent: "Can it prove its detection logic works?"
scope: phase-2
depends_on: [backend_specs/plan/phase_1.md#plan_phase_1]

content:
  directory: "project-02-tests/"
  loop_engineering_question: "Can it prove its detection logic works?"
  deliverable: "Detection is separated from observation and covered by a positive and a negative test per rule, using mocked process data only."
  builds_on: "project-01-*"

acceptance_criteria:
    - "The test suite runs automatically and passes"
    - "Every rule has a positive and a negative test"
    - "Breaking a rule's expected behaviour fails the suite"
    - "No dangerous real process is created to test detection"
@end
```
