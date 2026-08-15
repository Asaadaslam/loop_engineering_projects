# Phase 2 — Deterministic Security Tests

```slc
@block PHASE phase_2_summary
priority: high
intent: "Phase 2 overview: Can it prove its detection logic works?"
scope: phase-2
depends_on: [backend_specs/plan/phase_2.md#plan_phase_2]

content:
  name: "Deterministic Security Tests"
  directory: "project-02-tests/"
  description: "Detection is separated from observation and covered by a positive and a negative test per rule, using mocked process data only."
  total_tasks: 3
  estimate: 75

  task_order:
    - 2.1_split_detection_from_observation
    - 2.2_rule_test_suite
    - 2.3_regression_guard
@end
```
