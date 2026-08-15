# Phase 7 — Failure and Recovery

```slc
@block PHASE phase_7_summary
priority: high
intent: "Phase 7 overview: Can the autonomous system survive failure?"
scope: phase-7
depends_on: [backend_specs/plan/phase_7.md#plan_phase_7]

content:
  name: "Failure and Recovery"
  directory: "project-07-failure/"
  description: "Ten injectable faults are detected, recorded, recovered from where safe, and never allowed to masquerade as a clean scan."
  total_tasks: 3
  estimate: 90

  task_order:
    - 7.1_fault_injection
    - 7.2_detect_record_recover
    - 7.3_degraded_status_boundary
@end
```
