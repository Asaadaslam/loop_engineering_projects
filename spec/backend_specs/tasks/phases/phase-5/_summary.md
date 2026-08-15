# Phase 5 — Reusable Security Routine

```slc
@block PHASE phase_5_summary
priority: high
intent: "Phase 5 overview: Can the workflow become reusable?"
scope: phase-5
depends_on: [backend_specs/plan/phase_5.md#plan_phase_5]

content:
  name: "Reusable Security Routine"
  directory: "project-05-routine/"
  description: "The whole workflow collapses into one idempotent security_watch() call that writes a timestamped report."
  total_tasks: 3
  estimate: 75

  task_order:
    - 5.1_security_watch_routine
    - 5.2_report_writer
    - 5.3_console_summary
@end
```
