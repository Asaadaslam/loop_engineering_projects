# Phase 6 — Event-Driven Watching

```slc
@block PHASE phase_6_summary
priority: high
intent: "Phase 6 overview: Can an event wake the system?"
scope: phase-6
depends_on: [backend_specs/plan/phase_6.md#plan_phase_6]

content:
  name: "Event-Driven Watching"
  directory: "project-06-events/"
  description: "Two safe local event sources — a trigger-file mtime change and a process-snapshot hash change — wake a cycle without a heartbeat."
  total_tasks: 3
  estimate: 65

  task_order:
    - 6.1_trigger_file_event
    - 6.2_snapshot_change_event
    - 6.3_heartbeat_versus_event
@end
```
