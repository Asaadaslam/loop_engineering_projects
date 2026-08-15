# PLAN — Phase 6: Event-Driven Watching

```slc
@block PLAN plan_phase_6
priority: high
intent: "Can an event wake the system?"
scope: phase-6
depends_on: [backend_specs/plan/phase_5.md#plan_phase_5]

content:
  directory: "project-06-events/"
  loop_engineering_question: "Can an event wake the system?"
  deliverable: "Two safe local event sources — a trigger-file mtime change and a process-snapshot hash change — wake a cycle without a heartbeat."
  builds_on: "project-05-*"

acceptance_criteria:
    - "An external event demonstrably triggers the workflow"
    - "The event handler is read-only"
    - "No kernel-level or filesystem-driver complexity is introduced"
    - "An unchanged system produces no cycle and no cost"
@end
```
