# PLAN — Phase 5: Reusable Security Routine

```slc
@block PLAN plan_phase_5
priority: high
intent: "Can the workflow become reusable?"
scope: phase-5
depends_on: [backend_specs/plan/phase_4.md#plan_phase_4]

content:
  directory: "project-05-routine/"
  loop_engineering_question: "Can the workflow become reusable?"
  deliverable: "The whole workflow collapses into one idempotent security_watch() call that writes a timestamped report."
  builds_on: "project-04-*"

acceptance_criteria:
    - "One routine executes the complete workflow"
    - "The routine is safe to run repeatedly"
    - "reports/ contains one timestamped JSON report per cycle"
    - "The machine is never modified"
@end
```
