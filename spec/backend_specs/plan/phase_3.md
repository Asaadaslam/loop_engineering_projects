# PLAN — Phase 3: Persistent Memory

```slc
@block PLAN plan_phase_3
priority: high
intent: "Can it remember?"
scope: phase-3
depends_on: [backend_specs/plan/phase_2.md#plan_phase_2]

content:
  directory: "project-03-memory/"
  loop_engineering_question: "Can it remember?"
  deliverable: "A JSON state file survives restarts and drives NEW / KNOWN / CHANGED classification plus duplicate-alert suppression."
  builds_on: "project-02-*"

acceptance_criteria:
    - "State survives program restarts"
    - "Previous observations are available to later runs"
    - "Repeated unchanged activity stops generating duplicate alerts"
    - "progress.md records significant observations"
@end
```
