# PLAN — Phase 8: Final Autonomous Security Loop

```slc
@block PLAN plan_phase_8
priority: critical
intent: "Can all of these operate together as one safe unattended loop?"
scope: phase-8
depends_on: [backend_specs/plan/phase_7.md#plan_phase_7]

content:
  directory: "project-08-final/"
  loop_engineering_question: "Can all of these operate together as one safe unattended loop?"
  deliverable: "Stages 1-7 consolidate into one installable package with a full CLI, the complete test suite, and the end-to-end acceptance scenario."
  builds_on: "project-07-*"

acceptance_criteria:
    - "Every earlier acceptance criterion still holds"
    - "One unattended loop runs heartbeat and event modes"
    - "The full acceptance scenario passes end to end"
    - "The system stays advisory — HIGH risk means NEEDS HUMAN REVIEW"
@end
```
