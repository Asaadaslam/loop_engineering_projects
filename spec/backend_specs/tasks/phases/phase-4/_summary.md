# Phase 4 — Maker / Checker Security Analysis

```slc
@block PHASE phase_4_summary
priority: high
intent: "Phase 4 overview: Can one AI analyze and another check?"
scope: phase-4
depends_on: [backend_specs/plan/phase_4.md#plan_phase_4]

content:
  name: "Maker / Checker Security Analysis"
  directory: "project-04-maker-checker/"
  description: "A Groq analyst produces a structured assessment and an independent Groq checker reviews it, with Python owning the final boundary."
  total_tasks: 3
  estimate: 105

  task_order:
    - 4.1_evidence_selection_redaction
    - 4.2_groq_analyst_stage
    - 4.3_independent_checker_stage
@end
```
