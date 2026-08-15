# Plan Registry (HOT)

```slc
@block INDEX backend_plan_registry
priority: high
intent: "Phase registry — the eight cumulative stages of one Security Watcher"
scope: global
depends_on: none

content:
  total_phases: 8
  cumulative: true
  note: "Each phase is a stage of the same system. Phase N assumes everything phase N-1 established."

  phases:
    - id: 1
      file: "phase_1.md"
      name: "Basic Watch Loop"
      summary: "Can the system repeatedly observe?"
    - id: 2
      file: "phase_2.md"
      name: "Deterministic Security Tests"
      summary: "Can it prove its detection logic works?"
    - id: 3
      file: "phase_3.md"
      name: "Persistent Memory"
      summary: "Can it remember?"
    - id: 4
      file: "phase_4.md"
      name: "Maker / Checker Security Analysis"
      summary: "Can one AI analyze and another check?"
    - id: 5
      file: "phase_5.md"
      name: "Reusable Security Routine"
      summary: "Can the workflow become reusable?"
    - id: 6
      file: "phase_6.md"
      name: "Event-Driven Watching"
      summary: "Can an event wake the system?"
    - id: 7
      file: "phase_7.md"
      name: "Failure and Recovery"
      summary: "Can the autonomous system survive failure?"
    - id: 8
      file: "phase_8.md"
      name: "Final Autonomous Security Loop"
      summary: "Can all of these operate together as one safe unattended loop?"
@end
```
