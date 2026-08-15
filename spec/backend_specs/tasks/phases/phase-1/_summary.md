# Phase 1 — Basic Watch Loop

```slc
@block PHASE phase_1_summary
priority: high
intent: "Phase 1 overview: Can the system repeatedly observe?"
scope: phase-1
depends_on: [backend_specs/plan/phase_1.md#plan_phase_1]

content:
  name: "Basic Watch Loop"
  directory: "project-01-watch/"
  description: "A continuously running process watcher with a configurable interval, a handful of deterministic heuristics, and a clean Ctrl+C exit."
  total_tasks: 3
  estimate: 75

  task_order:
    - 1.1_observe_processes
    - 1.2_baseline_heuristics
    - 1.3_watch_loop_cli
@end
```
