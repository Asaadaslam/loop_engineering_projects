# PLAN — Phase 1: Basic Watch Loop

```slc
@block PLAN plan_phase_1
priority: critical
intent: "Can the system repeatedly observe?"
scope: phase-1
depends_on: none

content:
  directory: "project-01-watch/"
  loop_engineering_question: "Can the system repeatedly observe?"
  deliverable: "A continuously running process watcher with a configurable interval, a handful of deterministic heuristics, and a clean Ctrl+C exit."
  builds_on: "nothing — this is the first stage"

acceptance_criteria:
    - "Runs continuously and performs repeated scans"
    - "Stops safely on Ctrl+C"
    - "Produces useful process information (pid, name, exe, ppid, cpu, memory, cmdline, user)"
    - "Warnings never claim proof of malware"
@end
```
