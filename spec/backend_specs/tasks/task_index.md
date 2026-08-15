# Task Registry (HOT)

The single source of truth for task status. Individual task files carry no status field.

```slc
@block INDEX backend_task_registry
priority: critical
intent: "Global task registry — all 24 tasks across the eight cumulative stages"
scope: global
depends_on: none
failure_if_skipped: true

content:
  total_tasks: 24
  total_estimate: 680

  phases:
    - phase: 1
      name: "Basic Watch Loop"
      dir: "phases/phase-1/"
      tasks: 3
      estimate: 75
    - phase: 2
      name: "Deterministic Security Tests"
      dir: "phases/phase-2/"
      tasks: 3
      estimate: 75
    - phase: 3
      name: "Persistent Memory"
      dir: "phases/phase-3/"
      tasks: 3
      estimate: 85
    - phase: 4
      name: "Maker / Checker Security Analysis"
      dir: "phases/phase-4/"
      tasks: 3
      estimate: 105
    - phase: 5
      name: "Reusable Security Routine"
      dir: "phases/phase-5/"
      tasks: 3
      estimate: 75
    - phase: 6
      name: "Event-Driven Watching"
      dir: "phases/phase-6/"
      tasks: 3
      estimate: 65
    - phase: 7
      name: "Failure and Recovery"
      dir: "phases/phase-7/"
      tasks: 3
      estimate: 90
    - phase: 8
      name: "Final Autonomous Security Loop"
      dir: "phases/phase-8/"
      tasks: 3
      estimate: 110

  all_tasks:
    # Phase 1 — Basic Watch Loop
    - id: "1.1"
      file: "phases/phase-1/1.1_observe_processes.md"
      status: done
    - id: "1.2"
      file: "phases/phase-1/1.2_baseline_heuristics.md"
      status: done
    - id: "1.3"
      file: "phases/phase-1/1.3_watch_loop_cli.md"
      status: done
    # Phase 2 — Deterministic Security Tests
    - id: "2.1"
      file: "phases/phase-2/2.1_split_detection_from_observation.md"
      status: done
    - id: "2.2"
      file: "phases/phase-2/2.2_rule_test_suite.md"
      status: done
    - id: "2.3"
      file: "phases/phase-2/2.3_regression_guard.md"
      status: done
    # Phase 3 — Persistent Memory
    - id: "3.1"
      file: "phases/phase-3/3.1_state_persistence.md"
      status: done
    - id: "3.2"
      file: "phases/phase-3/3.2_new_known_changed.md"
      status: done
    - id: "3.3"
      file: "phases/phase-3/3.3_alert_cooldown_progress.md"
      status: done
    # Phase 4 — Maker / Checker Security Analysis
    - id: "4.1"
      file: "phases/phase-4/4.1_evidence_selection_redaction.md"
      status: done
    - id: "4.2"
      file: "phases/phase-4/4.2_groq_analyst_stage.md"
      status: done
    - id: "4.3"
      file: "phases/phase-4/4.3_independent_checker_stage.md"
      status: done
    # Phase 5 — Reusable Security Routine
    - id: "5.1"
      file: "phases/phase-5/5.1_security_watch_routine.md"
      status: done
    - id: "5.2"
      file: "phases/phase-5/5.2_report_writer.md"
      status: done
    - id: "5.3"
      file: "phases/phase-5/5.3_console_summary.md"
      status: done
    # Phase 6 — Event-Driven Watching
    - id: "6.1"
      file: "phases/phase-6/6.1_trigger_file_event.md"
      status: done
    - id: "6.2"
      file: "phases/phase-6/6.2_snapshot_change_event.md"
      status: done
    - id: "6.3"
      file: "phases/phase-6/6.3_heartbeat_versus_event.md"
      status: done
    # Phase 7 — Failure and Recovery
    - id: "7.1"
      file: "phases/phase-7/7.1_fault_injection.md"
      status: done
    - id: "7.2"
      file: "phases/phase-7/7.2_detect_record_recover.md"
      status: done
    - id: "7.3"
      file: "phases/phase-7/7.3_degraded_status_boundary.md"
      status: done
    # Phase 8 — Final Autonomous Security Loop
    - id: "8.1"
      file: "phases/phase-8/8.1_consolidate_package.md"
      status: done
    - id: "8.2"
      file: "phases/phase-8/8.2_full_test_suite.md"
      status: done
    - id: "8.3"
      file: "phases/phase-8/8.3_acceptance_scenario.md"
      status: done
@end
```
