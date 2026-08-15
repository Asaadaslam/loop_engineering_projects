# ARCH — Orchestration

```slc
@block ARCH orchestration_module
priority: critical
intent: "The reusable security_watch() routine, the heartbeat loop, and the event trigger"
scope: module
depends_on: [backend_specs/arch/reporting.md#reporting_module]

content:
  data_model:
    - WatchConfig:
        interval_seconds: int
        workdir: path
        max_candidates: int
        cooldown_hours: int
        confidence_floor: float
        max_exe_gap_rate: float
        cpu_sample: float
        analyst_model: string
        checker_model: string
        offline: bool
    - CycleResult:
        scan_id: string
        report_path: path | null
        status: string
        final: FinalAssessment
        counts: map
        failures: list[Failure]
        duration_seconds: float
        event_source: string
    - EventSource:
        kind: enum[heartbeat, trigger_file, snapshot_change]
        detail: string

  flows:
    - security_watch: "load state -> observe -> detect -> classify NEW/CHANGED -> select evidence -> analyst -> checker -> resolve final -> write report -> update state -> append progress -> return CycleResult"
    - heartbeat: "run security_watch, sleep interval, repeat; KeyboardInterrupt exits cleanly after flushing state"
    - event_mode: "poll the trigger file mtime and the snapshot hash; a change wakes one security_watch cycle; unchanged means no cycle and no cost"

  boundaries:
    - "security_watch is idempotent with respect to the machine: running it twice changes nothing outside the agent working directory."
    - "One cycle makes at most one analyst call and one checker call."
    - "The event handler is read-only. It reads the trigger file's mtime and never writes, moves, or deletes it."
    - "The loop continues after a recoverable failure. It never exits silently on error."
@end
```
