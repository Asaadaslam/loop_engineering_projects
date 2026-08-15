# ARCH — Observer

```slc
@block ARCH observer_module
priority: critical
intent: "Read-only system observation — collect process facts, record what could not be read"
scope: module
depends_on: none

content:
  data_model:
    - ProcessObservation:
        pid: int
        name: string
        exe: string | null
        ppid: int | null
        parent_name: string | null
        cpu_percent: float | null
        memory_rss: int | null
        cmdline: string | null
        username: string | null
        create_time: float | null
        gaps: list[string]
    - Snapshot:
        taken_at: timestamp
        processes: list[ProcessObservation]
        total_seen: int
        unreadable: int
        malformed: int
        snapshot_hash: string

  flows:
    - observe: "iterate psutil.process_iter with an explicit attr list -> build ProcessObservation per process -> unreadable field becomes null and its name is appended to gaps"
    - cpu: "cpu_percent needs two samples; prime, wait the configured interval, then read — a single read reports a convincing-looking zero for every process"
    - parent_resolve: "ppid is looked up in the same snapshot; a parent outside the snapshot yields parent_name = null and a gap, never a fabricated name"
    - malformed: "a field that is PRESENT but of an unusable type counts the record as malformed — distinct from a field that was merely unreadable, which is an ordinary permissions boundary"
    - hash: "snapshot_hash = sha256 over the sorted (name, exe) pairs — the event stage compares this between cycles"
    - cheap_hash: "the event poll recomputes the same digest from name+exe only, measured at ~68ms against ~9.2s for a full observation on a 300-process host"

  boundaries:
    - "Only read-only psutil APIs. kill/terminate/suspend/resume/nice are banned repository-wide."
    - "AccessDenied and NoSuchProcess are normal outcomes: record a gap, continue the iteration."
    - "The observer never opens, hashes-by-execution, or runs an observed file."
    - "The observer applies no judgement — it does not know what suspicious means."
@end
```
