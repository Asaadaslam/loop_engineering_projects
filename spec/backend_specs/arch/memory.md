# ARCH — Memory

```slc
@block ARCH memory_module
priority: critical
intent: "Persistent state across restarts — NEW / KNOWN / CHANGED and duplicate-alert suppression"
scope: module
depends_on: [backend_specs/arch/observer.md#observer_module]

content:
  data_model:
    - WatcherState:
        schema_version: int
        last_scan: timestamp | null
        scan_count: int
        processes: map[string, TrackedProcess]
        indicators: map[string, TrackedIndicator]
        assessments: list[AssessmentRef]
        failures: list[FailureRef]
    - TrackedProcess:
        identity: string
        name: string
        exe: string | null
        char_hashes: list[string]
        first_seen: timestamp
        last_seen: timestamp
        seen_count: int
    - TrackedIndicator:
        key: string
        first_seen: timestamp
        last_seen: timestamp
        last_reported: timestamp
        times_reported: int

  flows:
    - identity: "identity = sha256(lower(name) + '|' + (username or '?'))"
    - characteristics: "char_hash = sha256(exe + '|' + parent_name), each normalised, missing rendered as the literal '?' so a gap is stable rather than random"
    - instance_set: "one identity legitimately covers many concurrent instances, so state holds a bounded SET of characteristic hashes per identity, not one value"
    - classify: "identity unknown -> NEW; known and char_hash already in the set -> KNOWN; known and char_hash absent from the set -> CHANGED"
    - suppress: "an indicator whose key was reported inside the cooldown window is retained in state but excluded from the alert set"
    - trim: "assessments, failures and per-identity char_hashes are capped at their configured retention counts, oldest dropped first"

  boundaries:
    - "State lives in one JSON file inside the agent working directory."
    - "Writes are atomic: write a temp file in the same directory, then os.replace."
    - "A malformed or unknown-version state file is moved aside, never parsed optimistically and never silently discarded."
    - "Memory records observations. It never records a conclusion the AI stages did not actually return."
    - "cmdline is evidence, never a fingerprint input. Browsers and service hosts embed per-launch handles and GUIDs in their arguments; hashing those reported roughly a third of a 300-process host as CHANGED ten seconds apart, burying the one finding that mattered."
@end
```
