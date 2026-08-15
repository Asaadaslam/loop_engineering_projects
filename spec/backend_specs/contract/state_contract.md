# CONTRACT — state.json

```slc
@block CONTRACT state_contract
priority: critical
intent: "Authoritative on-disk schema for the watcher's persistent memory"
scope: module
depends_on: [backend_specs/arch/memory.md#memory_module]

content:
  path: "<workdir>/state.json"
  schema_version: 1
  encoding: "UTF-8 JSON, 2-space indent, atomic replace on write"

  schema:
    schema_version: int
    last_scan: "ISO-8601 UTC string or null"
    scan_count: int
    processes:
      "<identity>":
        name: string
        exe: "string or null"
        char_hashes: "list of string — the distinct instance shapes seen for this identity"
        first_seen: timestamp
        last_seen: timestamp
        seen_count: int
    indicators:
      "<identity>::<rule_id>":
        first_seen: timestamp
        last_seen: timestamp
        last_reported: timestamp
        times_reported: int
    assessments:
      - at: timestamp
        scan_id: string
        risk: string
        confidence: float
        needs_human_review: bool
    failures:
      - at: timestamp
        stage: string
        reason: string
        action: string
        recoverable: bool

  rules:
    - "schema_version mismatch: quarantine the file, start fresh, record a failure. Never parse optimistically."
    - "assessments and failures are capped (default 50 each), oldest first."
    - "char_hashes is capped (default 24) per identity, oldest first — memory must not grow without bound."
    - "No username, key, or raw home path is stored — identities are hashes."
    - "A missing state file is a normal first run, not a failure."
@end
```
