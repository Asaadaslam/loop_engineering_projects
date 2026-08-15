# Contract Registry (HOT)

This system has no HTTP surface. Its contracts are the CLI, the two on-disk schemas, and the two
AI schemas. Those are authoritative: code that disagrees with them is wrong.

```slc
@block INDEX backend_contract_registry
priority: critical
intent: "Contract registry — CLI surface, on-disk schemas, and AI I/O schemas"
scope: global
depends_on: none
failure_if_skipped: true

content:
  total_domains: 4
  transport: "local process — no network service is exposed by this system"

  domains:
    - id: "cli"
      file: "cli_contract.md"
      summary: "Command surface, flags, exit codes, stdout format"

    - id: "state"
      file: "state_contract.md"
      summary: "state.json schema, versioning, corruption handling"

    - id: "report"
      file: "report_contract.md"
      summary: "reports/*.json schema and status vocabulary"

    - id: "ai"
      file: "ai_contract.md"
      summary: "Groq analyst and checker request/response JSON schemas"
@end
```
