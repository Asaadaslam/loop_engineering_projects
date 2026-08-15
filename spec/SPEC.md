# SPEC — Security Watcher Loop (Global Router)

Entry point. Read this file first, then follow `read_order` exactly.

```slc
@block INDEX root_router
priority: critical
intent: "Global router for the Security Watcher Loop spec tree"
scope: global
depends_on: none

read_order:
  - CONTEXT.md
  - CONSTRAINTS.md
  - SECURITY.md
  - MEMORY.md
  - backend_specs/arch/arch_index.md
  - backend_specs/contract/contract_index.md
  - backend_specs/plan/plan_index.md
  - backend_specs/tasks/task_index.md
failure_if_skipped: true

must_read_latest:
  - service: "Groq"
    hint: "console.groq.com/docs/structured-outputs"
  - service: "psutil"
    hint: "psutil.readthedocs.io"
  - service: "SLC"
    hint: "npmjs.com/package/@wewiselabs/slc"

content:
  short: "Router file — follow read_order exactly, then execute tasks via backend_specs/tasks/task_index.md"
  scope_split: "Backend only. This system has no frontend — see MEMORY.md#frozen_decisions."
@end
```

## READ ORDER (MANDATORY)

1. `CONTEXT.md`
2. `CONSTRAINTS.md`
3. `SECURITY.md`
4. `MEMORY.md`
5. `backend_specs/arch/arch_index.md`
6. `backend_specs/contract/contract_index.md`
7. `backend_specs/plan/plan_index.md`
8. `backend_specs/tasks/task_index.md`

This list is a rendering of the `read_order` in `root_router` above. They must stay identical.

## EXECUTION RULES

- No code generation before the ARCH files are finalized.
- Task definitions freeze after approval — only `status` in `task_index.md` changes.
- `backend_specs/contract/` is authoritative for every schema on disk or on the wire.
- `SECURITY.md` overrides convenience. A rule violation aborts execution and is reported.
- The eight phases are cumulative stages of ONE system, not eight applications.
