# MEMORY — Anti-Hallucination Anchor

If any other file conflicts with this one, this file wins.

```slc
@block MEMORY frozen_decisions
priority: critical
intent: "Frozen decisions, assumptions and immutable facts for the Security Watcher Loop"
scope: global
depends_on: none

content:
  owner_role: "{OPERATOR}"
  authored_by: "{DEV}"
  frozen_at: "2026-08-15"
@end
```

## DECISIONS

- `[dec-backend-only-no-frontend]` — The system is a local CLI agent with no UI, so the spec tree
  contains `backend_specs/` only. Generating a `frontend_specs/` tree would create files that
  describe nothing. Approved deviation from the universal structure, recorded here as required.
- `[dec-no-rust-component]` — Rust is not used. `psutil` already provides every process fact the
  requirement lists, on every target platform. Adding a Rust component would add a build toolchain
  and an FFI boundary for no observable benefit, which the simplicity rule forbids.
- `[dec-groq-two-model-maker-checker]` — The analyst defaults to `openai/gpt-oss-120b` and the
  checker to `openai/gpt-oss-20b`. Two different models make the checker genuinely independent
  rather than the same model re-reading its own output. Both are overridable by environment.
- `[dec-strict-json-schema-output]` — Both AI stages use Groq structured outputs with
  `strict: true`. Free-text parsing of a security verdict is a hallucination surface.
- `[dec-checker-downgrade-only]` — The checker can lower risk but never raise it. An AI that can
  escalate on its own becomes the authority, which the human-boundary rule forbids.
- `[dec-identity-name-user-hash-characteristics]` — Process identity is
  `sha256(lower(name) + "|" + username)`. Characteristics are a separate hash over
  `(exe, cmdline, parent_name)`. Known identity plus changed characteristics is exactly `CHANGED`;
  hashing the exe into the identity would have made every path change look like a brand-new process.
- `[dec-alert-suppression-window]` — An unchanged indicator is re-reported at most once per
  configured cooldown (default 24h). Repeating an unchanged finding every 30 seconds trains the
  operator to ignore the tool.
- `[dec-file-mtime-event-trigger]` — The event stage uses two safe local triggers: a watched
  trigger-file whose mtime changed, and a process-snapshot hash change. No kernel hooks, no
  filesystem drivers, no privileged event subscriptions.
- `[dec-fault-injection-via-env]` — Failures are simulated through the `WATCHER_FAULT` environment
  variable and the `--simulate-failure` flag. Deterministic, testable, and it never requires
  creating a genuinely hostile process to exercise the recovery path.
- `[dec-cumulative-stage-directories]` — Each `project-0N-*/` directory is a self-contained runnable
  snapshot of the system at that stage. Stages do not import from one another, so any stage can be
  run and read alone; `project-08-final/` is the consolidated package.

## ASSUMPTIONS

- The operator runs the agent as a normal user. Some system processes will be unreadable, and that
  is expected — those become recorded evidence gaps, not alerts.
- Network access to Groq may be absent. The agent must remain useful offline, producing local
  observations plus `NEEDS HUMAN REVIEW`.
- The requirement's example schema is illustrative. The authoritative schemas live in
  `backend_specs/contract/`.

## DO NOT CHANGE

- The system is read-only with respect to the monitored machine.
- The AI is never the final authority.
- Uncertainty is always reported as `NEEDS HUMAN REVIEW`, never resolved by guessing.
- Detection rules produce indicators, never proof of malware.
- The eight stages are one system, not eight applications.
