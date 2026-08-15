# Architecture Registry (HOT)

```slc
@block INDEX backend_arch_registry
priority: critical
intent: "Architecture module registry — load a section only when a task depends on it"
scope: global
depends_on: none
failure_if_skipped: true

content:
  total_modules: 8

  modules:
    - id: "observer"
      file: "observer.md"
      summary: "Read-only process observation via psutil; evidence gaps instead of guesses"
      models: [ProcessObservation, Snapshot]

    - id: "detection"
      file: "detection.md"
      summary: "Deterministic, pure suspicious-activity rules over observations"
      models: [Indicator, Rule]

    - id: "memory"
      file: "memory.md"
      summary: "Persistent JSON state; NEW / KNOWN / CHANGED classification and alert cooldown"
      models: [WatcherState, TrackedProcess, TrackedIndicator]

    - id: "analyst"
      file: "analyst.md"
      summary: "Stage 1 Groq analyst — reasons over redacted evidence, returns strict JSON"
      models: [EvidenceBundle, AnalystAssessment]

    - id: "checker"
      file: "checker.md"
      summary: "Stage 2 independent Groq checker — may downgrade, never escalate"
      models: [CheckerReview]

    - id: "reporting"
      file: "reporting.md"
      summary: "Structured report files, final-risk resolution, human-review boundary"
      models: [Report, FinalAssessment]

    - id: "orchestration"
      file: "orchestration.md"
      summary: "security_watch() routine, heartbeat loop, event-driven trigger"
      models: [WatchConfig, CycleResult, EventSource]

    - id: "resilience"
      file: "resilience.md"
      summary: "Failure detection, recording, recovery and degraded-status propagation"
      models: [Failure, FaultInjector]
@end
```
