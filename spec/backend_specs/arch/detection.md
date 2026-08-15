# ARCH — Detection

```slc
@block ARCH detection_module
priority: critical
intent: "Deterministic suspicious-activity rules — pure functions, fully testable without a live system"
scope: module
depends_on: [backend_specs/arch/observer.md#observer_module]

content:
  data_model:
    - Indicator:
        rule_id: string
        severity: enum[info, low, medium, high]
        title: string
        evidence: string
        note: string
    - Rule:
        rule_id: string
        applies: "fn(ProcessObservation) -> Indicator | null"

  rules:
    - temp-dir-exec: "executable path resolves inside a temporary directory"
    - user-writable-dir-exec: "executable path resolves inside a user-writable, non-standard program location"
    - suspicious-name-pattern: "double extension, system-binary name outside its system directory, or a high-entropy random-looking name"
    - unusual-parent-child: "a document/browser/mail parent spawning a shell or script host child"
    - missing-executable-path: "no executable path available for a non-kernel process — an evidence gap, reported as info"

  flows:
    - evaluate: "detect(observation) -> list[Indicator]; every rule is a pure function of one observation plus static config"
    - severity: "severity ranks evidence strength only. It is never a verdict and never maps directly to final risk."

  boundaries:
    - "A rule takes a ProcessObservation and returns Indicators. It never touches psutil, the clock, the network, or the filesystem."
    - "Every Indicator carries a note stating the condition is not proof of malware."
    - "Adding or changing a rule requires a positive and a negative test, or the suite fails."
@end
```
