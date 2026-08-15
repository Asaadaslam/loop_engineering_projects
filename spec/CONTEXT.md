# CONTEXT — Intent Freezer

```slc
@block INTENT project_intent
priority: critical
intent: "Why the Security Watcher Loop exists and what it must never become"
scope: global
depends_on: none

content:
  goal: "A read-only, defensive security-monitoring agent that observes local process activity, applies deterministic detection rules, reasons about the evidence with a two-stage AI maker/checker, remembers what it has seen, survives failure, and escalates uncertainty to a human."
  teaching_goal: "Demonstrate Loop Engineering across eight cumulative stages of the same system."
  audience: "A single operator running the agent on their own machine."
@end
```

## GOAL

Build one defensive security-monitoring agent, delivered in eight cumulative stages, that answers
the Loop Engineering question at each stage: can it observe, prove, remember, self-check, become
reusable, react to events, survive failure, and finally run unattended and safely.

## USER JOURNEY

1. The operator configures a Groq API key and starts the watcher.
2. The agent observes running processes and applies deterministic rules.
3. It compares against memory and isolates only what is NEW or CHANGED.
4. New/changed evidence goes to a Groq analyst, then to an independent Groq checker.
5. A structured report is written to disk; memory and progress are updated.
6. Anything uncertain, unsupported, or HIGH risk is surfaced as `NEEDS HUMAN REVIEW`.
7. The operator — never the agent — decides what happens next.

## NON-GOALS

- Not an antivirus, EDR, malware remover, or offensive-security tool.
- Never kills processes, deletes files, quarantines, or executes suspicious binaries.
- Never modifies startup/persistence settings or any system configuration.
- Never disables security software, escalates privilege, or hides its own activity.
- No malware databases, YARA, kernel drivers, packet inspection, or sandboxing.
- No vector databases, agent swarms, dashboards, or cloud infrastructure.
- No claim that a triggered rule proves malware. Rules produce indicators, not verdicts.
