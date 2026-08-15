# Security Watcher Loop — Complete Project Requirements

## Mission

Build a small defensive security-monitoring agent that demonstrates the complete Loop Engineering workflow through 8 progressively stronger projects.

The system monitors the local machine for suspicious processes and background activity.

It is an educational defensive tool.

It is NOT an antivirus, EDR, malware remover, persistence tool, or offensive security tool.

The system must remain READ-ONLY.

It must never:

- Kill processes automatically
- Delete files
- Modify startup/persistence settings
- Modify system configuration
- Disable security software
- Execute suspicious files
- Download or install unknown software
- Attempt privilege escalation
- Hide its own activity
- Bypass security controls

When the system is uncertain, it must say:

`NEEDS HUMAN REVIEW`

---

# Technology

Primary:

- Python
- Groq API
- SLC 1.7
- Git/GitHub

Python should handle the main orchestration and security observation.

Use `psutil` for process/system information where appropriate.

Optional:

- Rust may be used for a small, isolated system-observation component if it provides a clear technical benefit.
- Do NOT introduce Rust merely to make the project larger.
- If Rust is used, keep the interface simple and document why it exists.

Avoid unnecessary frameworks.

Prefer the Python standard library where practical.

---

# Core Architecture

The final system should conceptually follow:

OBSERVE
→ DETECT
→ ANALYZE
→ CHECK
→ RECORD
→ REMEMBER
→ WAIT
→ OBSERVE AGAIN

The final system should contain these conceptual components:

1. Heartbeat
2. System observer
3. Detection rules
4. AI analyst
5. Independent checker
6. Persistent memory
7. Failure handling
8. Human review boundary

---

# PROJECT 1 — BASIC WATCH LOOP

## Goal

Create the simplest possible continuously running security watcher.

## Requirements

Create a Python process watcher that periodically inspects currently running processes.

Collect, when available:

- PID
- Process name
- Executable path
- Parent PID
- CPU usage
- Memory usage
- Command line
- Username

The scan interval must be configurable.

Default:

30 seconds.

Add a small number of simple suspicious-activity heuristics.

Examples:

- Executable running from a temporary directory
- Executable running from an unusual user-writable directory
- Suspicious process naming patterns
- Unusual parent/child relationship

Do NOT claim that these conditions prove malware.

Display observations and warnings.

Do not modify the system.

## Acceptance Criteria

The program can run continuously.

It performs repeated scans.

It can be stopped safely with Ctrl+C.

It produces useful process information.

---

# PROJECT 2 — DETERMINISTIC SECURITY TESTS

## Goal

Make the detector testable instead of trusting the AI.

Separate detection rules from system observation where practical.

Create deterministic tests for suspicious-activity rules.

Every important detection rule must have:

- Positive test
- Negative test
- Clear expected result

Examples:

Input:

`C:\Users\User\AppData\Local\Temp\unknown.exe`

Expected:

Suspicious indicator.

Input:

`C:\Program Files\Example\App.exe`

Expected:

No temporary-directory warning.

Tests must use mocked/sample process data where possible.

Do not create dangerous real processes merely to test detection.

## Acceptance Criteria

The test suite runs automatically.

All tests pass.

A detection change that breaks expected behavior must cause the test suite to fail.

The project is not considered complete simply because the AI says it is complete.

---

# PROJECT 3 — PERSISTENT MEMORY

## Goal

Make the watcher remember previous observations.

Create a simple persistent state mechanism.

Use JSON or another simple local format.

Store:

- Last scan timestamp
- Previously observed process fingerprints
- Previously observed suspicious indicators
- Previous risk assessments
- Relevant changes between scans

The watcher must distinguish:

KNOWN

from:

NEW

from:

CHANGED

Example:

First scan:

`unknown.exe → NEW`

Second scan:

`unknown.exe → KNOWN`

If its executable path or relevant characteristics change:

`unknown.exe → CHANGED`

Avoid repeatedly reporting the same unchanged observation.

Create/update:

`progress.md`

or a similarly simple state file documenting the agent's progress and significant observations.

## Acceptance Criteria

State survives program restarts.

Previous observations are available to later runs.

Repeated unchanged activity does not generate duplicate alerts indefinitely.

---

# PROJECT 4 — MAKER / CHECKER SECURITY ANALYSIS

## Goal

Introduce AI reasoning without allowing the AI to be the final authority.

Create two logical analysis stages.

## Stage 1 — Analyst

The analyst receives relevant evidence collected by Python.

Use Groq to:

- Explain why an activity may be suspicious
- Identify supporting evidence
- Assign LOW, MEDIUM, or HIGH risk
- Distinguish known/normal behavior from suspicious behavior
- Recommend what the human should investigate

The analyst must never claim certainty without evidence.

## Stage 2 — Independent Checker

A separate AI analysis step reviews:

- Original evidence
- Analyst assessment
- Risk level
- Reasoning

The checker must identify:

- Unsupported claims
- False positives
- Missing evidence
- Overly aggressive risk assessments
- Contradictions

The checker can downgrade the analyst's assessment.

The checker must not execute commands or modify the machine.

## Output

Use structured output wherever practical.

Example conceptual structure:

```json
{
  "risk": "MEDIUM",
  "confidence": 0.72,
  "indicators": [],
  "reasoning": "",
  "recommended_action": "",
  "needs_human_review": false
}
```

Do not treat the exact schema above as mandatory if a better simple structure is appropriate.

## Acceptance Criteria

The system never treats the first AI response as automatically correct.

A second validation stage exists.

Uncertain findings are marked:

`NEEDS HUMAN REVIEW`

---

# PROJECT 5 — REUSABLE SECURITY ROUTINE

## Goal

Turn the entire workflow into one reusable operation.

Create a routine conceptually equivalent to:

`security_watch()`

One execution should:

1. Load previous state
2. Observe the system
3. Detect suspicious indicators
4. Identify new/changed activity
5. Send relevant evidence to Groq
6. Run the independent checker
7. Save the result
8. Update persistent state
9. Update progress
10. Produce a concise report

The routine must be safe to run repeatedly.

It must not modify the machine.

## Reports

Create a local reports directory.

Example:

```text
reports/
    2026-08-15_120000.json
    2026-08-15_123000.json
```

Reports should contain:

- Timestamp
- Observations
- Suspicious indicators
- AI assessment
- Checker assessment
- Final risk
- Confidence
- Recommended human action
- Failure information if applicable

## Acceptance Criteria

One command/routine can execute the complete workflow.

The routine can safely run repeatedly.

---

# PROJECT 6 — EVENT-DRIVEN WATCHING

## Goal

Demonstrate the difference between:

HEARTBEAT

and:

EVENT

The final system may continue using a periodic heartbeat.

Additionally create a simple event-driven trigger.

For the first implementation, do NOT build kernel-level monitoring.

Use a safe local event such as:

- Snapshot change
- Watched-state file change
- Explicit local event
- Another simple OS-supported mechanism

When the event occurs:

EVENT
→ WAKE AGENT
→ OBSERVE
→ ANALYZE
→ CHECK
→ RECORD

The event handler must remain read-only.

## Acceptance Criteria

The system demonstrates that an external event can trigger the security workflow.

The implementation remains simple.

Do not introduce unnecessary real-time kernel or filesystem complexity.

---

# PROJECT 7 — FAILURE AND RECOVERY

## Goal

Make the autonomous system trustworthy when things go wrong.

Test failures such as:

- Process information unavailable
- Permission denied
- Missing executable path
- Malformed state file
- Corrupt previous report
- Groq API unavailable
- Network timeout
- Invalid AI response
- Unexpected process data
- Temporary filesystem error

The system should:

1. Detect the failure
2. Record it
3. Recover when safe
4. Continue the loop when possible
5. Avoid inventing missing information

If a trustworthy security assessment cannot be produced:

`NEEDS HUMAN REVIEW`

The system must not silently continue as though the scan succeeded.

Create clear logging.

Example:

```text
SCAN FAILED
Reason: Groq API unavailable
Action: Saved local evidence
Status: NEEDS HUMAN REVIEW
```

## Acceptance Criteria

The watcher survives recoverable errors.

Failures are recorded.

AI/network failures do not destroy local observations.

Uncertain situations do not become false HIGH-confidence conclusions.

---

# PROJECT 8 — FINAL AUTONOMOUS SECURITY LOOP

## Goal

Combine Projects 1–7 into one complete unattended defensive agent.

The final architecture should resemble:

```text
                 HEARTBEAT / EVENT
                        |
                        v
                 SYSTEM OBSERVER
                        |
                        v
                 DETECTION RULES
                        |
                        v
                 NEW / CHANGED?
                    /       \
                  NO         YES
                  |           |
               RECORD      GROQ ANALYST
                              |
                              v
                         AI CHECKER
                              |
                    +---------+---------+
                    |                   |
                  SAFE            UNCERTAIN/HIGH
                    |                   |
                    v                   v
                 RECORD          HUMAN REVIEW
                    |
                    v
                 MEMORY
                    |
                    v
                  WAIT
                    |
                    +---------> LOOP
```

## Final Agent Responsibilities

The final agent must:

- Periodically inspect running processes
- Identify new and changed process activity
- Apply deterministic suspicious-activity rules
- Preserve previous state
- Analyze relevant evidence with Groq
- Independently check the AI analysis
- Generate structured reports
- Recover from failures
- Maintain progress/memory
- Clearly identify uncertain findings
- Continue operating without constant human prompting

## Human Boundary

The system must remain advisory.

HIGH risk does NOT mean:

"Take action automatically."

It means:

`NEEDS HUMAN REVIEW`

The human decides what happens next.

---

# FINAL ACCEPTANCE TEST

The project is complete only when the following scenario works:

1. Start the security watcher.
2. It performs an initial observation.
3. It saves state.
4. Run another observation.
5. Previously known processes are recognized as known.
6. A new/changed suspicious-looking observation is detected.
7. Relevant evidence is sent to Groq.
8. The analyst produces a structured assessment.
9. The checker reviews that assessment.
10. A final risk is produced.
11. A report is saved.
12. Memory is updated.
13. A simulated failure occurs.
14. The system records the failure.
15. The system recovers when possible.
16. If it cannot make a trustworthy assessment, it reports `NEEDS HUMAN REVIEW`.
17. The loop continues safely.

---

# SLC / AGENT IMPLEMENTATION REQUIREMENT

Use SLC 1.7 to define and orchestrate the project workflow.

Do not duplicate the entire workflow unnecessarily in Python.

Python should provide the concrete system capabilities:

- Process observation
- Deterministic detection
- State management
- Report generation
- Safe local operations

SLC should coordinate the agent workflow and its progression through the eight projects.

Groq should provide reasoning over collected evidence.

The implementation should preserve clear separation between:

OBSERVATION

DETECTION

AI REASONING

VALIDATION

MEMORY

ORCHESTRATION

HUMAN REVIEW

---

# LOOP ENGINEERING OBJECTIVE

The eight projects are intentionally cumulative.

Project 1:
Can the system repeatedly observe?

Project 2:
Can it prove that its detection logic works?

Project 3:
Can it remember?

Project 4:
Can one AI analyze and another check?

Project 5:
Can the workflow become reusable?

Project 6:
Can an event wake the system?

Project 7:
Can the autonomous system survive failure?

Project 8:
Can all of these operate together as one safe unattended loop?

Do not treat the eight projects as unrelated applications.

They are eight stages of the same Security Watcher.

---

# SIMPLICITY RULE

Prefer the smallest implementation that satisfies each requirement.

Do not add:

- Malware databases
- YARA
- Kernel drivers
- Packet inspection
- Malware sandboxing
- Reverse engineering
- Automatic quarantine
- Automatic process termination
- Automatic deletion
- Full EDR functionality
- Vector databases
- Multi-agent swarms
- Complex dashboards
- Unnecessary cloud infrastructure

The purpose is to demonstrate Loop Engineering, not to build commercial antivirus software.

---

# FINAL DELIVERABLE

The repository should contain:

```text
security-watcher-loop/
│
├── SECURITY_WATCHER_REQUIREMENTS.md
├── README.md
├── progress.md
│
├── project-01-watch/
├── project-02-tests/
├── project-03-memory/
├── project-04-maker-checker/
├── project-05-routine/
├── project-06-events/
├── project-07-failure/
└── project-08-final/
```

Each project must document:

- What was built
- Why it exists
- What Loop Engineering concept it demonstrates
- How to run it
- Acceptance criteria
- What changed from the previous project

Use Git commits to represent the progression from Project 1 through Project 8.

The final repository should itself be suitable for being used as the target repository for an autonomous Loop Engineering agent.