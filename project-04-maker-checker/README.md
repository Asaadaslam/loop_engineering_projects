# Project 4 — Maker / Checker Security Analysis

> **Loop Engineering question:** Can one AI analyze and another check?

## What was built

`ai.py` — evidence selection, redaction, strict JSON-schema Groq calls for an analyst
stage and an independent checker stage — and `boundary.py`, which is plain Python and
decides what the system actually reports.

## Why it exists

An AI that assesses its own work is a single point of failure with good grammar. The
checker exists to find unsupported claims, false positives, missing evidence and
over-aggressive risk in the analyst's answer — and it runs on a different model, with a
different system prompt, without sight of the analyst's prompt.

## The Loop Engineering concept

**The model is a component, not the authority.** `boundary.py` enforces three rules no
prompt can talk it out of: the checker may only downgrade, HIGH always means NEEDS HUMAN
REVIEW, and anything uncertain escalates rather than resolving in the system's favour.

## How to run it

```bash
pytest                              # 100 tests, no network
python watch.py --once --offline    # skips both AI stages
python watch.py --once              # needs GROQ_API_KEY
```

## Acceptance criteria

- [x] The first AI response is never treated as automatically correct
- [x] A second, independent validation stage exists
- [x] The checker can downgrade but never escalate
- [x] Uncertain findings are marked NEEDS HUMAN REVIEW

## What changed from the previous project

Two new modules. The workflow is still written out inline in `watch.py` — deliberately.
Project 5 is where it collapses into one call, and watching it sprawl first is what makes
that refactor mean something.

## What building it actually surfaced

The clamp is enforced in code, not requested in a prompt: `final = min(analyst, checker)`
on the LOW &lt; MEDIUM &lt; HIGH ordinal, and a checker that tries to escalate is clamped *and*
the attempt is recorded as a reason for human review.

Schema validation runs on top of Groq's strict mode rather than trusting it. Strict mode
should make it unreachable — but "should" is not a security property, and a
schema-invalid response has to become a recorded failure, never a half-populated
assessment. The suite proves it by feeding the validator responses that are shaped like
answers and mean nothing.

Also deliberate: `--offline` still reports NEEDS HUMAN REVIEW with confidence **0.0**.
Deterministic rules found something; nothing reasoned about it.

---

Part of the [Security Watcher Loop](../README.md). Read-only and advisory — it never
terminates, deletes, quarantines, or executes anything.
