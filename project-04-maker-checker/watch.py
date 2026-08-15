"""Project 4 — AI reasoning, with the AI kept firmly out of the driver's seat.

New here: a Groq analyst explains why NEW/CHANGED activity may be suspicious, a second
independent Groq call audits that explanation, and `boundary.py` — not either model —
decides what the system reports.

The flow is written out inline here on purpose. Project 5 is where it becomes one
reusable routine; seeing it sprawl first is what makes that refactor mean something.

Run:   python watch.py --once              (needs GROQ_API_KEY)
       python watch.py --once --offline    (skips both AI stages)
Test:  pytest
"""

from __future__ import annotations

import argparse
import platform
import sys
import time
import uuid
from pathlib import Path

from ai import AIError, GroqBackend, build_evidence, run_analyst, run_checker
from boundary import NEEDS_HUMAN_REVIEW, resolve_final, status_for
from detection import RuleConfig, detect
from memory import CHANGED, NEW, append_progress, load_state, save_state, summarise, utcnow
from observer import observe


def scan_once(workdir: Path, cfg: RuleConfig, backend: GroqBackend, *,
              cpu_sample: float, cooldown: int, offline: bool) -> str:
    scan_id = uuid.uuid4().hex[:12]
    started = time.time()
    failures: list[dict] = []

    # 1 — memory
    loaded = load_state(workdir)
    state = loaded.state
    if loaded.failure:
        failures.append(loaded.failure)
        state.add_failure(loaded.failure)

    # 2 — observe
    snapshot = observe(cpu_sample=cpu_sample)

    # 3 — detect and classify
    classifications = state.classify(snapshot.processes)
    counts = summarise(classifications)

    findings, suppressed, severities = [], 0, []
    for c in classifications:
        indicators = detect(c.observation, cfg)
        reportable = []
        for ind in indicators:
            if state.should_report(c.identity, ind.rule_id, cooldown_hours=cooldown):
                reportable.append(ind)
                severities.append(ind.severity)
            else:
                suppressed += 1
        if reportable:
            findings.append((c, reportable))

    # 4 — evidence for the AI stages
    evidence = build_evidence(scan_id, platform.system(), findings)

    # 5 — analyst, then 6 — independent checker
    analyst = checker = None
    if evidence.is_empty():
        print("no new or changed activity triggered a heuristic — no AI call made.")
    elif offline or not backend.available():
        reason = "offline mode requested" if offline else "GROQ_API_KEY is not set"
        # Still recorded and still forces human review — no reasoning was applied to the
        # evidence — but flagged as a deliberate skip so the log does not claim a crash.
        failures.append({"at": utcnow(), "stage": "analyst", "reason": reason,
                         "action": "skipped both AI stages; kept local observations",
                         "recoverable": True, "kind": "skipped"})
    else:
        try:
            analyst = run_analyst(backend, evidence)
        except AIError as exc:
            failures.append({"at": utcnow(), "stage": "analyst", "reason": exc.reason,
                             "action": "kept local observations; no assessment produced",
                             "recoverable": exc.recoverable})
        if analyst is not None:
            try:
                checker = run_checker(backend, evidence, analyst)
            except AIError as exc:
                failures.append({"at": utcnow(), "stage": "checker", "reason": exc.reason,
                                 "action": "analyst assessment left unverified",
                                 "recoverable": exc.recoverable})

    # 7 — the boundary decides. Not the models.
    final = resolve_final(analyst, checker, indicator_severities=severities,
                          failures=failures, had_candidates=not evidence.is_empty())
    status = status_for(final, failures)

    # 8 — commit memory
    state.record_scan(classifications)
    state.add_assessment({"at": utcnow(), "scan_id": scan_id, "risk": final.risk,
                          "confidence": final.confidence,
                          "needs_human_review": final.needs_human_review})
    for f in failures:
        state.add_failure(f)
    save_state(workdir, state)

    # 9 — report to the operator
    print(f"\n─── scan {scan_id} (#{state.scan_count}, {time.time() - started:.2f}s) ───")
    print(f"observed {snapshot.total_seen}   new {counts[NEW]}   changed {counts[CHANGED]}   "
          f"known {counts['KNOWN']}   suppressed {suppressed}")

    for c, indicators in findings:
        for ind in indicators:
            print(f"  [{ind.severity.upper():<6}] [{c.change_type:<7}] {ind.rule_id}: {ind.evidence}")

    if analyst:
        print(f"\nanalyst  : {analyst['risk']} (confidence {analyst['confidence']:.2f})")
        print(f"           {analyst['reasoning'][:300]}")
    if checker:
        verdict = "agrees" if checker["agrees"] else "disagrees"
        print(f"checker  : {checker['final_risk']} — {verdict} "
              f"(false-positive risk {checker['false_positive_risk']})")
        for label, items in (("unsupported", checker["unsupported_claims"]),
                             ("missing evidence", checker["missing_evidence"]),
                             ("contradictions", checker["contradictions"])):
            for item in items:
                print(f"           ! {label}: {item}")

    for f in failures:
        headline = "AI STAGES SKIPPED" if f.get("kind") == "skipped" else "SCAN FAILED"
        print(f"\n{headline}\n  Reason: {f['reason']}\n  Action: {f['action']}\n"
              f"  Status: {NEEDS_HUMAN_REVIEW}")

    print(f"\nFINAL    : {final.risk}  confidence {final.confidence:.2f}  "
          f"[source: {final.source}]")
    for reason in final.reasons:
        print(f"           · {reason}")
    print(f"STATUS   : {status}")
    if final.needs_human_review:
        print(f"\n>>> {NEEDS_HUMAN_REVIEW} <<<")
        print(f"    {final.recommended_action}")
        print("    The system takes no action. You decide what happens next.")

    append_progress(
        workdir,
        f"{utcnow()} · scan {scan_id} · observed {snapshot.total_seen} · new {counts[NEW]} · "
        f"changed {counts[CHANGED]} · final {final.risk} · status {status}",
    )
    return status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Project 4 — maker/checker security analysis")
    parser.add_argument("--interval", type=int, default=30)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--workdir", type=Path, default=Path("watcher-data"))
    parser.add_argument("--cooldown-hours", type=int, default=24)
    parser.add_argument("--cpu-sample", type=float, default=0.3)
    parser.add_argument("--offline", action="store_true", help="skip both AI stages")
    args = parser.parse_args(argv)

    workdir = args.workdir.resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    cfg = RuleConfig.from_environment()
    backend = GroqBackend()

    print("Security Watcher — Project 4 (read-only, advisory)")
    print(f"workdir: {workdir}")
    if args.offline:
        print("mode: offline — no AI stage will run")
    elif not backend.available():
        print("mode: degraded — GROQ_API_KEY is not set, AI stages will be skipped")
    print("Ctrl+C to stop.")

    last = "OK"
    try:
        while True:
            last = scan_once(workdir, cfg, backend, cpu_sample=args.cpu_sample,
                             cooldown=args.cooldown_hours, offline=args.offline)
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n\nstopped by operator. State is saved. Nothing on this machine was modified.")
        return 0

    return 3 if last != "OK" else 0


if __name__ == "__main__":
    sys.exit(main())
