"""`security_watch()` — the whole workflow as one reusable, repeatable call.

    load state -> observe -> detect -> classify -> select evidence -> analyst ->
    checker -> resolve -> report -> save state -> append progress -> return

Safe to run repeatedly. It is idempotent with respect to the monitored machine: running
it a thousand times changes nothing outside the agent's own working directory.

Authoritative definition: spec/backend_specs/arch/orchestration.md
"""

from __future__ import annotations

import platform
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from ai import DEFAULT_ANALYST_MODEL, DEFAULT_CHECKER_MODEL, AIError, GroqBackend, build_evidence, run_analyst, run_checker
from boundary import DEFAULT_CONFIDENCE_FLOOR, FinalAssessment, resolve_final, status_for
from detection import RuleConfig, detect
from memory import (
    CHANGED,
    KNOWN,
    NEW,
    append_progress,
    load_state,
    save_state,
    summarise,
    utcnow,
)
from observer import observe
from reporting import build_report, write_report


@dataclass
class WatchConfig:
    workdir: Path = Path("watcher-data")
    interval_seconds: int = 30
    max_candidates: int = 12
    cooldown_hours: int = 24
    confidence_floor: float = DEFAULT_CONFIDENCE_FLOOR
    cpu_sample: float = 0.3
    offline: bool = False
    analyst_model: str = DEFAULT_ANALYST_MODEL
    checker_model: str = DEFAULT_CHECKER_MODEL
    rules: RuleConfig = field(default_factory=RuleConfig.from_environment)

    def resolved_workdir(self) -> Path:
        path = Path(self.workdir).resolve()
        path.mkdir(parents=True, exist_ok=True)
        return path


@dataclass
class CycleResult:
    scan_id: str
    report_path: Path
    report: dict
    status: str
    final: FinalAssessment
    counts: dict
    failures: list[dict]
    duration_seconds: float
    event_source: str


def security_watch(
    config: WatchConfig | None = None,
    backend=None,
    *,
    event_source: str = "heartbeat",
    observe_fn=observe,
) -> CycleResult:
    """Run exactly one complete cycle and return what happened.

    `backend` and `observe_fn` are injectable so the whole routine can be exercised
    end to end without a network or a live machine — which is how the test suite
    drives the acceptance scenario.
    """
    config = config or WatchConfig()
    backend = backend if backend is not None else GroqBackend()
    workdir = config.resolved_workdir()

    scan_id = uuid.uuid4().hex[:12]
    started = time.time()
    failures: list[dict] = []

    # 1 — load previous state
    loaded = load_state(workdir)
    state = loaded.state
    if loaded.failure:
        failures.append(loaded.failure)

    # 2 — observe the system
    snapshot = observe_fn(cpu_sample=config.cpu_sample)

    # 3/4 — detect, and isolate what is new or changed
    classifications = state.classify(snapshot.processes)
    counts = summarise(classifications)

    findings: list[tuple] = []
    indicator_rows: list[dict] = []
    severities: list[str] = []
    suppressed = 0

    for c in classifications:
        reportable = []
        for indicator in detect(c.observation, config.rules):
            if state.should_report(c.identity, indicator.rule_id,
                                   cooldown_hours=config.cooldown_hours):
                reportable.append(indicator)
                severities.append(indicator.severity)
                indicator_rows.append({
                    "identity": c.identity,
                    "name": c.observation.name,
                    "change_type": c.change_type,
                    **indicator.to_dict(),
                })
            else:
                suppressed += 1
        if reportable:
            findings.append((c, reportable))

    # 5 — evidence for the AI stages
    evidence = build_evidence(scan_id, platform.system(), findings,
                              max_candidates=config.max_candidates)

    # 6 — analyst, then the independent checker
    analyst = checker = None
    if not evidence.is_empty():
        if config.offline or not getattr(backend, "available", lambda: True)():
            failures.append({
                "at": utcnow(), "stage": "analyst",
                "reason": "offline mode requested" if config.offline
                          else "GROQ_API_KEY is not set",
                "action": "skipped both AI stages; kept local observations",
                "recoverable": True, "kind": "skipped",
            })
        else:
            try:
                analyst = run_analyst(backend, evidence, model=config.analyst_model)
            except AIError as exc:
                failures.append({
                    "at": utcnow(), "stage": "analyst", "reason": exc.reason,
                    "action": "kept local observations; no assessment produced",
                    "recoverable": exc.recoverable,
                })
            if analyst is not None:
                try:
                    checker = run_checker(backend, evidence, analyst,
                                          model=config.checker_model)
                except AIError as exc:
                    failures.append({
                        "at": utcnow(), "stage": "checker", "reason": exc.reason,
                        "action": "analyst assessment left unverified",
                        "recoverable": exc.recoverable,
                    })

    # 7 — the boundary decides, in Python
    final = resolve_final(
        analyst, checker,
        indicator_severities=severities,
        failures=failures,
        had_candidates=not evidence.is_empty(),
        confidence_floor=config.confidence_floor,
    )
    status = status_for(final, failures)

    # 8 — write the report before touching state, so a crash mid-save still leaves
    #     the operator the evidence from this cycle
    timestamp = utcnow()
    report = build_report(
        scan_id=scan_id,
        timestamp=timestamp,
        observations={
            "total": snapshot.total_seen,
            "unreadable": snapshot.unreadable,
            "new": counts[NEW],
            "changed": counts[CHANGED],
            "known": counts[KNOWN],
            "suppressed": suppressed,
            "snapshot_hash": snapshot.snapshot_hash,
        },
        indicators=indicator_rows,
        analyst=analyst,
        checker=checker,
        final=final,
        failures=failures,
        status=status,
        event_source=event_source,
    )
    report_path = write_report(workdir, report)

    # 9 — update persistent state
    state.record_scan(classifications, now=timestamp)
    state.add_assessment({
        "at": timestamp, "scan_id": scan_id, "risk": final.risk,
        "confidence": final.confidence, "needs_human_review": final.needs_human_review,
    })
    for failure in failures:
        state.add_failure(failure)
    save_state(workdir, state)

    # 10 — progress
    append_progress(
        workdir,
        f"{timestamp} · scan {scan_id} · {event_source} · observed {snapshot.total_seen} · "
        f"new {counts[NEW]} · changed {counts[CHANGED]} · suppressed {suppressed} · "
        f"final {final.risk} ({final.confidence:.2f}) · {status}",
    )

    return CycleResult(
        scan_id=scan_id,
        report_path=report_path,
        report=report,
        status=status,
        final=final,
        counts={**counts, "suppressed": suppressed, "total": snapshot.total_seen},
        failures=failures,
        duration_seconds=time.time() - started,
        event_source=event_source,
    )
