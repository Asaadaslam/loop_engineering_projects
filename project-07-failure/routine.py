"""`security_watch()` — one reusable cycle, now hardened against failure at every stage.

    load state -> observe -> detect -> classify -> select evidence -> analyst ->
    checker -> resolve -> report -> save state -> append progress -> return

Project 5 assumed each stage worked. This version assumes none of them do. Every stage
is wrapped so that a failure is *detected, recorded, recovered from where safe, and
carried into the report* — and so that a scan which could not be trusted is never
allowed to look like a clean one.

Authoritative definitions:
  spec/backend_specs/arch/orchestration.md
  spec/backend_specs/arch/resilience.md
"""

from __future__ import annotations

import platform
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from ai import (
    DEFAULT_ANALYST_MODEL,
    DEFAULT_CHECKER_MODEL,
    AIError,
    GroqBackend,
    build_evidence,
    run_analyst,
    run_checker,
)
from boundary import DEFAULT_CONFIDENCE_FLOOR, FinalAssessment, resolve_final, status_for
from detection import RuleConfig, detect
from failures import FaultInjector, FaultyBackend, failure_record, faulty_observer
from memory import (
    CHANGED,
    KNOWN,
    NEW,
    WatcherState,
    append_progress,
    load_state,
    save_state,
    summarise,
    utcnow,
)
from observer import Snapshot, observe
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
    # Above this share of unreadable executable paths the scan is too blind to trust.
    # Measured baseline on a normal unprivileged run: 1.0%.
    max_exe_gap_rate: float = 0.25
    analyst_model: str = DEFAULT_ANALYST_MODEL
    checker_model: str = DEFAULT_CHECKER_MODEL
    rules: RuleConfig = field(default_factory=RuleConfig.from_environment)
    faults: FaultInjector = field(default_factory=FaultInjector)

    def resolved_workdir(self) -> Path:
        path = Path(self.workdir).resolve()
        path.mkdir(parents=True, exist_ok=True)
        return path


@dataclass
class CycleResult:
    scan_id: str
    report_path: Path | None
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
    """Run exactly one complete cycle and return what happened, whatever happened."""
    config = config or WatchConfig()
    backend = backend if backend is not None else GroqBackend()
    workdir = config.resolved_workdir()

    if config.faults:
        observe_fn = faulty_observer(observe_fn, config.faults)
        backend = FaultyBackend(backend, config.faults)
        if config.faults.active("state_corrupt"):
            from failures import corrupt_state_file
            corrupt_state_file(workdir)

    scan_id = uuid.uuid4().hex[:12]
    started = time.time()
    failures: list[dict] = []

    # ── 1. load previous state ───────────────────────────────────────────
    # A corrupt file is quarantined and a fresh state begun. The observations from
    # this cycle are still worth having; the memory of earlier ones is simply gone.
    try:
        loaded = load_state(workdir)
        state = loaded.state
        if loaded.failure:
            failures.append({**loaded.failure, "kind": "failure"})
    except OSError as exc:
        state = WatcherState()
        failures.append(failure_record(
            "state_load", f"{type(exc).__name__}: {exc}",
            "started with empty memory; earlier observations are unavailable this cycle"))

    # ── 2. observe ───────────────────────────────────────────────────────
    # The one stage with no fallback: without a snapshot there is nothing to assess,
    # so the cycle reports that plainly rather than inventing an all-clear.
    snapshot: Snapshot | None = None
    try:
        snapshot = observe_fn(cpu_sample=config.cpu_sample)
    except Exception as exc:
        failures.append(failure_record(
            "observe", f"{type(exc).__name__}: {exc}",
            "no snapshot was taken; memory was left untouched rather than "
            "recording every process as gone"))

    # An observation can also succeed while being too degraded to trust. That is not an
    # exception, so it has to be measured. Both thresholds are calibrated against a
    # normal unprivileged run on a 300-process host: 1.0% of processes had an
    # unreadable exe and 0 records were malformed.
    if snapshot is not None:
        if snapshot.malformed:
            failures.append(failure_record(
                "observe",
                f"{snapshot.malformed} of {snapshot.total_seen} process record(s) were "
                f"malformed (fields present but the wrong type)",
                "degraded those records to evidence gaps; the rest of the scan continued"))

        exe_gap_rate = snapshot.gap_rate("exe")
        if exe_gap_rate > config.max_exe_gap_rate:
            failures.append(failure_record(
                "observe",
                f"executable path unavailable for {exe_gap_rate:.0%} of processes "
                f"(threshold {config.max_exe_gap_rate:.0%})",
                "path-based rules could not run for those processes; recorded as "
                "evidence gaps rather than treated as clean"))

    # ── 3/4. detect and classify ─────────────────────────────────────────
    classifications: list = []
    findings: list[tuple] = []
    indicator_rows: list[dict] = []
    severities: list[str] = []
    suppressed = 0
    counts = {NEW: 0, KNOWN: 0, CHANGED: 0}

    if snapshot is not None:
        try:
            classifications = state.classify(snapshot.processes)
            counts = summarise(classifications)
        except Exception as exc:
            failures.append(failure_record(
                "detect", f"classification failed: {type(exc).__name__}: {exc}",
                "treated the cycle as unclassified"))

        for c in classifications:
            try:
                indicators = detect(c.observation, config.rules)
            except Exception as exc:
                # One bad rule must not cost us the other 299 processes.
                failures.append(failure_record(
                    "detect", f"rule evaluation failed for {c.observation.name}: {exc}",
                    "skipped this process; the rest of the scan continued"))
                continue

            reportable = []
            for indicator in indicators:
                if state.should_report(c.identity, indicator.rule_id,
                                       cooldown_hours=config.cooldown_hours):
                    reportable.append(indicator)
                    severities.append(indicator.severity)
                    indicator_rows.append({
                        "identity": c.identity, "name": c.observation.name,
                        "change_type": c.change_type, **indicator.to_dict(),
                    })
                else:
                    suppressed += 1
            if reportable:
                findings.append((c, reportable))

    # ── 5. evidence ──────────────────────────────────────────────────────
    evidence = build_evidence(scan_id, platform.system(), findings,
                              max_candidates=config.max_candidates)

    # ── 6. analyst, then the independent checker ─────────────────────────
    analyst = checker = None
    if not evidence.is_empty():
        if config.offline or not getattr(backend, "available", lambda: True)():
            failures.append(failure_record(
                "analyst",
                "offline mode requested" if config.offline else "GROQ_API_KEY is not set",
                "skipped both AI stages; kept local observations", kind="skipped"))
        else:
            try:
                analyst = run_analyst(backend, evidence, model=config.analyst_model)
            except AIError as exc:
                failures.append(failure_record(
                    "analyst", exc.reason,
                    "kept local observations; no assessment produced",
                    recoverable=exc.recoverable))
            except Exception as exc:
                failures.append(failure_record(
                    "analyst", f"unexpected: {type(exc).__name__}: {exc}",
                    "kept local observations; no assessment produced"))

            if analyst is not None:
                try:
                    checker = run_checker(backend, evidence, analyst,
                                          model=config.checker_model)
                except AIError as exc:
                    failures.append(failure_record(
                        "checker", exc.reason, "analyst assessment left unverified",
                        recoverable=exc.recoverable))
                except Exception as exc:
                    failures.append(failure_record(
                        "checker", f"unexpected: {type(exc).__name__}: {exc}",
                        "analyst assessment left unverified"))

    # ── 7. the boundary decides, in Python ───────────────────────────────
    final = resolve_final(
        analyst, checker,
        indicator_severities=severities,
        failures=failures,
        had_candidates=not evidence.is_empty() or snapshot is None,
        confidence_floor=config.confidence_floor,
    )
    if snapshot is None:
        final.needs_human_review = True
        final.risk = "UNKNOWN"
        final.source = "none"
        final.confidence = 0.0
        final.recommended_action = (
            "The system could not observe this machine, so nothing was assessed. "
            "Check permissions and run the scan again."
        )
    status = status_for(final, failures)

    # ── 8. report — written even when everything above failed ────────────
    timestamp = utcnow()
    report = build_report(
        scan_id=scan_id,
        timestamp=timestamp,
        observations={
            "total": snapshot.total_seen if snapshot else 0,
            "unreadable": snapshot.unreadable if snapshot else 0,
            "new": counts[NEW], "changed": counts[CHANGED], "known": counts[KNOWN],
            "suppressed": suppressed,
            "snapshot_hash": snapshot.snapshot_hash if snapshot else None,
        },
        indicators=indicator_rows,
        analyst=analyst, checker=checker, final=final,
        failures=failures, status=status, event_source=event_source,
    )

    report_path: Path | None = None
    writer = write_report
    if config.faults.active("report_corrupt"):
        from failures import failing_writer
        writer = failing_writer("cannot write report: disk error")
    try:
        report_path = writer(workdir, report)
    except OSError as exc:
        record = failure_record(
            "report", f"{type(exc).__name__}: {exc}",
            "report could not be written to disk; the cycle result is still returned "
            "in memory and the failure is recorded in state")
        failures.append(record)
        report["failures"] = failures
        report["status"] = status = "NEEDS HUMAN REVIEW"
        report["final"]["needs_human_review"] = True
        final.needs_human_review = True

    # ── 9. update persistent state ───────────────────────────────────────
    if snapshot is not None and classifications:
        state.record_scan(classifications, now=timestamp)
    state.add_assessment({
        "at": timestamp, "scan_id": scan_id, "risk": final.risk,
        "confidence": final.confidence, "needs_human_review": final.needs_human_review,
    })
    for failure in failures:
        state.add_failure(failure)

    saver = save_state
    if config.faults.active("filesystem_error"):
        from failures import failing_writer
        saver = failing_writer("cannot write state: read-only filesystem")
    try:
        saver(workdir, state)
    except OSError as exc:
        failures.append(failure_record(
            "state_save", f"{type(exc).__name__}: {exc}",
            "memory was not persisted; the next cycle will re-report this activity as new"))
        report["failures"] = failures
        report["status"] = status = "NEEDS HUMAN REVIEW"
        report["final"]["needs_human_review"] = True
        final.needs_human_review = True

    # ── 10. progress ─────────────────────────────────────────────────────
    try:
        append_progress(
            workdir,
            f"{timestamp} · scan {scan_id} · {event_source} · "
            f"observed {report['observations']['total']} · new {counts[NEW]} · "
            f"changed {counts[CHANGED]} · suppressed {suppressed} · "
            f"final {final.risk} ({final.confidence:.2f}) · {status}"
            + (f" · {len(failures)} failure(s)" if failures else ""),
        )
    except OSError:
        pass  # the progress log is a convenience; losing a line is not a security event

    return CycleResult(
        scan_id=scan_id,
        report_path=report_path,
        report=report,
        status=status,
        final=final,
        counts={**counts, "suppressed": suppressed,
                "total": report["observations"]["total"]},
        failures=failures,
        duration_seconds=time.time() - started,
        event_source=event_source,
    )
