"""Every failure mode the requirement names, injected deterministically and verified.

The claim under test is narrow and important: the watcher survives, it records what
went wrong, it recovers where recovery is safe, it keeps the local observations, and
it never lets a scan it could not trust look like a clean one.
"""

from __future__ import annotations

import json

import pytest

from failures import FAULT_STAGE, FAULTS, FaultInjector, failure_record, format_failure
from observer import build_snapshot
from routine import WatchConfig, security_watch
from tests.test_routine import (
    ANALYST,
    BENIGN,
    CHECKER,
    SUSPICIOUS,
    FakeBackend,
    WINDOWS_RULES,
    fake_observer,
)


def config_for(tmp_path, fault="none", **kwargs) -> WatchConfig:
    return WatchConfig(workdir=tmp_path, cpu_sample=0.0, rules=WINDOWS_RULES,
                       faults=FaultInjector(fault), **kwargs)


def run(tmp_path, fault, *responses):
    return security_watch(
        config_for(tmp_path, fault),
        backend=FakeBackend(*(responses or (ANALYST, CHECKER))),
        observe_fn=fake_observer(BENIGN, SUSPICIOUS),
    )


# ── the injector itself ──────────────────────────────────────────────────────


def test_every_documented_fault_has_a_stage():
    assert set(FAULTS) == set(FAULT_STAGE)


def test_unknown_fault_is_rejected_loudly():
    with pytest.raises(ValueError, match="unknown fault"):
        FaultInjector.from_environment("definitely_not_a_fault")


def test_fault_can_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("WATCHER_FAULT", "groq_unavailable")
    assert FaultInjector.from_environment().fault == "groq_unavailable"


def test_no_fault_by_default(monkeypatch):
    monkeypatch.delenv("WATCHER_FAULT", raising=False)
    assert not FaultInjector.from_environment()


# ── every fault: survive, record, keep the evidence, escalate ────────────────


@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_the_watcher_survives_every_documented_fault(tmp_path, fault):
    """No fault may crash the cycle. Each returns a result the loop can continue from."""
    result = run(tmp_path, fault)
    assert result.scan_id
    assert result.report["schema_version"] == 1


@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_every_fault_is_recorded_against_the_right_stage(tmp_path, fault):
    result = run(tmp_path, fault)
    stages = {f["stage"] for f in result.failures}
    assert stages, f"{fault} produced no failure record"
    assert FAULT_STAGE[fault] in stages, f"{fault} was attributed to {stages}"


@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_no_fault_produces_a_falsely_clean_scan(tmp_path, fault):
    """The requirement's core promise: never silently continue as though it succeeded."""
    result = run(tmp_path, fault)
    assert result.status != "OK"
    assert result.final.needs_human_review is True


@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_failures_reach_persistent_state(tmp_path, fault):
    result = run(tmp_path, fault)
    if fault in ("filesystem_error",):
        pytest.skip("state could not be written by design in this fault")
    state = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    assert state["failures"], f"{fault} was not persisted"


# ── AI and network failures must not destroy local observations ──────────────


@pytest.mark.parametrize("fault", ["groq_unavailable", "network_timeout",
                                   "invalid_ai_response"])
def test_ai_failure_preserves_local_observations(tmp_path, fault):
    result = run(tmp_path, fault)
    assert result.report["indicators"], "local observations were lost"
    assert result.report["observations"]["total"] == 2
    assert result.report_path is not None and result.report_path.exists()


def test_invalid_ai_response_is_never_accepted(tmp_path):
    """A confidently wrong model is the dangerous case — shaped right, meaning nothing."""
    result = run(tmp_path, "invalid_ai_response")
    assert result.report["analyst"] is None
    assert result.final.risk != "CERTAINLY_MALICIOUS"
    assert result.final.confidence == 0.0
    assert "terminate" not in json.dumps(result.report).lower()


def test_checker_timeout_leaves_the_analyst_unverified(tmp_path):
    result = run(tmp_path, "network_timeout")
    assert result.report["analyst"] is not None
    assert result.report["checker"] is None
    assert result.final.source == "analyst"
    assert result.final.needs_human_review is True


# ── observation failures ─────────────────────────────────────────────────────


def test_process_denied_reports_unknown_not_all_clear(tmp_path):
    result = run(tmp_path, "process_denied")
    assert result.final.risk == "UNKNOWN"
    assert result.report["observations"]["total"] == 0
    assert result.status == "NEEDS HUMAN REVIEW"


def test_process_denied_does_not_wipe_memory(tmp_path):
    """A blind cycle must not conclude that every remembered process disappeared."""
    cfg = config_for(tmp_path)
    security_watch(cfg, backend=FakeBackend(ANALYST, CHECKER),
                   observe_fn=fake_observer(BENIGN, SUSPICIOUS))
    before = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))["processes"]

    run(tmp_path, "process_denied")
    after = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))["processes"]
    assert set(after) == set(before)


def test_missing_exe_becomes_a_recorded_gap(tmp_path):
    result = run(tmp_path, "missing_exe")
    rule_ids = {i["rule_id"] for i in result.report["indicators"]}
    assert "missing-executable-path" in rule_ids
    gap = next(i for i in result.report["indicators"]
               if i["rule_id"] == "missing-executable-path")
    assert gap["severity"] == "info"
    assert "Evidence gap" in gap["note"]


def test_unexpected_process_data_does_not_crash_the_observer():
    """A malformed record degrades into gaps, never into a lost snapshot."""
    snapshot = build_snapshot({
        1: {"pid": 1, "name": None, "exe": 12345, "ppid": "not-a-pid",
            "cmdline": {"unexpected": "shape"}, "memory_info": "nonsense"},
        2: {"pid": 2},
        3: "not even a dict",
    })
    assert snapshot.total_seen == 3
    first = snapshot.processes[0]
    assert first.name == "?" and first.exe is None and first.ppid is None
    assert "name" in first.gaps


# ── state failures ───────────────────────────────────────────────────────────


def test_corrupt_state_is_quarantined_and_the_cycle_continues(tmp_path):
    result = run(tmp_path, "state_corrupt")
    quarantined = list(tmp_path.glob("state.corrupt.*.json"))
    assert quarantined, "the unusable file must be preserved for the operator"
    assert (tmp_path / "state.json").exists(), "a fresh state must have been written"
    assert result.report["observations"]["total"] == 2, "observation continued"
    assert any(f["stage"] == "state_load" for f in result.failures)


def test_filesystem_error_on_save_still_returns_a_report(tmp_path):
    result = run(tmp_path, "filesystem_error")
    assert result.report_path is not None and result.report_path.exists()
    assert any(f["stage"] == "state_save" for f in result.failures)
    assert result.status == "NEEDS HUMAN REVIEW"


def test_report_write_failure_is_recorded_not_swallowed(tmp_path):
    result = run(tmp_path, "report_corrupt")
    assert result.report_path is None
    assert any(f["stage"] == "report" for f in result.failures)
    assert result.status == "NEEDS HUMAN REVIEW"
    assert result.report["indicators"], "the in-memory result is still returned"


# ── the loop continues ───────────────────────────────────────────────────────


def test_the_loop_recovers_on_the_next_cycle(tmp_path):
    """Detect -> record -> recover -> continue. The next clean cycle is clean."""
    run(tmp_path, "groq_unavailable")

    healthy = security_watch(
        config_for(tmp_path),
        backend=FakeBackend(ANALYST, CHECKER),
        observe_fn=fake_observer(BENIGN, SUSPICIOUS),
    )
    assert healthy.failures == []
    assert healthy.status == "OK"

    state = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    assert state["scan_count"] == 2
    assert state["failures"], "the earlier failure is still on the record"


def test_a_fault_never_leaks_outside_the_workdir(tmp_path):
    workdir = tmp_path / "agent"
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    for fault in sorted(FAULTS):
        security_watch(config_for(workdir, fault), backend=FakeBackend(ANALYST, CHECKER),
                       observe_fn=fake_observer(BENIGN, SUSPICIOUS))
    assert list(outside.iterdir()) == []


# ── the log format the requirement specifies ─────────────────────────────────


def test_failure_log_block_has_the_required_shape():
    block = format_failure(
        failure_record("analyst", "Groq API unavailable", "Saved local evidence"),
        "NEEDS HUMAN REVIEW",
    )
    lines = block.splitlines()
    assert lines[0] == "SCAN FAILED"
    assert lines[1] == "Reason: Groq API unavailable"
    assert lines[2] == "Action: Saved local evidence"
    assert lines[3] == "Status: NEEDS HUMAN REVIEW"


def test_a_deliberate_skip_is_not_labelled_a_crash():
    block = format_failure(
        failure_record("analyst", "offline mode requested", "skipped both AI stages",
                       kind="skipped"),
        "NEEDS HUMAN REVIEW",
    )
    assert block.startswith("AI STAGES SKIPPED")


def test_failure_records_share_one_shape():
    record = failure_record("observe", "why", "what was done")
    assert set(record) == {"at", "stage", "reason", "action", "recoverable", "kind"}
