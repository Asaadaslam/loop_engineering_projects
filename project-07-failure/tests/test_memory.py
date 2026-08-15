"""Deterministic tests for persistent memory: NEW/KNOWN/CHANGED, cooldown, durability."""

from __future__ import annotations

import json

import pytest

from memory import (
    CHANGED,
    KNOWN,
    NEW,
    SCHEMA_VERSION,
    WatcherState,
    append_progress,
    characteristics_of,
    identity_of,
    load_state,
    save_state,
    summarise,
)
from models import ProcessObservation


def obs(**kwargs) -> ProcessObservation:
    base = {"pid": 100, "name": "unknown.exe", "username": "HOST\\user",
            "exe": r"C:\Users\User\AppData\Local\Temp\unknown.exe"}
    base.update(kwargs)
    return ProcessObservation.from_dict(base)


# ── the requirement's worked example ─────────────────────────────────────────


def test_first_scan_new_second_scan_known_changed_exe_changed():
    """unknown.exe -> NEW, then KNOWN, then CHANGED when its path moves."""
    state = WatcherState()
    sample = obs()

    first = state.classify([sample])
    assert first[0].change_type == NEW
    state.record_scan(first, now="2026-08-15T12:00:00+00:00")

    second = state.classify([sample])
    assert second[0].change_type == KNOWN
    state.record_scan(second, now="2026-08-15T12:00:30+00:00")

    moved = obs(exe=r"C:\Users\User\Downloads\unknown.exe")
    third = state.classify([moved])
    assert third[0].change_type == CHANGED
    assert third[0].previous_exe == r"C:\Users\User\AppData\Local\Temp\unknown.exe"


def test_changed_fires_on_a_new_parent():
    state = WatcherState()
    state.record_scan(state.classify([obs(parent_name="explorer.exe")]))
    assert state.classify([obs(parent_name="WINWORD.EXE")])[0].change_type == CHANGED


def test_cmdline_alone_does_not_fire_changed():
    """Deliberate: browsers vary arguments per launch (handles, GUIDs, ports).

    Including cmdline in the fingerprint reported 97 of 300 processes as CHANGED ten
    seconds apart on a quiet machine. The command line still reaches the analyst as
    evidence — it just does not decide what counts as drift.
    """
    state = WatcherState()
    state.record_scan(state.classify([obs(cmdline="chrome --field-trial-handle=2140")]))
    assert state.classify([obs(cmdline="chrome --field-trial-handle=9987")])[0].change_type == KNOWN


def test_many_instances_of_one_name_settle_to_known():
    """Regression: thirty renderer processes share a name and a user.

    Storing one characteristics value per identity meant each instance overwrote the
    previous one, so every scan re-reported the whole family as CHANGED.
    """
    family = [
        obs(pid=p, name="msedgewebview2.exe", exe=r"C:\Program Files\Edge\msedgewebview2.exe",
            parent_name=parent, cmdline=f"--type=renderer --handle={p}")
        for p, parent in zip(range(1, 31), ["msedge.exe", "msedgewebview2.exe"] * 15)
    ]
    state = WatcherState()
    state.record_scan(state.classify(family))

    second = state.classify(family)
    assert {c.change_type for c in second} == {KNOWN}

    state.record_scan(second)
    third = state.classify(family)
    assert {c.change_type for c in third} == {KNOWN}


def test_remembered_instance_shapes_are_bounded():
    state = WatcherState()
    for i in range(100):
        state.record_scan(state.classify([obs(exe=rf"C:\path{i}\unknown.exe")]))
    entry = next(iter(state.processes.values()))
    assert len(entry["char_hashes"]) == 24


def test_pid_churn_alone_is_not_a_change():
    """A benign restart gives a new pid. That must not read as CHANGED."""
    state = WatcherState()
    state.record_scan(state.classify([obs(pid=100)]))
    assert state.classify([obs(pid=99999)])[0].change_type == KNOWN


def test_identity_excludes_exe_so_a_moved_binary_is_changed_not_new():
    a = obs(exe=r"C:\a\unknown.exe")
    b = obs(exe=r"C:\b\unknown.exe")
    assert identity_of(a) == identity_of(b)
    assert characteristics_of(a) != characteristics_of(b)


def test_unreadable_field_produces_a_stable_hash():
    """A None field must hash consistently, or the process flaps KNOWN/CHANGED forever."""
    a = obs(cmdline=None)
    b = obs(cmdline=None)
    assert characteristics_of(a) == characteristics_of(b)


def test_summarise_counts_each_class():
    state = WatcherState()
    known = obs(name="known.exe")
    state.record_scan(state.classify([known]))
    counts = summarise(state.classify([known, obs(name="brandnew.exe")]))
    assert counts == {NEW: 1, KNOWN: 1, CHANGED: 0}


# ── duplicate-alert suppression ──────────────────────────────────────────────


def test_repeated_unchanged_indicator_is_suppressed_after_the_first_report():
    state = WatcherState()
    assert state.should_report("id1", "temp-dir-exec", now="2026-08-15T12:00:00+00:00") is True
    assert state.should_report("id1", "temp-dir-exec", now="2026-08-15T12:00:30+00:00") is False
    assert state.should_report("id1", "temp-dir-exec", now="2026-08-15T13:00:00+00:00") is False


def test_suppression_expires_after_the_cooldown_window():
    state = WatcherState()
    state.should_report("id1", "temp-dir-exec", now="2026-08-15T12:00:00+00:00")
    later = "2026-08-16T13:00:00+00:00"  # 25 hours later, cooldown is 24
    assert state.should_report("id1", "temp-dir-exec", now=later) is True


def test_suppression_still_records_the_observation():
    """Suppression hides a repeat from the alert list. It never erases the evidence."""
    state = WatcherState()
    state.should_report("id1", "temp-dir-exec", now="2026-08-15T12:00:00+00:00")
    state.should_report("id1", "temp-dir-exec", now="2026-08-15T12:00:30+00:00")
    entry = state.indicators["id1::temp-dir-exec"]
    assert entry["last_seen"] == "2026-08-15T12:00:30+00:00"
    assert entry["times_reported"] == 1


def test_different_rules_suppress_independently():
    state = WatcherState()
    assert state.should_report("id1", "temp-dir-exec", now="2026-08-15T12:00:00+00:00") is True
    assert state.should_report("id1", "unusual-parent-child", now="2026-08-15T12:00:00+00:00") is True


def test_unparseable_timestamp_does_not_suppress_forever():
    """A corrupt timestamp must fail open (report) rather than silence the alert."""
    state = WatcherState()
    state.indicators["id1::temp-dir-exec"] = {
        "first_seen": "not-a-date", "last_seen": "not-a-date",
        "last_reported": "not-a-date", "times_reported": 1,
    }
    assert state.should_report("id1", "temp-dir-exec", now="2026-08-15T12:00:00+00:00") is True


# ── durability ───────────────────────────────────────────────────────────────


def test_state_survives_a_restart(tmp_path):
    state = WatcherState()
    state.record_scan(state.classify([obs()]), now="2026-08-15T12:00:00+00:00")
    save_state(tmp_path, state)

    reloaded = load_state(tmp_path).state
    assert reloaded.scan_count == 1
    assert reloaded.last_scan == "2026-08-15T12:00:00+00:00"
    assert reloaded.classify([obs()])[0].change_type == KNOWN


def test_missing_state_file_is_a_normal_first_run(tmp_path):
    result = load_state(tmp_path)
    assert result.failure is None
    assert result.state.scan_count == 0


def test_malformed_state_is_quarantined_not_parsed(tmp_path):
    (tmp_path / "state.json").write_text("{not json at all", encoding="utf-8")
    result = load_state(tmp_path)

    assert result.failure is not None
    assert result.failure["stage"] == "state_load"
    assert result.failure["recoverable"] is True
    assert result.quarantined is not None and result.quarantined.exists()
    assert not (tmp_path / "state.json").exists()
    assert result.state.scan_count == 0


def test_unknown_schema_version_is_quarantined(tmp_path):
    (tmp_path / "state.json").write_text(
        json.dumps({"schema_version": 999, "scan_count": 7}), encoding="utf-8"
    )
    result = load_state(tmp_path)
    assert result.failure is not None
    assert "999" in result.failure["reason"]
    assert result.state.scan_count == 0


def test_saved_state_declares_its_schema_version(tmp_path):
    save_state(tmp_path, WatcherState())
    data = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == SCHEMA_VERSION


def test_save_leaves_no_temp_file_behind(tmp_path):
    save_state(tmp_path, WatcherState())
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


def test_state_never_stores_a_raw_username(tmp_path):
    state = WatcherState()
    state.record_scan(state.classify([obs(username="HOST\\realperson")]))
    save_state(tmp_path, state)
    assert "realperson" not in (tmp_path / "state.json").read_text(encoding="utf-8")


# ── bounded history ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("adder,bucket", [("add_assessment", "assessments"),
                                          ("add_failure", "failures")])
def test_history_is_bounded(adder, bucket):
    state = WatcherState()
    for i in range(200):
        getattr(state, adder)({"n": i})
    entries = getattr(state, bucket)
    assert len(entries) == 50
    assert entries[-1]["n"] == 199  # newest kept, oldest dropped


# ── progress log ─────────────────────────────────────────────────────────────


def test_progress_is_append_only(tmp_path):
    append_progress(tmp_path, "first cycle")
    append_progress(tmp_path, "second cycle")
    text = (tmp_path / "progress.md").read_text(encoding="utf-8")
    assert text.index("first cycle") < text.index("second cycle")
    assert text.count("# Security Watcher") == 1
