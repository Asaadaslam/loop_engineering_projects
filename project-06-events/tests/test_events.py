"""Tests for the event sources — deterministic, with a fake clock and fake hashes."""

from __future__ import annotations

import os
import time

import pytest

from events import (
    SNAPSHOT_CHANGE,
    TRIGGER_FILE,
    Event,
    EventLoop,
    SnapshotChangeSource,
    TriggerFileSource,
)


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class ScriptedHash:
    """Returns a scripted sequence of snapshot hashes."""

    def __init__(self, *values):
        self.values = list(values)
        self.calls = 0

    def __call__(self) -> str:
        self.calls += 1
        return self.values[min(self.calls - 1, len(self.values) - 1)]


# ── trigger file ─────────────────────────────────────────────────────────────


def test_unchanged_trigger_file_does_not_fire(tmp_path):
    trigger = tmp_path / "trigger"
    trigger.write_text("x", encoding="utf-8")

    source = TriggerFileSource(trigger, clock=FakeClock())
    assert source.poll() is None
    assert source.poll() is None


def test_touching_the_trigger_file_fires_once(tmp_path):
    trigger = tmp_path / "trigger"
    trigger.write_text("x", encoding="utf-8")
    source = TriggerFileSource(trigger, clock=FakeClock())

    os.utime(trigger, (time.time() + 10, time.time() + 10))

    event = source.poll()
    assert event is not None
    assert event.kind == TRIGGER_FILE
    assert "modified" in event.detail
    assert source.poll() is None, "an unchanged file must not re-fire"


def test_creating_a_missing_trigger_file_fires(tmp_path):
    trigger = tmp_path / "not-yet"
    source = TriggerFileSource(trigger, clock=FakeClock())
    assert source.poll() is None

    trigger.write_text("x", encoding="utf-8")
    event = source.poll()
    assert event is not None and "appeared" in event.detail


def test_removing_the_trigger_file_fires(tmp_path):
    trigger = tmp_path / "trigger"
    trigger.write_text("x", encoding="utf-8")
    source = TriggerFileSource(trigger, clock=FakeClock())

    trigger.unlink()
    event = source.poll()
    assert event is not None and "disappeared" in event.detail


def test_the_handler_never_modifies_the_trigger_file(tmp_path):
    """Read-only means read-only: the agent leaves no trace in the file it watches."""
    trigger = tmp_path / "trigger"
    trigger.write_text("operator content", encoding="utf-8")
    before = trigger.stat()

    source = TriggerFileSource(trigger, clock=FakeClock())
    for _ in range(5):
        source.poll()

    after = trigger.stat()
    assert trigger.read_text(encoding="utf-8") == "operator content"
    assert (after.st_mtime, after.st_size) == (before.st_mtime, before.st_size)
    assert [p.name for p in tmp_path.iterdir()] == ["trigger"]


# ── snapshot change ──────────────────────────────────────────────────────────


def test_unchanged_snapshot_does_not_fire():
    source = SnapshotChangeSource(hash_fn=ScriptedHash("aaa"), clock=FakeClock())
    assert source.poll() is None
    assert source.poll() is None


def test_a_new_process_fires_a_snapshot_event():
    source = SnapshotChangeSource(hash_fn=ScriptedHash("aaa", "bbb"), clock=FakeClock())
    event = source.poll()
    assert event is not None
    assert event.kind == SNAPSHOT_CHANGE
    assert source.poll() is None, "the new state becomes the baseline"


def test_an_observation_error_is_not_an_event():
    def boom():
        raise PermissionError("access denied")

    source = SnapshotChangeSource(hash_fn=boom, clock=FakeClock())
    assert source.poll() is None


# ── the loop ─────────────────────────────────────────────────────────────────


class StubSource:
    kind = "stub"

    def __init__(self, *events):
        self.events = list(events)

    def poll(self):
        return self.events.pop(0) if self.events else None


def test_loop_delivers_events_to_the_handler():
    seen = []
    loop = EventLoop([StubSource(Event("stub", "one", 1.0), Event("stub", "two", 2.0))],
                     poll_seconds=0, sleep_fn=lambda _: None)
    fired = loop.run(seen.append, max_events=2)

    assert fired == 2
    assert [e.detail for e in seen] == ["one", "two"]


def test_a_quiet_system_produces_no_cycles_at_all():
    """The whole point: an unchanged machine costs polls, not scans."""
    seen = []
    loop = EventLoop([StubSource()], poll_seconds=0, sleep_fn=lambda _: None)
    fired = loop.run(seen.append, max_polls=20)

    assert fired == 0
    assert seen == []
    assert loop.polls == 20


def test_loop_polls_every_source():
    a = StubSource(Event("a", "from a", 1.0))
    b = StubSource(Event("b", "from b", 1.0))
    loop = EventLoop([a, b], poll_seconds=0, sleep_fn=lambda _: None)
    assert {e.kind for e in loop.poll_once()} == {"a", "b"}


def test_loop_stops_at_max_polls_when_nothing_fires():
    loop = EventLoop([StubSource()], poll_seconds=0, sleep_fn=lambda _: None)
    assert loop.run(lambda _: None, max_polls=3) == 0
    assert loop.polls == 3


@pytest.mark.parametrize("kind", [TRIGGER_FILE, SNAPSHOT_CHANGE])
def test_event_kinds_are_the_contract_vocabulary(kind):
    assert kind in ("trigger_file", "snapshot_change")
