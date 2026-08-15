"""Event sources: what wakes the agent when nothing is on a timer.

A heartbeat asks "has anything changed?" every N seconds and pays the full cost of a
scan to find out. An event lets something *else* answer that question cheaply, and only
then pays for the scan.

Both sources here are read-only and unprivileged. No kernel hooks, no filesystem
drivers, no ETW/eBPF subscriptions — the requirement is explicit that the first
implementation must not go there, and the point lands without it.

Authoritative definition: spec/backend_specs/arch/orchestration.md
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol

from observer import cheap_snapshot_hash

HEARTBEAT = "heartbeat"
TRIGGER_FILE = "trigger_file"
SNAPSHOT_CHANGE = "snapshot_change"


@dataclass
class Event:
    kind: str
    detail: str
    at: float


class EventSource(Protocol):
    kind: str

    def poll(self) -> Event | None: ...


class TriggerFileSource:
    """Wakes when a watched file's modification time changes, or it appears/disappears.

    Strictly read-only: it stats the path and nothing else. It never creates, writes,
    moves, truncates, or deletes the trigger — so the operator (or another tool) owns
    the file completely, and the agent leaves no trace in it.

    The last-seen mtime is held in memory, so an unchanged file never re-fires.
    """

    kind = TRIGGER_FILE

    def __init__(self, path: Path | str, clock: Callable[[], float] = time.time):
        self.path = Path(path)
        self.clock = clock
        self._last = self._read()

    def _read(self) -> float | None:
        try:
            return self.path.stat().st_mtime
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError:
            # A permission or IO error is not an event. Treat it as "no change" so a
            # broken path cannot spam the agent with cycles.
            return self._last if hasattr(self, "_last") else None

    def poll(self) -> Event | None:
        current = self._read()
        if current == self._last:
            return None

        if self._last is None:
            detail = f"{self.path.name} appeared"
        elif current is None:
            detail = f"{self.path.name} disappeared"
        else:
            detail = f"{self.path.name} was modified"

        self._last = current
        return Event(self.kind, detail, self.clock())


class SnapshotChangeSource:
    """Wakes when the set of running (name, exe) pairs changes.

    Uses the cheap hash — name and exe only — which costs about 68 ms against the
    ~9.2 s of a full observation on a 300-process host. Polling this every few seconds
    is affordable in a way that running the real cycle every few seconds is not.
    """

    kind = SNAPSHOT_CHANGE

    def __init__(self, hash_fn: Callable[[], str] = cheap_snapshot_hash,
                 clock: Callable[[], float] = time.time):
        self.hash_fn = hash_fn
        self.clock = clock
        self._last = self._safe_hash()

    def _safe_hash(self) -> str | None:
        try:
            return self.hash_fn()
        except Exception:
            # An observation error is handled by the scan, not by the event loop.
            return None

    def poll(self) -> Event | None:
        current = self._safe_hash()
        if current is None or current == self._last:
            return None
        self._last = current
        return Event(self.kind, "the set of running processes changed", self.clock())


class EventLoop:
    """Polls its sources and hands back events. It does not run scans itself.

    Keeping the loop free of the workflow is what makes it testable: the tests drive
    it with fake sources and a fake clock, and assert on which events came out.
    """

    def __init__(self, sources: list[EventSource], poll_seconds: float = 5.0,
                 sleep_fn: Callable[[float], None] = time.sleep):
        self.sources = sources
        self.poll_seconds = poll_seconds
        self.sleep_fn = sleep_fn
        self.polls = 0

    def poll_once(self) -> list[Event]:
        self.polls += 1
        return [event for event in (s.poll() for s in self.sources) if event is not None]

    def run(self, on_event: Callable[[Event], None], max_events: int = 0,
            max_polls: int = 0) -> int:
        """Poll until `max_events` have fired (0 = forever). Returns the event count."""
        fired = 0
        while True:
            for event in self.poll_once():
                on_event(event)
                fired += 1
                if max_events and fired >= max_events:
                    return fired
            if max_polls and self.polls >= max_polls:
                return fired
            self.sleep_fn(self.poll_seconds)


def default_sources(trigger_path: Path | str) -> list[EventSource]:
    return [TriggerFileSource(trigger_path), SnapshotChangeSource()]
