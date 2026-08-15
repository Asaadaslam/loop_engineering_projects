"""Persistent memory: state that survives restarts, and the NEW / KNOWN / CHANGED verdict.

Without this, the watcher re-discovers the world every 30 seconds and alerts on the
same unchanged process forever — which is how an operator learns to ignore a tool.

Authoritative definitions:
  spec/backend_specs/arch/memory.md
  spec/backend_specs/contract/state_contract.md
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from models import ProcessObservation

SCHEMA_VERSION = 1
STATE_FILENAME = "state.json"
MAX_ASSESSMENTS = 50
MAX_FAILURES = 50
MAX_CHAR_HASHES = 24  # distinct instance shapes remembered per identity
DEFAULT_COOLDOWN_HOURS = 24

NEW, KNOWN, CHANGED = "NEW", "KNOWN", "CHANGED"


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def identity_of(obs: ProcessObservation) -> str:
    """Stable identity for a process across restarts and pid churn.

    Deliberately excludes the executable path. Hashing the path into the identity
    would make a moved binary look like a brand-new process instead of a CHANGED one,
    and a moved binary is exactly the case worth noticing.
    """
    return _sha(f"{(obs.name or '?').lower()}|{(obs.username or '?').lower()}")


def characteristics_of(obs: ProcessObservation) -> str:
    """Hash of the things that, when they change, make a known process interesting.

    Command line is deliberately NOT included. Browsers and service hosts spawn
    instances whose arguments carry per-launch handles and GUIDs, so hashing cmdline
    reported ~97 of 300 processes as CHANGED ten seconds apart — noise that buries the
    one finding that mattered. Executable path and parent are the characteristics that
    actually indicate drift; the command line still reaches the analyst as evidence.

    Missing values render as the literal '?' so an unreadable field produces a stable
    hash rather than flapping between CHANGED and KNOWN on every scan.
    """
    parts = [(obs.exe or "?").lower(), (obs.parent_name or "?").lower()]
    return _sha("|".join(parts))


@dataclass
class Classification:
    identity: str
    change_type: str  # NEW | KNOWN | CHANGED
    observation: ProcessObservation
    previous_exe: str | None = None


@dataclass
class WatcherState:
    """The watcher's memory. One JSON file, atomically replaced."""

    schema_version: int = SCHEMA_VERSION
    last_scan: str | None = None
    scan_count: int = 0
    processes: dict[str, dict] = field(default_factory=dict)
    indicators: dict[str, dict] = field(default_factory=dict)
    assessments: list[dict] = field(default_factory=list)
    failures: list[dict] = field(default_factory=list)

    # ── classification ────────────────────────────────────────────────────

    def classify(self, observations: list[ProcessObservation]) -> list[Classification]:
        """NEW if the identity is unknown, CHANGED if its characteristics moved, else KNOWN.

        Read-only with respect to state — `record_scan` is what commits. Keeping these
        apart means a failure between classify and commit cannot half-update memory.
        """
        out = []
        for obs in observations:
            identity = identity_of(obs)
            char = characteristics_of(obs)
            prior = self.processes.get(identity)
            if prior is None:
                out.append(Classification(identity, NEW, obs))
            elif char in prior.get("char_hashes", []):
                out.append(Classification(identity, KNOWN, obs))
            else:
                out.append(Classification(identity, CHANGED, obs, prior.get("exe")))
        return out

    def record_scan(self, classifications: list[Classification], now: str | None = None) -> None:
        """Commit one scan into memory.

        Characteristics are stored as a *set* per identity, not a single value. One
        identity legitimately covers many concurrent instances (thirty renderer
        processes share a name and a user); storing one value meant each instance
        overwrote the last and every scan reported the whole family as CHANGED.
        """
        now = now or utcnow()
        for c in classifications:
            char = characteristics_of(c.observation)
            entry = self.processes.get(c.identity)
            if entry is None:
                self.processes[c.identity] = {
                    "name": c.observation.name,
                    "exe": c.observation.exe,
                    "char_hashes": [char],
                    "first_seen": now,
                    "last_seen": now,
                    "seen_count": 1,
                }
                continue

            hashes = entry.setdefault("char_hashes", [])
            if char not in hashes:
                hashes.append(char)
                del hashes[:-MAX_CHAR_HASHES]  # bounded: memory must not grow forever
            entry["name"] = c.observation.name
            entry["exe"] = c.observation.exe
            entry["last_seen"] = now
            entry["seen_count"] = int(entry.get("seen_count", 0)) + 1
        self.last_scan = now
        self.scan_count += 1

    # ── alert suppression ─────────────────────────────────────────────────

    def should_report(
        self, identity: str, rule_id: str, now: str | None = None,
        cooldown_hours: int = DEFAULT_COOLDOWN_HOURS,
    ) -> bool:
        """True when this indicator has not been reported inside the cooldown window.

        The indicator is still *recorded* either way — suppression hides the repeat
        from the alert list, it never erases the observation.
        """
        now = now or utcnow()
        key = f"{identity}::{rule_id}"
        entry = self.indicators.get(key)

        if entry is None:
            self.indicators[key] = {
                "first_seen": now, "last_seen": now,
                "last_reported": now, "times_reported": 1,
            }
            return True

        entry["last_seen"] = now
        last = entry.get("last_reported")
        if last and _hours_between(last, now) < cooldown_hours:
            return False

        entry["last_reported"] = now
        entry["times_reported"] = int(entry.get("times_reported", 0)) + 1
        return True

    # ── bounded history ───────────────────────────────────────────────────

    def add_assessment(self, record: dict) -> None:
        self.assessments.append(record)
        del self.assessments[:-MAX_ASSESSMENTS]

    def add_failure(self, record: dict) -> None:
        self.failures.append(record)
        del self.failures[:-MAX_FAILURES]

    # ── serialisation ─────────────────────────────────────────────────────

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "last_scan": self.last_scan,
            "scan_count": self.scan_count,
            "processes": self.processes,
            "indicators": self.indicators,
            "assessments": self.assessments,
            "failures": self.failures,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "WatcherState":
        return cls(
            schema_version=int(data.get("schema_version", 0)),
            last_scan=data.get("last_scan"),
            scan_count=int(data.get("scan_count", 0)),
            processes=dict(data.get("processes") or {}),
            indicators=dict(data.get("indicators") or {}),
            assessments=list(data.get("assessments") or []),
            failures=list(data.get("failures") or []),
        )


def _hours_between(earlier_iso: str, later_iso: str) -> float:
    try:
        a = datetime.fromisoformat(earlier_iso)
        b = datetime.fromisoformat(later_iso)
    except (TypeError, ValueError):
        # An unparseable timestamp must not silently mean "suppress forever".
        return float("inf")
    return abs((b - a).total_seconds()) / 3600.0


# ─────────────────────────────── load / save ───────────────────────────────


class StateLoadResult:
    """What load_state found, including how it recovered if the file was unusable."""

    def __init__(self, state: WatcherState, failure: dict | None = None,
                 quarantined: Path | None = None):
        self.state = state
        self.failure = failure
        self.quarantined = quarantined


def load_state(workdir: Path) -> StateLoadResult:
    """Load state, or recover deliberately.

    A missing file is a normal first run. A malformed or unknown-version file is moved
    aside so the operator can still inspect it, and a fresh state is started — we never
    parse it optimistically and never silently delete it.
    """
    path = Path(workdir) / STATE_FILENAME
    if not path.exists():
        return StateLoadResult(WatcherState())

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("state file is not a JSON object")
        version = int(data.get("schema_version", 0))
        if version != SCHEMA_VERSION:
            raise ValueError(
                f"state schema_version {version} is not the supported {SCHEMA_VERSION}"
            )
        return StateLoadResult(WatcherState.from_dict(data))
    except (json.JSONDecodeError, ValueError, OSError, UnicodeDecodeError) as exc:
        quarantine = path.with_name(f"state.corrupt.{int(time.time())}.json")
        try:
            shutil.move(str(path), str(quarantine))
        except OSError:
            quarantine = None
        return StateLoadResult(
            WatcherState(),
            failure={
                "at": utcnow(),
                "stage": "state_load",
                "reason": f"{type(exc).__name__}: {exc}",
                "action": f"quarantined to {quarantine.name if quarantine else 'nowhere'}; "
                          f"started a fresh state",
                "recoverable": True,
            },
            quarantined=quarantine,
        )


def save_state(workdir: Path, state: WatcherState) -> Path:
    """Write state atomically: temp file in the same directory, then os.replace.

    Same directory matters — os.replace is only atomic within one filesystem.
    """
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    path = workdir / STATE_FILENAME
    tmp = workdir / f".{STATE_FILENAME}.tmp"
    tmp.write_text(json.dumps(state.to_dict(), indent=2), encoding="utf-8")
    os.replace(tmp, path)
    return path


def append_progress(workdir: Path, line: str) -> Path:
    """Append one line to progress.md — the human-readable trace of the agent's life."""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    path = workdir / "progress.md"
    if not path.exists():
        path.write_text(
            "# Security Watcher — Progress Log\n\n"
            "One line per completed cycle. Append-only.\n\n",
            encoding="utf-8",
        )
    with path.open("a", encoding="utf-8") as handle:
        handle.write(f"- {line}\n")
    return path


def summarise(classifications: list[Classification]) -> dict[str, int]:
    counts = {NEW: 0, KNOWN: 0, CHANGED: 0}
    for c in classifications:
        counts[c.change_type] += 1
    return counts
