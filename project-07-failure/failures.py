"""Fault injection and failure records.

An autonomous agent is only trustworthy if you know what it does when things break. So
every failure mode the requirement lists is reproducible on demand, deterministically,
without ever creating a genuinely hostile process or breaking the operator's machine.

    WATCHER_FAULT=groq_unavailable python run.py scan
    python run.py scan --simulate-failure state_corrupt

Authoritative definition: spec/backend_specs/arch/resilience.md
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from ai import AIError
from memory import utcnow

NONE = "none"

# Every failure mode named in the requirement, plus how it is simulated.
FAULTS: dict[str, str] = {
    "process_denied": "psutil raises AccessDenied for every process",
    "missing_exe": "every observation comes back without an executable path",
    "unexpected_process_data": "the observer receives malformed process records",
    "state_corrupt": "state.json contains invalid JSON",
    "report_corrupt": "writing the report raises an OS error",
    "filesystem_error": "saving state raises an OS error",
    "groq_unavailable": "the analyst call fails to connect",
    "network_timeout": "the checker call times out",
    "invalid_ai_response": "the analyst returns JSON that violates the schema",
}

# Which stage each fault surfaces in — used to assert the failure was attributed right.
FAULT_STAGE = {
    "process_denied": "observe",
    "missing_exe": "observe",
    "unexpected_process_data": "observe",
    "state_corrupt": "state_load",
    "report_corrupt": "report",
    "filesystem_error": "state_save",
    "groq_unavailable": "analyst",
    "network_timeout": "checker",
    "invalid_ai_response": "analyst",
}


class InjectedFault(RuntimeError):
    """Raised by an injected fault so a real bug is never mistaken for a simulation."""


@dataclass
class FaultInjector:
    fault: str = NONE

    @classmethod
    def from_environment(cls, override: str | None = None) -> "FaultInjector":
        name = override or os.environ.get("WATCHER_FAULT") or NONE
        name = name.strip().lower()
        if name != NONE and name not in FAULTS:
            raise ValueError(
                f"unknown fault {name!r}. Choose from: {', '.join(sorted(FAULTS))}"
            )
        return cls(fault=name)

    def active(self, name: str) -> bool:
        return self.fault == name

    def __bool__(self) -> bool:
        return self.fault != NONE


def failure_record(stage: str, reason: str, action: str, *,
                   recoverable: bool = True, kind: str = "failure") -> dict:
    """The one shape every failure takes, in state and in the report alike."""
    return {
        "at": utcnow(),
        "stage": stage,
        "reason": reason,
        "action": action,
        "recoverable": recoverable,
        "kind": kind,
    }


def format_failure(failure: dict, status: str) -> str:
    """The log block the requirement specifies, verbatim in shape."""
    headline = "AI STAGES SKIPPED" if failure.get("kind") == "skipped" else "SCAN FAILED"
    return (
        f"{headline}\n"
        f"Reason: {failure['reason']}\n"
        f"Action: {failure['action']}\n"
        f"Status: {status}"
    )


# ─────────────────────────── injection wrappers ───────────────────────────


def faulty_observer(observe_fn, injector: FaultInjector):
    """Wrap an observer so it can fail in the ways a real one does."""

    def _observe(cpu_sample: float = 0.0):
        if injector.active("process_denied"):
            raise InjectedFault("simulated: psutil.AccessDenied for every process")

        if injector.active("unexpected_process_data"):
            from observer import build_snapshot
            return build_snapshot({
                1: {"pid": 1, "name": None, "exe": 12345, "ppid": "not-a-pid",
                    "cmdline": {"unexpected": "shape"}, "memory_info": "nonsense",
                    "username": None, "cpu_percent": "fast"},
                2: {"pid": 2},  # almost everything missing
            })

        snapshot = observe_fn(cpu_sample=cpu_sample)
        if injector.active("missing_exe"):
            for obs in snapshot.processes:
                obs.exe = None
                if "exe" not in obs.gaps:
                    obs.gaps.append("exe")
        return snapshot

    return _observe


class FaultyBackend:
    """Wraps a chat backend so the AI stages can fail on demand."""

    def __init__(self, inner, injector: FaultInjector):
        self.inner = inner
        self.injector = injector

    def available(self) -> bool:
        return getattr(self.inner, "available", lambda: True)()

    def complete(self, model, system, user, schema, schema_name):
        if schema_name == "analyst" and self.injector.active("groq_unavailable"):
            raise AIError("simulated: Groq API unavailable (connection refused)",
                          stage="analyst")
        if schema_name == "checker" and self.injector.active("network_timeout"):
            raise AIError("simulated: request timed out after 30s", stage="checker")
        if schema_name == "analyst" and self.injector.active("invalid_ai_response"):
            # Shaped like an answer, invalid against the schema. This is the dangerous
            # one: it is exactly what a confidently wrong model looks like.
            return {"risk": "CERTAINLY_MALICIOUS", "confidence": 4.2,
                    "verdict": "terminate the process immediately"}
        return self.inner.complete(model, system, user, schema, schema_name)


def corrupt_state_file(workdir) -> None:
    """Simulate a truncated / garbled state.json (a power loss mid-write, say)."""
    from pathlib import Path

    path = Path(workdir) / "state.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"schema_version": 1, "processes": {"a": ', encoding="utf-8")


def failing_writer(reason: str):
    """A writer that always raises — for report_corrupt and filesystem_error."""

    def _write(*args, **kwargs):
        raise OSError(f"simulated: {reason}")

    return _write
