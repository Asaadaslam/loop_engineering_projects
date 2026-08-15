"""Shared data shapes. No dependencies — importable by anything, importing nothing.

This module exists so that `detection` can consume a ProcessObservation without
importing `observer`, and therefore without transitively importing psutil. That
boundary is what makes the rules testable from a plain dictionary.

Authoritative definitions: spec/backend_specs/arch/observer.md and detection.md.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict

NOT_PROOF = (
    "Indicator only — this condition is common in benign software and is not proof of malware."
)

SEVERITIES = ("info", "low", "medium", "high")


@dataclass
class ProcessObservation:
    """One process as we were able to read it. Unreadable fields stay None.

    `gaps` names every field we could not read. It is the difference between
    "this process has no command line" and "we were not allowed to see it" — a
    distinction the AI stages are explicitly told not to paper over.
    """

    pid: int
    name: str
    exe: str | None = None
    ppid: int | None = None
    parent_name: str | None = None
    cpu_percent: float | None = None
    memory_rss: int | None = None
    cmdline: str | None = None
    username: str | None = None
    create_time: float | None = None
    gaps: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> "ProcessObservation":
        """Build from a plain dict — the entry point used by every test fixture."""
        known = {f: data.get(f) for f in cls.__dataclass_fields__ if f in data}
        known.setdefault("pid", data.get("pid", 0))
        known.setdefault("name", data.get("name", "?"))
        known["gaps"] = list(data.get("gaps") or [])
        return cls(**known)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Indicator:
    """One triggered rule.

    `severity` ranks how strong the evidence is, nothing more. It is not a verdict,
    it does not map onto the final risk, and it never means "malware found".
    """

    rule_id: str
    severity: str
    title: str
    evidence: str
    note: str = NOT_PROOF

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}, got {self.severity!r}")

    def to_dict(self) -> dict:
        return asdict(self)
