"""Read-only system observation. The only module that touches psutil.

It applies no judgement — it does not know what "suspicious" means. That belongs to
`detection`, which is why the two are separate files from this project onward.

Authoritative definition: spec/backend_specs/arch/observer.md
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field

import psutil

from models import ProcessObservation

# Asking psutil for an explicit attribute list up front is far cheaper than touching
# each attribute later, and it keeps the read-only surface of this module obvious.
ATTRS = [
    "pid", "name", "exe", "ppid", "cpu_percent",
    "memory_info", "cmdline", "username", "create_time",
]

# Banned outright, repository-wide. Listed here so the intent is greppable and so the
# test suite can assert that none of them appear in any module.
FORBIDDEN_PSUTIL_CALLS = (
    "kill", "terminate", "suspend", "resume", "nice", "send_signal", "ionice",
)


@dataclass
class Snapshot:
    taken_at: float
    processes: list[ProcessObservation] = field(default_factory=list)
    total_seen: int = 0
    unreadable: int = 0
    snapshot_hash: str = ""
    # Records whose fields were *present but the wrong type* — distinct from a field
    # that was simply unreadable. A missing value is a permissions boundary; a
    # wrong-typed value means something upstream is broken and is worth reporting.
    malformed: int = 0

    def gap_rate(self, field_name: str) -> float:
        if not self.processes:
            return 0.0
        return sum(1 for o in self.processes if field_name in o.gaps) / len(self.processes)


def observe(cpu_sample: float = 0.3) -> Snapshot:
    """Take one read-only snapshot of every process we are allowed to see.

    A process we cannot read is not an error and not a finding — it is a gap in the
    evidence, recorded as such. We never retry with elevated privileges.

    psutil reports cpu_percent as 0.0 the first time it sees a process, because a
    percentage needs two samples. We prime, wait `cpu_sample` seconds, then read —
    otherwise every CPU figure this program reports would be a convincing-looking zero.
    """
    taken_at = time.time()
    procs = list(psutil.process_iter(ATTRS, ad_value=None))

    if cpu_sample > 0:
        for proc in procs:
            try:
                proc.cpu_percent(None)  # prime; the first read is meaningless by design
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        time.sleep(cpu_sample)

    raw: dict[int, dict] = {}
    for proc in procs:
        try:
            info = dict(proc.info)
            if cpu_sample > 0:
                info["cpu_percent"] = proc.cpu_percent(None)
            raw[info["pid"]] = info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return build_snapshot(raw, taken_at)


class _Coercion:
    """Coerces fields and remembers whether anything was present but unusable."""

    def __init__(self):
        self.bad = False

    def __call__(self, kind, value, default=None):
        """Coerce a field, or give up and return the default.

        psutil normally returns well-typed values, but this is the boundary between the
        outside world and everything downstream. A wrong type here would surface as a
        TypeError three modules away, in the middle of a security assessment.

        A *missing* value is normal (a permissions boundary). A value that is present
        but uncoercible means something upstream is broken, so it is flagged.
        """
        if value is None:
            return default
        try:
            return kind(value)
        except (TypeError, ValueError):
            self.bad = True
            return default


def build_snapshot(raw: dict, taken_at: float | None = None) -> Snapshot:
    """Turn raw psutil dicts into observations. Pure — the tests drive it directly.

    Defensive by design: a malformed record degrades into gaps, never into an exception
    that loses the other 299 processes in the snapshot.
    """
    observations = []
    malformed = 0

    for pid, info in raw.items():
        coerce = _Coercion()
        if not isinstance(info, dict):
            info, coerce.bad = {}, True

        gaps = [k for k in ("exe", "cmdline", "username") if not info.get(k)]

        mem = info.get("memory_info")
        rss = coerce(int, getattr(mem, "rss", None))

        ppid = coerce(int, info.get("ppid"))
        parent = raw.get(ppid) if ppid is not None else None
        parent_name = parent.get("name") if isinstance(parent, dict) else None
        # A parent outside this snapshot is unknown, not guessable.
        if ppid is not None and not isinstance(parent, dict):
            gaps.append("parent_name")

        cmdline = info.get("cmdline")
        if isinstance(cmdline, (list, tuple)):
            cmdline = " ".join(str(part) for part in cmdline)
        elif cmdline is not None and not isinstance(cmdline, str):
            cmdline, coerce.bad = None, True

        name = info.get("name")
        if name is not None and not isinstance(name, str):
            coerce.bad = True
        if not isinstance(name, str) or not name:
            name = "?"
            if "name" not in gaps:
                gaps.append("name")

        exe = info.get("exe")
        if exe is not None and not isinstance(exe, str):
            exe, coerce.bad = None, True

        username = info.get("username")
        if username is not None and not isinstance(username, str):
            username, coerce.bad = None, True

        malformed += 1 if coerce.bad else 0
        observations.append(
            ProcessObservation(
                pid=coerce(int, pid, -1),
                name=name,
                exe=exe,
                ppid=ppid,
                parent_name=parent_name if isinstance(parent_name, str) else None,
                cpu_percent=coerce(float, info.get("cpu_percent")),
                memory_rss=rss,
                cmdline=cmdline,
                username=username,
                create_time=coerce(float, info.get("create_time")),
                gaps=gaps,
            )
        )

    return Snapshot(
        taken_at=taken_at if taken_at is not None else time.time(),
        processes=observations,
        total_seen=len(observations),
        unreadable=sum(1 for o in observations if o.gaps),
        snapshot_hash=snapshot_hash(observations),
        malformed=malformed,
    )


def cheap_snapshot_hash() -> str:
    """The same digest as `snapshot_hash`, obtained without a full observation.

    Measured on a 300-process Windows host: asking psutil for name+exe costs ~68 ms,
    while the full attribute list costs ~9.2 s — about 135x more. (`create_time` alone
    costs ~1.4 s, which is why it is not in this list.) That gap is what makes an event
    poll cheap enough to run every few seconds while a full cycle is not.
    """
    pairs = set()
    for proc in psutil.process_iter(["name", "exe"], ad_value=None):
        try:
            info = proc.info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        pairs.add(f"{(info.get('name') or '?').lower()}|{(info.get('exe') or '?').lower()}")
    return hashlib.sha256("\n".join(sorted(pairs)).encode("utf-8")).hexdigest()


def snapshot_hash(observations: list[ProcessObservation]) -> str:
    """A stable digest of what is running — the event stage compares this between polls.

    Built from (name, exe) rather than pid, so the hash tracks *what* is running rather
    than churning every time a benign process restarts with a new pid.
    """
    pairs = sorted({f"{(o.name or '?').lower()}|{(o.exe or '?').lower()}" for o in observations})
    return hashlib.sha256("\n".join(pairs).encode("utf-8")).hexdigest()
