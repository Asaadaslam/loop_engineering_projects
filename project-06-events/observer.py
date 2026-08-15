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


def build_snapshot(raw: dict[int, dict], taken_at: float | None = None) -> Snapshot:
    """Turn raw psutil dicts into observations. Pure — the tests drive it directly."""
    observations = []
    for pid, info in raw.items():
        gaps = [k for k in ("exe", "cmdline", "username") if not info.get(k)]

        mem = info.get("memory_info")
        rss = getattr(mem, "rss", None) if mem is not None else None

        ppid = info.get("ppid")
        parent = raw.get(ppid) if ppid is not None else None
        parent_name = parent.get("name") if parent else None
        # A parent outside this snapshot is unknown, not guessable.
        if ppid is not None and parent is None:
            gaps.append("parent_name")

        cmdline = info.get("cmdline")
        observations.append(
            ProcessObservation(
                pid=pid,
                name=info.get("name") or "?",
                exe=info.get("exe"),
                ppid=ppid,
                parent_name=parent_name,
                cpu_percent=info.get("cpu_percent"),
                memory_rss=rss,
                cmdline=" ".join(cmdline) if isinstance(cmdline, list) else cmdline,
                username=info.get("username"),
                create_time=info.get("create_time"),
                gaps=gaps,
            )
        )

    return Snapshot(
        taken_at=taken_at if taken_at is not None else time.time(),
        processes=observations,
        total_seen=len(observations),
        unreadable=sum(1 for o in observations if o.gaps),
        snapshot_hash=snapshot_hash(observations),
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
