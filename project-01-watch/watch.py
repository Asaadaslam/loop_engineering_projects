"""Project 1 — Basic Watch Loop.

The simplest thing that can honestly be called a security watcher: observe running
processes on a configurable interval, apply a handful of deterministic heuristics,
print what it saw, and stop cleanly on Ctrl+C.

READ-ONLY. This program never terminates, modifies, deletes, or executes anything.
A triggered heuristic is an *indicator worth a human look*, never proof of malware.

Run:  python watch.py --interval 30
      python watch.py --once
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
import time
from dataclasses import dataclass, field

import psutil

# Fields we ask psutil for up front. Asking for an explicit list is much cheaper
# than touching each attribute later, and it keeps the read-only surface obvious.
ATTRS = [
    "pid",
    "name",
    "exe",
    "ppid",
    "cpu_percent",
    "memory_info",
    "cmdline",
    "username",
    "create_time",
]

NOT_PROOF = "Indicator only — this condition is common in benign software and is not proof of malware."


@dataclass
class ProcessObservation:
    """One process as we were able to read it. Unreadable fields stay None."""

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


@dataclass
class Indicator:
    rule_id: str
    severity: str  # info | low | medium | high — evidence strength, never a verdict
    title: str
    evidence: str
    note: str = NOT_PROOF


# ─────────────────────────────── observation ───────────────────────────────


def _temp_dirs() -> list[str]:
    """Directories that count as 'temporary' on this host, lowercased."""
    candidates = [
        tempfile.gettempdir(),
        os.environ.get("TEMP", ""),
        os.environ.get("TMP", ""),
        r"C:\Windows\Temp",
        "/tmp",
        "/var/tmp",
        "/dev/shm",
    ]
    return sorted({os.path.normpath(c).lower() for c in candidates if c})


def observe(cpu_sample: float = 0.3) -> list[ProcessObservation]:
    """Take one read-only snapshot of every process we are allowed to see.

    A process we cannot read is not an error and not a finding — it is a gap in the
    evidence, recorded as such. We never retry with elevated privileges.

    psutil reports cpu_percent as 0.0 the first time it sees a process, because a
    percentage needs two samples. We prime once, wait `cpu_sample` seconds, then read
    — otherwise every CPU column in this program would be a convincing-looking zero.
    """
    procs = list(psutil.process_iter(ATTRS, ad_value=None))
    if cpu_sample > 0:
        for proc in procs:
            try:
                proc.cpu_percent(None)  # prime; discards the meaningless first read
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

    observations = []
    for pid, info in raw.items():
        gaps = [k for k in ("exe", "cmdline", "username") if not info.get(k)]
        mem = info.get("memory_info")
        ppid = info.get("ppid")
        parent = raw.get(ppid) if ppid is not None else None

        # A parent outside this snapshot is unknown, not guessable.
        parent_name = parent.get("name") if parent else None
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
                memory_rss=mem.rss if mem else None,
                cmdline=" ".join(cmdline) if cmdline else None,
                username=info.get("username"),
                create_time=info.get("create_time"),
                gaps=gaps,
            )
        )
    return observations


# ─────────────────────────────── heuristics ───────────────────────────────
# Four small rules. Each is a pure function of one observation, which is what
# makes Project 2 (deterministic tests) possible without a live system.

SYSTEM_BINARIES = {
    "svchost.exe": r"\windows\system32",
    "lsass.exe": r"\windows\system32",
    "services.exe": r"\windows\system32",
    "csrss.exe": r"\windows\system32",
    "winlogon.exe": r"\windows\system32",
}

SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
          "mshta.exe", "rundll32.exe", "regsvr32.exe", "sh", "bash", "zsh"}

DOCUMENT_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
                    "acrord32.exe", "chrome.exe", "msedge.exe", "firefox.exe"}

# Locations that are user-writable AND unusual for an installed program to live in.
# Deliberately narrow: ProgramData and AppData\Roaming host plenty of legitimate
# vendor software (Windows Defender itself lives in ProgramData), so flagging them
# produces noise that trains the operator to ignore this tool.
USER_WRITABLE_HINTS = ("\\downloads\\", "\\desktop\\", "\\users\\public\\",
                       "\\$recycle.bin\\", "/downloads/", "/desktop/", "/.cache/")

DOUBLE_EXT = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|txt|jpg|png|zip)\.(exe|scr|bat|cmd|com|pif|js|vbs)$", re.I
)
HEX_BLOB = re.compile(r"^[a-f0-9]{8,}$", re.I)
VOWELS = set("aeiou")


def looks_machine_generated(name: str) -> bool:
    """Heuristic for a name no human would choose — not merely a long one.

    Length alone is worthless here: msedgewebview2.exe and SecurityHealthService.exe
    are long and entirely benign. What actually distinguishes generated names is the
    absence of linguistic structure — a hex blob, no vowels at all, or mostly digits.
    """
    stem = os.path.splitext(name)[0].lower()
    if len(stem) < 8:
        return False
    if HEX_BLOB.match(stem):
        return True
    letters = [c for c in stem if c.isalpha()]
    if letters and not any(c in VOWELS for c in letters):
        return True
    return sum(c.isdigit() for c in stem) / len(stem) >= 0.5


def check_temp_dir(obs: ProcessObservation, temp_dirs: list[str]) -> Indicator | None:
    if not obs.exe:
        return None
    exe = os.path.normpath(obs.exe).lower()
    for tmp in temp_dirs:
        if exe.startswith(tmp + os.sep) or exe.startswith(tmp + "/"):
            return Indicator(
                rule_id="temp-dir-exec",
                severity="medium",
                title="Executable running from a temporary directory",
                evidence=f"{obs.name} (pid {obs.pid}) runs from {obs.exe}",
            )
    return None


def check_user_writable_dir(obs: ProcessObservation) -> Indicator | None:
    if not obs.exe:
        return None
    exe = obs.exe.replace("/", os.sep).lower() if os.sep == "\\" else obs.exe.lower()
    if any(hint in exe for hint in USER_WRITABLE_HINTS):
        return Indicator(
            rule_id="user-writable-dir-exec",
            severity="low",
            title="Executable running from an unusual user-writable directory",
            evidence=f"{obs.name} (pid {obs.pid}) runs from {obs.exe}",
        )
    return None


def check_suspicious_name(obs: ProcessObservation) -> Indicator | None:
    name = (obs.name or "").lower()
    if DOUBLE_EXT.search(name):
        return Indicator(
            rule_id="suspicious-name-pattern",
            severity="high",
            title="Double file extension in process name",
            evidence=f"{obs.name} (pid {obs.pid}) uses a document-then-executable extension pair",
        )
    expected = SYSTEM_BINARIES.get(name)
    if expected and obs.exe and expected not in obs.exe.lower():
        return Indicator(
            rule_id="suspicious-name-pattern",
            severity="high",
            title="System binary name running from an unexpected location",
            evidence=f"{obs.name} (pid {obs.pid}) runs from {obs.exe}, not {expected}",
        )
    if looks_machine_generated(name):
        return Indicator(
            rule_id="suspicious-name-pattern",
            severity="low",
            title="Machine-generated-looking executable name",
            evidence=f"{obs.name} (pid {obs.pid}) has no linguistic structure "
                     f"(hex blob, no vowels, or mostly digits)",
        )
    return None


def check_parent_child(obs: ProcessObservation) -> Indicator | None:
    parent = (obs.parent_name or "").lower()
    child = (obs.name or "").lower()
    if parent in DOCUMENT_PARENTS and child in SHELLS:
        return Indicator(
            rule_id="unusual-parent-child",
            severity="medium",
            title="Document or browser process spawned a shell",
            evidence=f"{obs.parent_name} -> {obs.name} (pid {obs.pid})",
        )
    return None


def detect(obs: ProcessObservation, temp_dirs: list[str]) -> list[Indicator]:
    found = [
        check_temp_dir(obs, temp_dirs),
        check_user_writable_dir(obs),
        check_suspicious_name(obs),
        check_parent_child(obs),
    ]
    return [i for i in found if i is not None]


# ─────────────────────────────── the loop ───────────────────────────────


def scan_once(temp_dirs: list[str], top: int) -> None:
    started = time.time()
    observations = observe()
    findings: list[tuple[ProcessObservation, Indicator]] = []
    for obs in observations:
        for ind in detect(obs, temp_dirs):
            findings.append((obs, ind))

    unreadable = sum(1 for o in observations if o.gaps)
    print(f"\n─── scan {time.strftime('%Y-%m-%d %H:%M:%S')} "
          f"({time.time() - started:.2f}s) ───")
    print(f"processes observed: {len(observations)}   "
          f"with unreadable fields: {unreadable}   indicators: {len(findings)}")

    busiest = sorted(observations, key=lambda o: o.cpu_percent or 0.0, reverse=True)[:top]
    print(f"\ntop {top} by CPU:")
    print(f"  {'PID':>7}  {'NAME':<26} {'CPU%':>6} {'RSS MB':>8}  USER")
    for o in busiest:
        rss = f"{o.memory_rss / 1048576:.1f}" if o.memory_rss else "?"
        print(f"  {o.pid:>7}  {o.name[:26]:<26} {o.cpu_percent or 0.0:>6.1f} "
              f"{rss:>8}  {o.username or '?'}")

    if findings:
        print(f"\n{len(findings)} indicator(s) — worth a human look, not a verdict:")
        for obs, ind in findings:
            print(f"  [{ind.severity.upper():<6}] {ind.rule_id}: {ind.title}")
            print(f"           {ind.evidence}")
            if obs.cmdline:
                print(f"           cmdline: {obs.cmdline[:120]}")
        print(f"\n  {NOT_PROOF}")
    else:
        print("\nno indicators triggered this scan.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Project 1 — read-only process watch loop")
    parser.add_argument("--interval", type=int, default=30,
                        help="seconds between scans (default: 30)")
    parser.add_argument("--once", action="store_true", help="scan once and exit")
    parser.add_argument("--top", type=int, default=8, help="rows in the CPU table")
    args = parser.parse_args(argv)

    if args.interval < 1:
        parser.error("--interval must be at least 1 second")

    temp_dirs = _temp_dirs()
    print("Security Watcher — Project 1 (read-only)")
    print(f"interval: {args.interval}s   temp dirs watched: {', '.join(temp_dirs)}")
    print("Ctrl+C to stop.")

    cycles = 0
    try:
        while True:
            scan_once(temp_dirs, args.top)
            cycles += 1
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print(f"\n\nstopped by operator after {cycles} scan(s). Nothing on this machine was modified.")
        return 0

    print(f"\ncompleted {cycles} scan(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
