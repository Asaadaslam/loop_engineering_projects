"""Deterministic suspicious-activity rules.

Every rule is a pure function of one ProcessObservation plus an explicit RuleConfig.
No psutil, no clock, no network, no filesystem. That is the whole point: it makes the
detector provable with mocked data instead of trusting either the AI or a live machine.

A rule produces an *indicator*. It never produces a verdict, and no indicator text may
claim that malware is present.

Authoritative definition: spec/backend_specs/arch/detection.md
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from models import Indicator, ProcessObservation

# ─────────────────────────────── static rule data ───────────────────────────────

SYSTEM_BINARIES = {
    "svchost.exe": r"\windows\system32",
    "lsass.exe": r"\windows\system32",
    "services.exe": r"\windows\system32",
    "csrss.exe": r"\windows\system32",
    "winlogon.exe": r"\windows\system32",
    "smss.exe": r"\windows\system32",
    "explorer.exe": r"\windows",
}

SHELLS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
    "sh", "bash", "zsh", "python.exe", "python",
}

DOCUMENT_PARENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
    "acrord32.exe", "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe",
}

# Kernel / pseudo processes that legitimately have no executable path.
NO_EXE_EXPECTED = {
    "system", "system idle process", "registry", "memory compression",
    "secure system", "kernel_task", "kthreadd", "?",
}

# User-writable AND unusual for an installed program. Deliberately narrow — ProgramData
# and AppData\Roaming host plenty of legitimate vendor software (Windows Defender itself
# lives under ProgramData), and flagging them trains the operator to ignore this tool.
# Written in normalised form: lowercase, backslash-separated (see _norm), so the same
# tuple covers "/home/u/Downloads/x" and "C:\Users\U\Downloads\x.exe".
USER_WRITABLE_HINTS = (
    "\\downloads\\", "\\desktop\\", "\\public\\", "\\$recycle.bin\\", "\\.cache\\",
)

DOUBLE_EXT = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|ppt|txt|jpg|jpeg|png|gif|zip|rar)\."
    r"(exe|scr|bat|cmd|com|pif|js|vbs|jar|lnk)$",
    re.I,
)
HEX_BLOB = re.compile(r"^[a-f0-9]{8,}$", re.I)
VOWELS = frozenset("aeiou")

DEFAULT_TEMP_DIRS = (
    r"c:\windows\temp",
    "/tmp",
    "/var/tmp",
    "/dev/shm",
)


@dataclass
class RuleConfig:
    """Everything the rules need from the outside world, passed in explicitly.

    Injecting temp_dirs rather than reading the environment inside a rule is what
    lets the suite assert on a Windows path while running on Linux, and vice versa.
    """

    temp_dirs: tuple[str, ...] = DEFAULT_TEMP_DIRS
    system_binaries: dict[str, str] = field(default_factory=lambda: dict(SYSTEM_BINARIES))
    shells: frozenset[str] = frozenset(SHELLS)
    document_parents: frozenset[str] = frozenset(DOCUMENT_PARENTS)

    @staticmethod
    def from_environment() -> "RuleConfig":
        """Build a config from the live host. Only the CLI calls this."""
        import tempfile

        found = {
            tempfile.gettempdir(),
            os.environ.get("TEMP", ""),
            os.environ.get("TMP", ""),
            r"C:\Windows\Temp",
            "/tmp",
            "/var/tmp",
            "/dev/shm",
        }
        dirs = tuple(sorted({_norm(d) for d in found if d}))
        return RuleConfig(temp_dirs=dirs)


def _norm(path: str) -> str:
    """Normalise a path for comparison: lowercase, backslashes, no trailing separator."""
    return path.replace("/", "\\").rstrip("\\").lower()


def _under(path: str, directory: str) -> bool:
    """True when `path` sits inside `directory` — never merely starts with its text.

    Substring matching would make C:\\TempestApp\\x.exe look like it lives in C:\\Temp.
    """
    p, d = _norm(path), _norm(directory)
    return p.startswith(d + "\\")


def looks_machine_generated(name: str) -> bool:
    """Heuristic for a name no human would choose — not merely a long one.

    Length alone is worthless: msedgewebview2.exe and SecurityHealthService.exe are
    long and entirely benign. What distinguishes generated names is the absence of
    linguistic structure — a hex blob, no vowels at all, or mostly digits.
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


# ─────────────────────────────── the rules ───────────────────────────────


def rule_temp_dir_exec(obs: ProcessObservation, cfg: RuleConfig) -> Indicator | None:
    """Executable running from a temporary directory."""
    if not obs.exe:
        return None
    for tmp in cfg.temp_dirs:
        if _under(obs.exe, tmp):
            return Indicator(
                rule_id="temp-dir-exec",
                severity="medium",
                title="Executable running from a temporary directory",
                evidence=f"{obs.name} (pid {obs.pid}) runs from {obs.exe}",
            )
    return None


def rule_user_writable_dir_exec(obs: ProcessObservation, cfg: RuleConfig) -> Indicator | None:
    """Executable running from an unusual user-writable directory."""
    if not obs.exe:
        return None
    exe = _norm(obs.exe)
    for hint in USER_WRITABLE_HINTS:
        if hint in exe:
            return Indicator(
                rule_id="user-writable-dir-exec",
                severity="low",
                title="Executable running from an unusual user-writable directory",
                evidence=f"{obs.name} (pid {obs.pid}) runs from {obs.exe}",
            )
    return None


def rule_suspicious_name_pattern(obs: ProcessObservation, cfg: RuleConfig) -> Indicator | None:
    """Double extension, system-binary impersonation, or a machine-generated name."""
    name = (obs.name or "").lower()

    if DOUBLE_EXT.search(name):
        return Indicator(
            rule_id="suspicious-name-pattern",
            severity="high",
            title="Double file extension in process name",
            evidence=f"{obs.name} (pid {obs.pid}) pairs a document extension with an executable one",
        )

    # `expected` is a directory *fragment* (\windows\system32), not an absolute prefix —
    # the real path carries a drive letter, so this is a containment test, not startswith.
    expected = cfg.system_binaries.get(name)
    if expected and obs.exe and _norm(expected) + "\\" not in _norm(obs.exe):
        return Indicator(
            rule_id="suspicious-name-pattern",
            severity="high",
            title="System binary name running from an unexpected location",
            evidence=f"{obs.name} (pid {obs.pid}) runs from {obs.exe}, not under {expected}",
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


def rule_unusual_parent_child(obs: ProcessObservation, cfg: RuleConfig) -> Indicator | None:
    """A document, mail or browser process spawning a shell or script host."""
    parent = (obs.parent_name or "").lower()
    child = (obs.name or "").lower()
    if parent in cfg.document_parents and child in cfg.shells:
        return Indicator(
            rule_id="unusual-parent-child",
            severity="medium",
            title="Document or browser process spawned a shell",
            evidence=f"{obs.parent_name} -> {obs.name} (pid {obs.pid})",
        )
    return None


def rule_missing_executable_path(obs: ProcessObservation, cfg: RuleConfig) -> Indicator | None:
    """No executable path for a process that should have one.

    This is an evidence gap, not a suspicion — severity `info`. Kernel and pseudo
    processes legitimately have no path and are excluded.
    """
    if obs.exe:
        return None
    if (obs.name or "").lower() in NO_EXE_EXPECTED:
        return None
    return Indicator(
        rule_id="missing-executable-path",
        severity="info",
        title="Executable path unavailable",
        evidence=f"{obs.name} (pid {obs.pid}) has no readable executable path "
                 f"(commonly a permissions boundary, not a finding)",
        note="Evidence gap — recorded so that later analysis knows what was NOT observed.",
    )


# The registry. Tests enumerate it to prove every rule carries both a positive and a
# negative case; adding a rule without tests therefore fails the suite.
RULES = {
    "temp-dir-exec": rule_temp_dir_exec,
    "user-writable-dir-exec": rule_user_writable_dir_exec,
    "suspicious-name-pattern": rule_suspicious_name_pattern,
    "unusual-parent-child": rule_unusual_parent_child,
    "missing-executable-path": rule_missing_executable_path,
}


def detect(obs: ProcessObservation, cfg: RuleConfig | None = None) -> list[Indicator]:
    """Run every rule against one observation and return the indicators that fired."""
    cfg = cfg or RuleConfig()
    out = []
    for rule_id, fn in RULES.items():
        indicator = fn(obs, cfg)
        if indicator is not None:
            assert indicator.rule_id == rule_id, "rule_id must match its registry key"
            out.append(indicator)
    return out


def detect_all(
    observations: list[ProcessObservation], cfg: RuleConfig | None = None
) -> list[tuple[ProcessObservation, Indicator]]:
    cfg = cfg or RuleConfig()
    return [(obs, ind) for obs in observations for ind in detect(obs, cfg)]
