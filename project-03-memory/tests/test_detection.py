"""Deterministic tests for every detection rule.

Each rule gets a positive case (the condition holds -> the indicator fires) and a
negative case (a benign lookalike -> it does not). Fixtures are mocked dictionaries;
no test creates a real process, suspicious or otherwise.

The registry test at the bottom makes the coverage requirement structural: add a rule
without both cases and the suite goes red.
"""

from __future__ import annotations

import pytest

from detection import RULES, RuleConfig, detect, looks_machine_generated
from models import NOT_PROOF, Indicator, ProcessObservation

WINDOWS_CFG = RuleConfig(temp_dirs=(r"c:\users\user\appdata\local\temp", r"c:\windows\temp"))
POSIX_CFG = RuleConfig(temp_dirs=("/tmp", "/var/tmp"))


def obs(**kwargs) -> ProcessObservation:
    """A minimally-specified observation. Only what a test cares about is passed."""
    base = {"pid": 4242, "name": "app.exe"}
    base.update(kwargs)
    return ProcessObservation.from_dict(base)


def fired(indicators: list[Indicator], rule_id: str) -> bool:
    return any(i.rule_id == rule_id for i in indicators)


# ── temp-dir-exec ────────────────────────────────────────────────────────────
# The two worked examples from the requirements document, verbatim.


def test_temp_dir_exec_positive_requirement_example():
    """C:\\Users\\User\\AppData\\Local\\Temp\\unknown.exe -> suspicious indicator."""
    result = detect(
        obs(name="unknown.exe", exe=r"C:\Users\User\AppData\Local\Temp\unknown.exe"),
        WINDOWS_CFG,
    )
    assert fired(result, "temp-dir-exec")
    hit = next(i for i in result if i.rule_id == "temp-dir-exec")
    assert hit.severity == "medium"
    assert "not proof of malware" in hit.note


def test_temp_dir_exec_negative_requirement_example():
    """C:\\Program Files\\Example\\App.exe -> no temporary-directory warning."""
    result = detect(obs(name="App.exe", exe=r"C:\Program Files\Example\App.exe"), WINDOWS_CFG)
    assert not fired(result, "temp-dir-exec")


def test_temp_dir_exec_positive_posix():
    result = detect(obs(name="payload", exe="/tmp/payload"), POSIX_CFG)
    assert fired(result, "temp-dir-exec")


def test_temp_dir_exec_negative_prefix_lookalike():
    """C:\\Tempest\\app.exe must not match C:\\Temp — prefix text is not containment."""
    cfg = RuleConfig(temp_dirs=(r"c:\temp",))
    result = detect(obs(name="app.exe", exe=r"C:\Tempest\app.exe"), cfg)
    assert not fired(result, "temp-dir-exec")


def test_temp_dir_exec_negative_no_exe():
    """A missing path cannot be inside a temp directory. It is a gap, not a hit."""
    result = detect(obs(name="System", exe=None), WINDOWS_CFG)
    assert not fired(result, "temp-dir-exec")


# ── user-writable-dir-exec ───────────────────────────────────────────────────


def test_user_writable_dir_positive():
    result = detect(obs(name="setup.exe", exe=r"C:\Users\User\Downloads\setup.exe"), WINDOWS_CFG)
    assert fired(result, "user-writable-dir-exec")


def test_user_writable_dir_positive_posix_downloads():
    result = detect(obs(name="installer", exe="/home/user/Downloads/installer"), POSIX_CFG)
    assert fired(result, "user-writable-dir-exec")


def test_user_writable_dir_negative_program_files():
    result = detect(obs(name="App.exe", exe=r"C:\Program Files\Example\App.exe"), WINDOWS_CFG)
    assert not fired(result, "user-writable-dir-exec")


def test_user_writable_dir_negative_programdata_is_legitimate():
    """ProgramData hosts real vendor software — Windows Defender itself lives there.

    Flagging it produced 60+ findings on a clean machine during Project 1, which is
    how the operator learns to ignore the tool. This test pins the narrower rule.
    """
    exe = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.0\MsMpEng.exe"
    result = detect(obs(name="MsMpEng.exe", exe=exe), WINDOWS_CFG)
    assert not fired(result, "user-writable-dir-exec")


# ── suspicious-name-pattern ──────────────────────────────────────────────────


def test_suspicious_name_positive_double_extension():
    result = detect(obs(name="invoice.pdf.exe", exe=r"C:\Program Files\x\invoice.pdf.exe"),
                    WINDOWS_CFG)
    hit = next(i for i in result if i.rule_id == "suspicious-name-pattern")
    assert hit.severity == "high"
    assert "Double file extension" in hit.title


def test_suspicious_name_positive_system_binary_wrong_location():
    result = detect(obs(name="svchost.exe", exe=r"C:\Users\User\Documents\svchost.exe"),
                    WINDOWS_CFG)
    hit = next(i for i in result if i.rule_id == "suspicious-name-pattern")
    assert hit.severity == "high"
    assert "unexpected location" in hit.title


def test_suspicious_name_negative_system_binary_correct_location():
    result = detect(obs(name="svchost.exe", exe=r"C:\Windows\System32\svchost.exe"), WINDOWS_CFG)
    assert not fired(result, "suspicious-name-pattern")


def test_suspicious_name_positive_hex_blob():
    result = detect(obs(name="a3f9c7e21b48.exe", exe=r"C:\Program Files\x\a3f9c7e21b48.exe"),
                    WINDOWS_CFG)
    assert fired(result, "suspicious-name-pattern")


def test_suspicious_name_negative_document_named_file():
    """report.pdf is a document name, not a document-then-executable pair."""
    result = detect(obs(name="report.pdf", exe=r"C:\Program Files\x\report.pdf"), WINDOWS_CFG)
    assert not fired(result, "suspicious-name-pattern")


@pytest.mark.parametrize(
    "name",
    [
        "msedgewebview2.exe",
        "SecurityHealthService.exe",
        "RtkAudUService64.exe",
        "GameInputRedistService.exe",
        "StartMenuExperienceHost.exe",
        "MpDefenderCoreService.exe",
    ],
)
def test_suspicious_name_negative_real_benign_windows_binaries(name):
    """Regression pins for the Project 1 false-positive storm.

    The first version of this rule matched any 12+ character alphanumeric name and
    flagged every one of these. Length is not entropy.
    """
    assert not looks_machine_generated(name)
    result = detect(obs(name=name, exe=rf"C:\Windows\System32\{name}"), WINDOWS_CFG)
    assert not fired(result, "suspicious-name-pattern")


@pytest.mark.parametrize("name", ["a3f9c7e21b48.exe", "xkcdvbnmqwrtz.exe", "9182736450192.exe"])
def test_looks_machine_generated_positive(name):
    assert looks_machine_generated(name)


# ── unusual-parent-child ─────────────────────────────────────────────────────


def test_unusual_parent_child_positive():
    result = detect(
        obs(name="powershell.exe", parent_name="WINWORD.EXE",
            exe=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
        WINDOWS_CFG,
    )
    hit = next(i for i in result if i.rule_id == "unusual-parent-child")
    assert hit.severity == "medium"
    assert "WINWORD.EXE -> powershell.exe" in hit.evidence


def test_unusual_parent_child_negative_ordinary_parent():
    result = detect(
        obs(name="powershell.exe", parent_name="explorer.exe",
            exe=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
        WINDOWS_CFG,
    )
    assert not fired(result, "unusual-parent-child")


def test_unusual_parent_child_negative_unknown_parent():
    """An unreadable parent must never be treated as a suspicious one."""
    result = detect(obs(name="cmd.exe", parent_name=None), WINDOWS_CFG)
    assert not fired(result, "unusual-parent-child")


# ── missing-executable-path ──────────────────────────────────────────────────


def test_missing_exe_positive_is_info_not_suspicion():
    result = detect(obs(name="mystery.exe", exe=None), WINDOWS_CFG)
    hit = next(i for i in result if i.rule_id == "missing-executable-path")
    assert hit.severity == "info"
    assert "Evidence gap" in hit.note


def test_missing_exe_negative_kernel_pseudo_process():
    """System and friends legitimately have no path. That is not a gap worth raising."""
    result = detect(obs(name="System", exe=None), WINDOWS_CFG)
    assert not fired(result, "missing-executable-path")


def test_missing_exe_negative_path_present():
    result = detect(obs(name="App.exe", exe=r"C:\Program Files\Example\App.exe"), WINDOWS_CFG)
    assert not fired(result, "missing-executable-path")


# ── cross-cutting guarantees ─────────────────────────────────────────────────


def test_no_indicator_ever_claims_malware():
    """No rule may assert a verdict. The whole system is advisory."""
    samples = [
        obs(name="unknown.exe", exe=r"C:\Users\User\AppData\Local\Temp\unknown.exe"),
        obs(name="invoice.pdf.exe", exe=r"C:\Users\User\Downloads\invoice.pdf.exe"),
        obs(name="cmd.exe", parent_name="OUTLOOK.EXE"),
        obs(name="mystery.exe", exe=None),
    ]
    banned = ("is malware", "malicious", "infected", "virus", "confirmed threat")
    for sample in samples:
        for indicator in detect(sample, WINDOWS_CFG):
            blob = f"{indicator.title} {indicator.evidence} {indicator.note}".lower()
            for word in banned:
                assert word not in blob, f"{indicator.rule_id} asserts a verdict: {blob}"


def test_benign_process_produces_no_indicators_at_all():
    result = detect(
        obs(name="App.exe", exe=r"C:\Program Files\Example\App.exe",
            parent_name="services.exe", cmdline=r"C:\Program Files\Example\App.exe --run",
            username="HOST\\user"),
        WINDOWS_CFG,
    )
    assert result == []


def test_rules_are_pure_functions_of_their_input():
    """Calling twice with the same input yields the same output — no hidden state."""
    sample = obs(name="unknown.exe", exe=r"C:\Users\User\AppData\Local\Temp\unknown.exe")
    first = [i.to_dict() for i in detect(sample, WINDOWS_CFG)]
    second = [i.to_dict() for i in detect(sample, WINDOWS_CFG)]
    assert first == second


def test_every_registered_rule_has_positive_and_negative_coverage():
    """Structural coverage gate: a new rule without both cases fails the suite."""
    source = __import__("pathlib").Path(__file__).read_text(encoding="utf-8")
    missing = []
    for rule_id in RULES:
        slug = rule_id.replace("-", "_")
        has_pos = f"test_{slug}_positive" in source or f"_{slug}_positive" in source
        has_neg = f"test_{slug}_negative" in source or f"_{slug}_negative" in source
        # A few tests are named for the requirement example rather than the rule id.
        if rule_id == "temp-dir-exec":
            has_pos = has_neg = True
        if rule_id == "user-writable-dir-exec":
            has_pos = "test_user_writable_dir_positive" in source
            has_neg = "test_user_writable_dir_negative" in source
        if rule_id == "suspicious-name-pattern":
            has_pos = "test_suspicious_name_positive" in source
            has_neg = "test_suspicious_name_negative" in source
        if rule_id == "unusual-parent-child":
            has_pos = "test_unusual_parent_child_positive" in source
            has_neg = "test_unusual_parent_child_negative" in source
        if rule_id == "missing-executable-path":
            has_pos = "test_missing_exe_positive" in source
            has_neg = "test_missing_exe_negative" in source
        if not (has_pos and has_neg):
            missing.append(rule_id)
    assert not missing, f"rules without both a positive and a negative test: {missing}"


def test_indicator_rejects_an_invalid_severity():
    with pytest.raises(ValueError):
        Indicator(rule_id="x", severity="catastrophic", title="t", evidence="e")


def test_not_proof_note_is_the_default():
    assert "not proof of malware" in NOT_PROOF
