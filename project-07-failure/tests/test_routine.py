"""End-to-end tests for security_watch() — the whole workflow, no network, no live machine.

`observe_fn` and `backend` are injected, so these tests drive the real routine over
synthetic process data and canned AI responses.
"""

from __future__ import annotations

import json

import pytest

from ai import AIError
from detection import RuleConfig
from models import ProcessObservation
from observer import Snapshot, build_snapshot
from reporting import REPORT_SCHEMA_VERSION, latest_report, report_filename, write_report
from routine import WatchConfig, security_watch

WINDOWS_RULES = RuleConfig(temp_dirs=(r"c:\users\user\appdata\local\temp",))


def proc(**kwargs) -> dict:
    base = {"pid": 100, "name": "app.exe", "exe": r"C:\Program Files\Example\App.exe",
            "ppid": 10, "cpu_percent": 1.0, "cmdline": ["App.exe"],
            "username": "HOST\\user", "create_time": 0.0}
    base.update(kwargs)
    return base


def snapshot_of(*procs) -> Snapshot:
    raw = {p["pid"]: {**p, "memory_info": None} for p in procs}
    return build_snapshot(raw, taken_at=0.0)


def fake_observer(*procs):
    def _observe(cpu_sample=0.0):
        return snapshot_of(*procs)
    return _observe


SUSPICIOUS = proc(pid=666, name="unknown.exe",
                  exe=r"C:\Users\User\AppData\Local\Temp\unknown.exe",
                  cmdline=["unknown.exe", "--quiet"])
BENIGN = proc(pid=100, name="app.exe")


class FakeBackend:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = 0

    def available(self):
        return True

    def complete(self, model, system, user, schema, schema_name):
        self.calls += 1
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


ANALYST = {"risk": "MEDIUM", "confidence": 0.7, "indicators": ["temp-dir-exec"],
           "reasoning": "Executable runs from a temporary directory.",
           "recommended_action": "Confirm where this binary came from.",
           "needs_human_review": False, "evidence_gaps": []}

CHECKER = {"agrees": True, "final_risk": "MEDIUM", "confidence": 0.7,
           "unsupported_claims": [], "false_positive_risk": "MEDIUM",
           "missing_evidence": [], "contradictions": [],
           "needs_human_review": False, "reasoning": "Supported by the evidence."}


def config_for(tmp_path, **kwargs) -> WatchConfig:
    return WatchConfig(workdir=tmp_path, cpu_sample=0.0, rules=WINDOWS_RULES, **kwargs)


# ── one routine runs the whole workflow ──────────────────────────────────────


def test_one_call_executes_the_complete_workflow(tmp_path):
    result = security_watch(
        config_for(tmp_path),
        backend=FakeBackend(ANALYST, CHECKER),
        observe_fn=fake_observer(BENIGN, SUSPICIOUS),
    )

    assert result.report_path.exists()
    assert (tmp_path / "state.json").exists()
    assert (tmp_path / "progress.md").exists()
    assert result.counts["NEW"] == 2
    assert result.report["analyst"]["risk"] == "MEDIUM"
    assert result.report["checker"]["final_risk"] == "MEDIUM"
    assert result.final.source == "checker"


def test_report_matches_the_contract_schema(tmp_path):
    result = security_watch(config_for(tmp_path), backend=FakeBackend(ANALYST, CHECKER),
                            observe_fn=fake_observer(SUSPICIOUS))
    report = json.loads(result.report_path.read_text(encoding="utf-8"))

    for key in ("schema_version", "scan_id", "timestamp", "host", "observations",
                "indicators", "analyst", "checker", "final", "failures", "status"):
        assert key in report, f"report is missing {key}"
    assert report["schema_version"] == REPORT_SCHEMA_VERSION
    for key in ("total", "unreadable", "new", "changed", "known", "suppressed"):
        assert key in report["observations"]
    for key in ("risk", "confidence", "needs_human_review", "recommended_action", "source"):
        assert key in report["final"]


def test_running_repeatedly_is_safe(tmp_path):
    cfg = config_for(tmp_path)
    observer = fake_observer(BENIGN, SUSPICIOUS)

    first = security_watch(cfg, backend=FakeBackend(ANALYST, CHECKER), observe_fn=observer)
    second = security_watch(cfg, backend=FakeBackend(), observe_fn=observer)
    third = security_watch(cfg, backend=FakeBackend(), observe_fn=observer)

    assert first.counts["NEW"] == 2
    assert second.counts["KNOWN"] == 2 and second.counts["NEW"] == 0
    assert third.counts["KNOWN"] == 2
    # The suppression window means no further AI call was needed at all.
    assert second.report["analyst"] is None
    assert len(list((tmp_path / "reports").glob("*.json"))) == 3


def test_each_cycle_writes_exactly_one_new_report(tmp_path):
    cfg = config_for(tmp_path)
    for _ in range(3):
        security_watch(cfg, backend=FakeBackend(), observe_fn=fake_observer(BENIGN))
    assert len(list((tmp_path / "reports").glob("*.json"))) == 3


def test_reports_are_never_rewritten(tmp_path):
    cfg = config_for(tmp_path)
    first = security_watch(cfg, backend=FakeBackend(), observe_fn=fake_observer(BENIGN))
    original = first.report_path.read_text(encoding="utf-8")
    security_watch(cfg, backend=FakeBackend(), observe_fn=fake_observer(BENIGN))
    assert first.report_path.read_text(encoding="utf-8") == original


def test_two_reports_in_the_same_second_do_not_collide(tmp_path):
    a = write_report(tmp_path, {"scan_id": "a"})
    b = write_report(tmp_path, {"scan_id": "b"})
    assert a != b
    assert json.loads(a.read_text())["scan_id"] == "a"
    assert json.loads(b.read_text())["scan_id"] == "b"


def test_latest_report_finds_the_newest(tmp_path):
    write_report(tmp_path, {"scan_id": "a"})
    newest = write_report(tmp_path, {"scan_id": "b"})
    assert latest_report(tmp_path) == newest


def test_latest_report_is_none_when_there_are_none(tmp_path):
    assert latest_report(tmp_path) is None


# ── the machine is never modified ────────────────────────────────────────────


def test_everything_written_stays_inside_the_workdir(tmp_path):
    workdir = tmp_path / "agent"
    outside = tmp_path / "elsewhere"
    outside.mkdir()

    security_watch(config_for(workdir), backend=FakeBackend(ANALYST, CHECKER),
                   observe_fn=fake_observer(SUSPICIOUS))

    assert list(outside.iterdir()) == []
    written = {p.relative_to(workdir).parts[0] for p in workdir.rglob("*") if p.is_file()}
    assert written <= {"state.json", "progress.md", "reports"}


# ── AI failure must never destroy local observations ─────────────────────────


def test_analyst_failure_still_writes_a_report(tmp_path):
    result = security_watch(
        config_for(tmp_path),
        backend=FakeBackend(AIError("Groq API unavailable", stage="analyst")),
        observe_fn=fake_observer(SUSPICIOUS),
    )

    assert result.report_path.exists()
    assert result.report["analyst"] is None
    assert result.report["checker"] is None
    assert result.report["indicators"], "local observations must survive an AI failure"
    assert result.status == "NEEDS HUMAN REVIEW"
    assert result.final.source == "deterministic"
    assert result.final.confidence == 0.0


def test_checker_failure_leaves_the_analyst_unverified_and_escalates(tmp_path):
    result = security_watch(
        config_for(tmp_path),
        backend=FakeBackend(ANALYST, AIError("network timeout", stage="checker")),
        observe_fn=fake_observer(SUSPICIOUS),
    )

    assert result.report["analyst"] is not None
    assert result.report["checker"] is None
    assert result.final.source == "analyst"
    assert result.final.needs_human_review is True
    assert result.status == "NEEDS HUMAN REVIEW"


def test_offline_mode_makes_no_call_at_all(tmp_path):
    backend = FakeBackend()
    result = security_watch(config_for(tmp_path, offline=True), backend=backend,
                            observe_fn=fake_observer(SUSPICIOUS))
    assert backend.calls == 0
    assert result.status == "NEEDS HUMAN REVIEW"
    assert result.report["failures"][0]["kind"] == "skipped"


def test_a_quiet_machine_costs_nothing(tmp_path):
    backend = FakeBackend()
    result = security_watch(config_for(tmp_path), backend=backend,
                            observe_fn=fake_observer(BENIGN))
    assert backend.calls == 0
    assert result.status == "OK"
    assert result.final.needs_human_review is False


# ── the checker's authority is bounded ───────────────────────────────────────


def test_checker_downgrade_is_honoured_end_to_end(tmp_path):
    result = security_watch(
        config_for(tmp_path),
        backend=FakeBackend({**ANALYST, "risk": "HIGH", "confidence": 0.9},
                            {**CHECKER, "final_risk": "LOW", "confidence": 0.8,
                             "agrees": False,
                             "unsupported_claims": ["no evidence of exfiltration"]}),
        observe_fn=fake_observer(SUSPICIOUS),
    )
    assert result.final.risk == "LOW"
    assert result.final.needs_human_review is True  # unsupported claims were found


def test_checker_escalation_is_clamped_end_to_end(tmp_path):
    result = security_watch(
        config_for(tmp_path),
        backend=FakeBackend({**ANALYST, "risk": "LOW", "confidence": 0.9},
                            {**CHECKER, "final_risk": "HIGH", "confidence": 0.9}),
        observe_fn=fake_observer(SUSPICIOUS),
    )
    assert result.final.risk == "LOW"
    assert any("clamped" in r for r in result.final.reasons)
    assert result.final.needs_human_review is True


def test_malformed_ai_response_is_a_failure_not_a_result(tmp_path):
    result = security_watch(
        config_for(tmp_path),
        backend=FakeBackend({"risk": "DEFINITELY_MALWARE", "confidence": 3.0}),
        observe_fn=fake_observer(SUSPICIOUS),
    )
    assert result.report["analyst"] is None
    assert result.status == "NEEDS HUMAN REVIEW"
    assert any(f["stage"] == "analyst" for f in result.failures)


# ── memory and progress ──────────────────────────────────────────────────────


def test_state_and_progress_grow_across_cycles(tmp_path):
    cfg = config_for(tmp_path)
    security_watch(cfg, backend=FakeBackend(), observe_fn=fake_observer(BENIGN))
    security_watch(cfg, backend=FakeBackend(), observe_fn=fake_observer(BENIGN))

    state = json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))
    assert state["scan_count"] == 2
    assert len(state["assessments"]) == 2

    progress = (tmp_path / "progress.md").read_text(encoding="utf-8")
    assert progress.count("· scan ") == 2


def test_report_filename_is_sortable():
    assert report_filename().endswith(".json")
    assert len(report_filename()) == len("2026-08-15_120000.json")


@pytest.mark.parametrize("field", ["analyst", "checker"])
def test_absent_stage_is_null_not_invented(tmp_path, field):
    result = security_watch(config_for(tmp_path, offline=True), backend=FakeBackend(),
                            observe_fn=fake_observer(SUSPICIOUS))
    assert result.report[field] is None
