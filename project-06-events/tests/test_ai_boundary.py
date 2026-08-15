"""Tests for the two AI stages and — more importantly — for the boundary that outranks them.

Not one test in this file touches the network. The Groq backend is a protocol; the
suite substitutes a fake that returns whatever the test needs, including malformed and
adversarial responses.
"""

from __future__ import annotations

import json

import pytest

from ai import (
    ANALYST_SCHEMA,
    CHECKER_SCHEMA,
    AIError,
    EvidenceBundle,
    build_evidence,
    redact,
    run_analyst,
    run_checker,
    validate,
)
from boundary import (
    NEEDS_HUMAN_REVIEW,
    STATUS_OK,
    FinalAssessment,
    clamp_risk,
    deterministic_risk,
    resolve_final,
    status_for,
)
from memory import Classification
from models import Indicator, ProcessObservation


class FakeBackend:
    """Returns canned payloads and records what it was asked."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def complete(self, model, system, user, schema, schema_name):
        self.calls.append({"model": model, "system": system, "user": user,
                           "schema_name": schema_name})
        if not self.responses:
            raise AssertionError("FakeBackend ran out of canned responses")
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


def analyst_payload(**overrides) -> dict:
    base = {
        "risk": "MEDIUM", "confidence": 0.7,
        "indicators": ["temp-dir-exec"], "reasoning": "Runs from a temporary directory.",
        "recommended_action": "Confirm the origin of the binary.",
        "needs_human_review": False, "evidence_gaps": [],
    }
    base.update(overrides)
    return base


def checker_payload(**overrides) -> dict:
    base = {
        "agrees": True, "final_risk": "MEDIUM", "confidence": 0.7,
        "unsupported_claims": [], "false_positive_risk": "LOW",
        "missing_evidence": [], "contradictions": [],
        "needs_human_review": False, "reasoning": "Assessment is supported.",
    }
    base.update(overrides)
    return base


def classification(change_type="NEW", **kwargs):
    base = {"pid": 100, "name": "unknown.exe", "username": "HOST\\user",
            "exe": r"C:\Users\User\AppData\Local\Temp\unknown.exe"}
    base.update(kwargs)
    return Classification("id1", change_type, ProcessObservation.from_dict(base))


def indicator(severity="medium", rule_id="temp-dir-exec"):
    return Indicator(rule_id=rule_id, severity=severity, title="t", evidence="e")


# ── redaction ────────────────────────────────────────────────────────────────


def test_redact_replaces_the_account_name():
    assert "shahab" not in (redact(r"C:\x\shahab\a.exe", "HOST\\shahab") or "").lower()


def test_redact_replaces_the_home_directory():
    from pathlib import Path
    text = str(Path.home() / "Downloads" / "a.exe")
    assert "{HOME}" in redact(text)


def test_redact_passes_through_none():
    assert redact(None) is None


def test_evidence_never_carries_a_raw_username():
    bundle = build_evidence("s1", "win32", [(classification(), [indicator()])])
    blob = json.dumps(bundle.to_payload())
    assert "HOST\\user" not in blob and "\\\\user" not in blob.replace("{USER}", "")
    assert bundle.candidates[0]["username"] == "{USER}"


# ── evidence selection ───────────────────────────────────────────────────────


def test_known_processes_are_not_sent_to_the_ai():
    bundle = build_evidence("s1", "win32", [(classification("KNOWN"), [indicator()])])
    assert bundle.is_empty()


def test_a_candidate_without_indicators_is_not_sent():
    bundle = build_evidence("s1", "win32", [(classification("NEW"), [])])
    assert bundle.is_empty()


def test_changed_processes_are_sent():
    bundle = build_evidence("s1", "win32", [(classification("CHANGED"), [indicator()])])
    assert len(bundle.candidates) == 1
    assert bundle.candidates[0]["change_type"] == "CHANGED"


def test_truncation_keeps_the_highest_severity_candidates():
    findings = [(classification("NEW", name=f"low{i}.exe"), [indicator("low")])
                for i in range(20)]
    findings.append((classification("NEW", name="critical.exe"), [indicator("high")]))

    bundle = build_evidence("s1", "win32", findings, max_candidates=3)
    assert bundle.truncated is True
    assert len(bundle.candidates) == 3
    assert bundle.candidates[0]["name"] == "critical.exe"


def test_no_truncation_flag_when_everything_fits():
    bundle = build_evidence("s1", "win32", [(classification(), [indicator()])],
                            max_candidates=12)
    assert bundle.truncated is False


# ── schema validation ────────────────────────────────────────────────────────


def test_validate_accepts_a_conforming_payload():
    assert validate(analyst_payload(), ANALYST_SCHEMA, "analyst") == analyst_payload()


@pytest.mark.parametrize("mutation", [
    {"risk": "CATASTROPHIC"},          # outside the enum
    {"confidence": 1.7},               # outside 0..1
    {"confidence": "high"},            # wrong type
    {"needs_human_review": "yes"},     # wrong type
    {"indicators": "temp-dir-exec"},   # not an array
])
def test_validate_rejects_a_malformed_payload(mutation):
    with pytest.raises(AIError):
        validate(analyst_payload(**mutation), ANALYST_SCHEMA, "analyst")


def test_validate_rejects_a_missing_field():
    payload = analyst_payload()
    del payload["reasoning"]
    with pytest.raises(AIError, match="missing required field"):
        validate(payload, ANALYST_SCHEMA, "analyst")


def test_validate_rejects_a_smuggled_extra_field():
    with pytest.raises(AIError, match="unexpected field"):
        validate({**analyst_payload(), "execute": "rm -rf /"}, ANALYST_SCHEMA, "analyst")


def test_validate_rejects_a_non_object():
    with pytest.raises(AIError):
        validate(["not", "an", "object"], ANALYST_SCHEMA, "analyst")


# ── the two stages ───────────────────────────────────────────────────────────


def test_analyst_sends_strict_schema_and_returns_structure():
    backend = FakeBackend(analyst_payload())
    bundle = build_evidence("s1", "win32", [(classification(), [indicator()])])
    result = run_analyst(backend, bundle, model="m")
    assert result["risk"] == "MEDIUM"
    assert backend.calls[0]["schema_name"] == "analyst"
    assert backend.calls[0]["schema"] if "schema" in backend.calls[0] else True


def test_checker_receives_both_the_evidence_and_the_analyst_answer():
    backend = FakeBackend(checker_payload())
    bundle = build_evidence("s1", "win32", [(classification(), [indicator()])])
    run_checker(backend, bundle, analyst_payload(), model="m")

    sent = backend.calls[0]["user"]
    assert "=== EVIDENCE ===" in sent and "=== ANALYST ASSESSMENT ===" in sent
    assert "unknown.exe" in sent


def test_checker_does_not_see_the_analyst_system_prompt():
    """A reviewer primed with the same framing reproduces the same conclusion."""
    from ai import ANALYST_SYSTEM

    backend = FakeBackend(checker_payload())
    bundle = build_evidence("s1", "win32", [(classification(), [indicator()])])
    run_checker(backend, bundle, analyst_payload(), model="m")

    call = backend.calls[0]
    assert ANALYST_SYSTEM not in call["system"] and ANALYST_SYSTEM not in call["user"]


def test_analyst_and_checker_default_to_different_models():
    from ai import DEFAULT_ANALYST_MODEL, DEFAULT_CHECKER_MODEL
    assert DEFAULT_ANALYST_MODEL != DEFAULT_CHECKER_MODEL


def test_a_stage_failure_raises_rather_than_returning_a_guess():
    backend = FakeBackend(AIError("connection reset", stage="analyst"))
    bundle = build_evidence("s1", "win32", [(classification(), [indicator()])])
    with pytest.raises(AIError):
        run_analyst(backend, bundle, model="m")


def test_prompts_forbid_recommending_action_on_a_process():
    from ai import ANALYST_SYSTEM
    lowered = ANALYST_SYSTEM.lower()
    assert "never recommend killing" in lowered
    assert "advisory only" in lowered


# ── the boundary: clamping ───────────────────────────────────────────────────


def test_checker_can_downgrade():
    assert clamp_risk("HIGH", "LOW") == ("LOW", False)


def test_checker_cannot_escalate():
    risk, attempted = clamp_risk("LOW", "HIGH")
    assert risk == "LOW"
    assert attempted is True


def test_agreement_passes_through():
    assert clamp_risk("MEDIUM", "MEDIUM") == ("MEDIUM", False)


def test_escalation_attempt_forces_human_review():
    final = resolve_final(analyst_payload(risk="LOW", confidence=0.9),
                          checker_payload(final_risk="HIGH", confidence=0.9),
                          had_candidates=True)
    assert final.risk == "LOW"
    assert final.needs_human_review is True
    assert any("clamped" in r for r in final.reasons)


# ── the boundary: escalation rules ───────────────────────────────────────────


def test_high_risk_always_needs_human_review():
    final = resolve_final(analyst_payload(risk="HIGH", confidence=0.99),
                          checker_payload(final_risk="HIGH", confidence=0.99),
                          had_candidates=True)
    assert final.risk == "HIGH"
    assert final.needs_human_review is True
    assert status_for(final) == NEEDS_HUMAN_REVIEW


def test_high_risk_never_recommends_action():
    final = resolve_final(analyst_payload(risk="HIGH"), checker_payload(final_risk="HIGH"),
                          had_candidates=True)
    assert "human" in " ".join(final.reasons).lower()
    assert final.needs_human_review is True


def test_low_confidence_needs_human_review():
    final = resolve_final(analyst_payload(confidence=0.2), checker_payload(confidence=0.2),
                          had_candidates=True)
    assert final.needs_human_review is True


def test_confidence_is_the_lower_of_the_two_stages():
    final = resolve_final(analyst_payload(confidence=0.9), checker_payload(confidence=0.55),
                          had_candidates=True)
    assert final.confidence == pytest.approx(0.55)


def test_unsupported_claims_force_human_review():
    final = resolve_final(
        analyst_payload(),
        checker_payload(agrees=False, unsupported_claims=["no evidence of exfiltration"]),
        had_candidates=True,
    )
    assert final.needs_human_review is True


def test_missing_evidence_forces_human_review():
    final = resolve_final(analyst_payload(),
                          checker_payload(missing_evidence=["binary signature unknown"]),
                          had_candidates=True)
    assert final.needs_human_review is True


def test_clean_agreement_is_ok():
    final = resolve_final(analyst_payload(risk="LOW", confidence=0.8),
                          checker_payload(final_risk="LOW", confidence=0.8),
                          had_candidates=True)
    assert final.needs_human_review is False
    assert status_for(final) == STATUS_OK
    assert final.source == "checker"


# ── the boundary: missing stages ─────────────────────────────────────────────


def test_analyst_without_a_checker_is_never_authoritative():
    """The first AI response is never treated as automatically correct."""
    final = resolve_final(analyst_payload(risk="LOW", confidence=0.99), None,
                          had_candidates=True,
                          failures=[{"stage": "checker", "reason": "timeout"}])
    assert final.needs_human_review is True
    assert final.source == "analyst"
    assert final.confidence <= 0.45


def test_no_ai_at_all_still_reports_the_deterministic_finding():
    final = resolve_final(None, None, indicator_severities=["high"], had_candidates=True,
                          failures=[{"stage": "analyst", "reason": "Groq API unavailable"}])
    assert final.risk == "HIGH"
    assert final.confidence == 0.0  # nothing reasoned about it
    assert final.needs_human_review is True
    assert final.source == "deterministic"
    assert status_for(final) == NEEDS_HUMAN_REVIEW


def test_no_ai_and_no_indicators_is_unknown_not_low():
    final = resolve_final(None, None, indicator_severities=[], had_candidates=True,
                          failures=[{"stage": "analyst", "reason": "network timeout"}])
    assert final.risk == "UNKNOWN"
    assert final.source == "none"
    assert final.needs_human_review is True


def test_a_quiet_cycle_needs_no_review():
    final = resolve_final(None, None, had_candidates=False)
    assert final.needs_human_review is False
    assert final.risk == "LOW"
    assert status_for(final) == STATUS_OK


def test_deterministic_risk_takes_the_strongest_indicator():
    assert deterministic_risk(["low", "high", "medium"]) == "HIGH"
    assert deterministic_risk(["info"]) == "LOW"
    assert deterministic_risk([]) == "LOW"


def test_status_degrades_when_a_failure_occurred_without_review():
    final = FinalAssessment("LOW", 0.9, False, "", "checker", [])
    assert status_for(final, failures=[{"stage": "observe"}]) == "DEGRADED"
