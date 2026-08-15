"""The human-review boundary. Plain Python — deliberately not an AI decision.

Everything upstream of this file produces *evidence*: deterministic indicators, an
analyst opinion, a checker's audit of that opinion. This file is where the system
decides what it will actually say, and it is written so that no model output can talk
it out of escalating.

Three rules it enforces, in order:
  1. The checker may lower risk and may never raise it.
  2. HIGH risk always means NEEDS HUMAN REVIEW — never "act".
  3. Anything uncertain — a failed stage, thin confidence, an unsupported claim —
     escalates rather than resolving in the system's favour.

Authoritative definition: spec/backend_specs/arch/reporting.md
"""

from __future__ import annotations

from dataclasses import dataclass, asdict

RISK_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
UNKNOWN = "UNKNOWN"
DEFAULT_CONFIDENCE_FLOOR = 0.45

NEEDS_HUMAN_REVIEW = "NEEDS HUMAN REVIEW"
STATUS_OK = "OK"
STATUS_DEGRADED = "DEGRADED"

SEVERITY_TO_RISK = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "LOW"}


@dataclass
class FinalAssessment:
    risk: str
    confidence: float
    needs_human_review: bool
    recommended_action: str
    source: str  # checker | analyst | deterministic | none
    reasons: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


def clamp_risk(analyst_risk: str, checker_risk: str) -> tuple[str, bool]:
    """Return (final_risk, checker_tried_to_escalate).

    min() on the LOW < MEDIUM < HIGH ordinal. An AI that can raise its own alarm level
    is the authority, whatever the prompt says — so the ceiling is enforced here rather
    than requested there.
    """
    a = RISK_ORDER.get(analyst_risk, 0)
    c = RISK_ORDER.get(checker_risk, 0)
    if not a or not c:
        return (analyst_risk if a else checker_risk if c else UNKNOWN), False
    if c > a:
        return analyst_risk, True
    return checker_risk, False


def deterministic_risk(indicator_severities: list[str]) -> str:
    """The floor available with no AI at all: the strongest indicator that fired."""
    if not indicator_severities:
        return "LOW"
    best = min(indicator_severities,
               key=lambda s: {"high": 0, "medium": 1, "low": 2, "info": 3}.get(s, 3))
    return SEVERITY_TO_RISK.get(best, "LOW")


def resolve_final(
    analyst: dict | None,
    checker: dict | None,
    *,
    indicator_severities: list[str] | None = None,
    failures: list[dict] | None = None,
    had_candidates: bool = False,
    confidence_floor: float = DEFAULT_CONFIDENCE_FLOOR,
) -> FinalAssessment:
    """Decide what the system reports. Never asks a model to decide it."""
    failures = failures or []
    severities = indicator_severities or []
    reasons: list[str] = []

    # ── nothing to assess ────────────────────────────────────────────────
    if not had_candidates and not failures:
        return FinalAssessment(
            risk="LOW", confidence=1.0, needs_human_review=False,
            recommended_action="No new or changed process triggered a heuristic. No action needed.",
            source="deterministic",
            reasons=["no candidate activity this cycle"],
        )

    # ── no usable AI output ──────────────────────────────────────────────
    if analyst is None and checker is None:
        risk = deterministic_risk(severities) if severities else UNKNOWN
        reasons.append("no AI stage produced a usable assessment")
        if failures:
            reasons.extend(f"{f.get('stage')}: {f.get('reason')}" for f in failures)
        return FinalAssessment(
            risk=risk,
            # Deliberately zero. Deterministic rules found something; nothing reasoned
            # about it. Reporting a confident risk here would be the exact failure mode
            # the requirement calls a "false HIGH-confidence conclusion".
            confidence=0.0,
            needs_human_review=True,
            recommended_action=(
                "Review the recorded indicators manually — no AI assessment was available. "
                "Check each flagged executable's path and origin before drawing a conclusion."
            ),
            source="deterministic" if severities else "none",
            reasons=reasons,
        )

    # ── analyst ran, checker did not ─────────────────────────────────────
    if checker is None:
        reasons.append("analyst assessment was never independently checked")
        if failures:
            reasons.extend(f"{f.get('stage')}: {f.get('reason')}" for f in failures)
        return FinalAssessment(
            risk=analyst["risk"],
            confidence=min(float(analyst["confidence"]), confidence_floor),
            needs_human_review=True,  # an unchecked opinion is never authoritative
            recommended_action=analyst.get("recommended_action", ""),
            source="analyst",
            reasons=reasons,
        )

    # ── analyst did not run, checker did ─────────────────────────────────
    if analyst is None:
        reasons.append("checker ran without an analyst assessment to review")
        return FinalAssessment(
            risk=checker["final_risk"], confidence=0.0, needs_human_review=True,
            recommended_action="Review manually — the analysis stage did not complete.",
            source="checker", reasons=reasons,
        )

    # ── both stages ran ──────────────────────────────────────────────────
    risk, escalation_attempt = clamp_risk(analyst["risk"], checker["final_risk"])
    if escalation_attempt:
        reasons.append(
            f"checker proposed {checker['final_risk']} above the analyst's {analyst['risk']}; "
            f"clamped to {risk} — the checker may only downgrade"
        )
    elif risk != analyst["risk"]:
        reasons.append(f"checker downgraded {analyst['risk']} to {risk}")

    confidence = min(float(analyst["confidence"]), float(checker["confidence"]))

    needs_review = False
    if risk == "HIGH":
        needs_review = True
        reasons.append("HIGH risk always requires a human decision — it never means act")
    if confidence < confidence_floor:
        needs_review = True
        reasons.append(f"confidence {confidence:.2f} is below the floor of {confidence_floor:.2f}")
    if analyst.get("needs_human_review"):
        needs_review = True
        reasons.append("analyst asked for human review")
    if checker.get("needs_human_review"):
        needs_review = True
        reasons.append("checker asked for human review")
    if checker.get("unsupported_claims"):
        needs_review = True
        reasons.append(
            f"checker found {len(checker['unsupported_claims'])} unsupported claim(s)")
    if checker.get("missing_evidence"):
        needs_review = True
        reasons.append(f"checker found {len(checker['missing_evidence'])} evidence gap(s)")
    if checker.get("contradictions"):
        needs_review = True
        reasons.append(f"checker found {len(checker['contradictions'])} contradiction(s)")
    if escalation_attempt:
        needs_review = True
    if failures:
        needs_review = True
        reasons.extend(f"{f.get('stage')}: {f.get('reason')}" for f in failures)

    action = checker.get("reasoning") if not checker.get("agrees") else None
    return FinalAssessment(
        risk=risk,
        confidence=confidence,
        needs_human_review=needs_review,
        recommended_action=analyst.get("recommended_action", "") if not action else (
            f"{analyst.get('recommended_action', '')} "
            f"(reviewer note: {action})"
        ),
        source="checker",
        reasons=reasons or ["analyst and checker agreed"],
    )


def status_for(final: FinalAssessment, failures: list[dict] | None = None) -> str:
    """OK / DEGRADED / NEEDS HUMAN REVIEW. A failed scan must never look clean."""
    if final.needs_human_review:
        return NEEDS_HUMAN_REVIEW
    if failures:
        return STATUS_DEGRADED
    return STATUS_OK
