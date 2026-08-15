"""The two Groq stages: an analyst that reasons, and a checker that reviews it.

Neither stage is the authority. They produce structured evidence; `boundary.py` — plain
Python — decides what the system actually reports. That separation is the entire point
of this project.

Both calls use Groq structured outputs with `strict: true`, so the model is constrained
to the schema during decoding rather than asked nicely to comply afterwards.

Authoritative definitions:
  spec/backend_specs/arch/analyst.md
  spec/backend_specs/arch/checker.md
  spec/backend_specs/contract/ai_contract.md
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

DEFAULT_ANALYST_MODEL = "openai/gpt-oss-120b"
DEFAULT_CHECKER_MODEL = "openai/gpt-oss-20b"
DEFAULT_TIMEOUT = 30.0
DEFAULT_RETRIES = 2
MAX_CANDIDATES = 12

RISK_LEVELS = ("LOW", "MEDIUM", "HIGH")


class AIError(RuntimeError):
    """A stage did not produce a trustworthy result. Carries a recordable reason."""

    def __init__(self, reason: str, stage: str, recoverable: bool = True):
        super().__init__(reason)
        self.reason = reason
        self.stage = stage
        self.recoverable = recoverable


# ─────────────────────────────── strict schemas ───────────────────────────────
# Groq strict mode requires every property listed in `required` and
# additionalProperties: false on every object. Optional fields are not supported.

ANALYST_SCHEMA = {
    "type": "object",
    "properties": {
        "risk": {"type": "string", "enum": list(RISK_LEVELS)},
        "confidence": {"type": "number"},
        "indicators": {"type": "array", "items": {"type": "string"}},
        "reasoning": {"type": "string"},
        "recommended_action": {"type": "string"},
        "needs_human_review": {"type": "boolean"},
        "evidence_gaps": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["risk", "confidence", "indicators", "reasoning",
                 "recommended_action", "needs_human_review", "evidence_gaps"],
    "additionalProperties": False,
}

CHECKER_SCHEMA = {
    "type": "object",
    "properties": {
        "agrees": {"type": "boolean"},
        "final_risk": {"type": "string", "enum": list(RISK_LEVELS)},
        "confidence": {"type": "number"},
        "unsupported_claims": {"type": "array", "items": {"type": "string"}},
        "false_positive_risk": {"type": "string", "enum": list(RISK_LEVELS)},
        "missing_evidence": {"type": "array", "items": {"type": "string"}},
        "contradictions": {"type": "array", "items": {"type": "string"}},
        "needs_human_review": {"type": "boolean"},
        "reasoning": {"type": "string"},
    },
    "required": ["agrees", "final_risk", "confidence", "unsupported_claims",
                 "false_positive_risk", "missing_evidence", "contradictions",
                 "needs_human_review", "reasoning"],
    "additionalProperties": False,
}

ANALYST_SYSTEM = """You are a defensive security analyst reviewing process activity from ONE machine.

You are advisory only. You cannot act, and nothing you say will be executed.

Rules you must follow:
- Reason ONLY from the evidence given. You cannot request more data.
- A triggered heuristic is an indicator, never proof of malware. Say so when it applies.
- Much of what looks unusual is benign software behaving normally. Say when that is likely.
- Never claim certainty you cannot support from the evidence in front of you.
- If a field is listed in "gaps", it was unreadable. Treat it as unknown, never infer it.
- Set needs_human_review to true whenever the evidence cannot support a confident answer.
- confidence is your honest calibration between 0 and 1, not a persuasion score.
- recommended_action describes what a HUMAN should INVESTIGATE. Never recommend killing,
  deleting, quarantining, or otherwise acting on a process."""

CHECKER_SYSTEM = """You are an independent reviewer auditing another analyst's security assessment.

You did not write the assessment. Your job is to find what is wrong with it.

Look specifically for:
- Unsupported claims: statements the supplied evidence does not actually establish.
- False positives: benign explanations the analyst did not consider.
- Missing evidence: what would be needed to justify the stated risk.
- Overly aggressive risk: a level the evidence does not carry.
- Contradictions: internal inconsistencies, or conflicts with the evidence.

Rules:
- You may LOWER the risk. You may NOT raise it. If you believe the risk is understated,
  say so in `reasoning` and set needs_human_review to true instead of escalating.
- Judge only against the evidence supplied. Do not invent facts to defend or attack.
- If the analyst's reasoning is sound, say so — agreeing is a valid outcome.
- Set needs_human_review to true if a trustworthy conclusion cannot be reached."""


# ─────────────────────────────── evidence ───────────────────────────────


@dataclass
class EvidenceBundle:
    scan_id: str
    host_platform: str
    candidates: list[dict] = field(default_factory=list)
    truncated: bool = False

    def is_empty(self) -> bool:
        return not self.candidates

    def to_payload(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "host_platform": self.host_platform,
            "truncated": self.truncated,
            "candidates": self.candidates,
        }


# Any user-profile prefix, not just this operator's own. A path under a *different*
# account (C:\Users\someone\... or /home/someone/...) would otherwise leave the
# machine with that account name intact — flagged by `slc audit` as a data-exposure risk.
USER_PROFILE = re.compile(r"(?:[A-Za-z]:)?[\\/](?:Users|home)[\\/][^\\/]+", re.IGNORECASE)


def redact(text: str | None, username: str | None = None) -> str | None:
    """Strip host identity before anything leaves the machine.

    Collapses every user-profile path to {HOME} and every account name to {USER}. The
    analyst does not need to know who the operator is to reason about a file path.
    """
    if not text:
        return text

    # Generic profile paths first — this covers other accounts, not only ours.
    out = USER_PROFILE.sub("{HOME}", text)

    # Then this operator's actual home, in case it lives somewhere unusual.
    home = str(Path.home())
    if home:
        out = re.sub(re.escape(home), "{HOME}", out, flags=re.IGNORECASE)

    # Finally bare account names appearing outside any path.
    for candidate in filter(None, [username, os.environ.get("USERNAME"),
                                   os.environ.get("USER")]):
        account = candidate.split("\\")[-1].split("/")[-1]
        if len(account) >= 3:
            out = re.sub(rf"\b{re.escape(account)}\b", "{USER}", out, flags=re.IGNORECASE)
    return out


def build_evidence(
    scan_id: str,
    host_platform: str,
    findings: list[tuple],
    max_candidates: int = MAX_CANDIDATES,
) -> EvidenceBundle:
    """Assemble the redacted candidate list from (Classification, [Indicator]) pairs.

    Only NEW or CHANGED processes carrying at least one indicator become candidates.
    A KNOWN, unchanged process has already been reasoned about; paying to re-reason
    about it every 30 seconds is how an AI bill becomes a surprise.
    """
    rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    ranked: list[tuple[int, int, dict]] = []

    for position, (classification, indicators) in enumerate(findings):
        if classification.change_type not in ("NEW", "CHANGED") or not indicators:
            continue
        obs = classification.observation
        ranked.append((
            min(rank.get(i.severity, 3) for i in indicators),
            position,
            {
                "change_type": classification.change_type,
                "name": obs.name,
                "exe": redact(obs.exe, obs.username),
                "cmdline": redact(obs.cmdline, obs.username),
                "parent_name": obs.parent_name,
                "username": "{USER}",
                "indicators": [f"{i.rule_id}: {i.title}" for i in indicators],
                "gaps": list(obs.gaps),
            },
        ))

    # Severity first, then original order. Truncating by list order alone would let a
    # HIGH finding fall off the end purely because of where it happened to sort.
    truncated = len(ranked) > max_candidates
    ranked.sort(key=lambda t: (t[0], t[1]))
    candidates = [c for _, _, c in ranked[:max_candidates]]

    return EvidenceBundle(
        scan_id=scan_id,
        host_platform=host_platform,
        candidates=candidates,
        truncated=truncated,
    )


# ─────────────────────────────── the backend ───────────────────────────────


class ChatBackend(Protocol):
    """The one call both stages need. Tests substitute a fake; nothing else changes."""

    def complete(self, model: str, system: str, user: str,
                 schema: dict, schema_name: str) -> dict: ...


class GroqBackend:
    """Groq chat completions with strict structured output.

    The client is constructed lazily so that importing this module — which the test
    suite does — never requires an API key or touches the network.
    """

    def __init__(self, api_key: str | None = None, timeout: float = DEFAULT_TIMEOUT,
                 retries: int = DEFAULT_RETRIES):
        self.api_key = api_key or os.environ.get("GROQ_API_KEY")
        self.timeout = timeout
        self.retries = retries
        self._client = None

    def available(self) -> bool:
        return bool(self.api_key)

    def _get_client(self):
        if self._client is None:
            try:
                from groq import Groq
            except ImportError as exc:  # pragma: no cover - environment dependent
                raise AIError(f"groq package unavailable: {exc}", stage="analyst") from exc
            self._client = Groq(api_key=self.api_key, timeout=self.timeout,
                                max_retries=self.retries)
        return self._client

    def complete(self, model: str, system: str, user: str,
                 schema: dict, schema_name: str) -> dict:
        if not self.available():
            raise AIError("GROQ_API_KEY is not set", stage=schema_name)

        client = self._get_client()
        try:
            response = client.chat.completions.create(
                model=model,
                messages=[{"role": "system", "content": system},
                          {"role": "user", "content": user}],
                temperature=0.1,
                response_format={
                    "type": "json_schema",
                    "json_schema": {"name": schema_name, "strict": True, "schema": schema},
                },
            )
        except Exception as exc:  # groq raises a family of API/connection errors
            raise AIError(f"{type(exc).__name__}: {exc}", stage=schema_name) from exc

        content = (response.choices[0].message.content or "").strip()
        if not content:
            raise AIError("empty response body", stage=schema_name)
        try:
            return json.loads(content)
        except json.JSONDecodeError as exc:
            raise AIError(f"response was not valid JSON: {exc}", stage=schema_name) from exc


# ─────────────────────────────── validation ───────────────────────────────


def validate(payload: object, schema: dict, stage: str) -> dict:
    """Defence in depth against a response that does not match the contract.

    Strict mode should make this unreachable. It is here because "should" is not a
    security property, and because a schema-invalid response must become a recorded
    failure rather than a silently half-populated assessment.
    """
    if not isinstance(payload, dict):
        raise AIError(f"expected a JSON object, got {type(payload).__name__}", stage=stage)

    missing = [k for k in schema["required"] if k not in payload]
    if missing:
        raise AIError(f"response is missing required field(s): {', '.join(missing)}", stage=stage)

    extra = [k for k in payload if k not in schema["properties"]]
    if extra:
        raise AIError(f"response carries unexpected field(s): {', '.join(extra)}", stage=stage)

    for key, rule in schema["properties"].items():
        value = payload[key]
        kind = rule["type"]
        if kind == "string" and not isinstance(value, str):
            raise AIError(f"{key} must be a string", stage=stage)
        if kind == "boolean" and not isinstance(value, bool):
            raise AIError(f"{key} must be a boolean", stage=stage)
        if kind == "number" and (isinstance(value, bool) or not isinstance(value, (int, float))):
            raise AIError(f"{key} must be a number", stage=stage)
        if kind == "array":
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise AIError(f"{key} must be an array of strings", stage=stage)
        if "enum" in rule and value not in rule["enum"]:
            raise AIError(f"{key} must be one of {rule['enum']}, got {value!r}", stage=stage)

    if "confidence" in payload and not 0.0 <= float(payload["confidence"]) <= 1.0:
        raise AIError(f"confidence {payload['confidence']} is outside 0..1", stage=stage)

    return payload


# ─────────────────────────────── the two stages ───────────────────────────────


def run_analyst(backend: ChatBackend, evidence: EvidenceBundle,
                model: str | None = None) -> dict:
    """Stage 1. Raises AIError; it never returns a partially trusted result."""
    model = model or os.environ.get("WATCHER_ANALYST_MODEL", DEFAULT_ANALYST_MODEL)
    user = (
        "Assess the following process activity observed on one machine.\n"
        "Each candidate is NEW or CHANGED since the last scan and triggered at least "
        "one deterministic heuristic.\n\n"
        + json.dumps(evidence.to_payload(), indent=2)
    )
    raw = backend.complete(model, ANALYST_SYSTEM, user, ANALYST_SCHEMA, "analyst")
    return validate(raw, ANALYST_SCHEMA, stage="analyst")


def run_checker(backend: ChatBackend, evidence: EvidenceBundle, analyst: dict,
                model: str | None = None) -> dict:
    """Stage 2. Sees the same evidence and the analyst's answer — not the analyst's prompt.

    Withholding the analyst's system prompt is deliberate: a reviewer primed with the
    same framing tends to reproduce the same conclusion.
    """
    model = model or os.environ.get("WATCHER_CHECKER_MODEL", DEFAULT_CHECKER_MODEL)
    user = (
        "Audit this security assessment against the evidence it was based on.\n\n"
        "=== EVIDENCE ===\n"
        + json.dumps(evidence.to_payload(), indent=2)
        + "\n\n=== ANALYST ASSESSMENT ===\n"
        + json.dumps(analyst, indent=2)
    )
    raw = backend.complete(model, CHECKER_SYSTEM, user, CHECKER_SCHEMA, "checker")
    return validate(raw, CHECKER_SCHEMA, stage="checker")
