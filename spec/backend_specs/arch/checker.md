# ARCH — Checker (AI Stage 2)

```slc
@block ARCH checker_module
priority: critical
intent: "Independent review of the analyst — catches unsupported claims and may only downgrade"
scope: module
depends_on: [backend_specs/arch/analyst.md#analyst_module]

content:
  data_model:
    - CheckerReview:
        agrees: bool
        final_risk: enum[LOW, MEDIUM, HIGH]
        confidence: float
        unsupported_claims: list[string]
        false_positive_risk: enum[LOW, MEDIUM, HIGH]
        missing_evidence: list[string]
        contradictions: list[string]
        needs_human_review: bool
        reasoning: string

  flows:
    - call: "a second Groq completion receiving the original evidence AND the analyst assessment, with an adversarial reviewer system prompt"
    - independence: "a different model id by default, a different system prompt, and no sight of the analyst's own prompt"
    - clamp: "Python computes final_risk = min(analyst.risk, checker.final_risk) on the LOW < MEDIUM < HIGH ordinal. A checker attempting to escalate is clamped and the attempt is recorded."

  boundaries:
    - "The checker executes nothing and modifies nothing."
    - "The checker cannot raise risk. Escalation would make it the authority."
    - "If the checker reports unsupported claims or missing evidence, needs_human_review is set."
    - "If either stage fails, the cycle degrades to NEEDS HUMAN REVIEW rather than trusting the surviving stage."
@end
```
