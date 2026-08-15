# CONTRACT — Groq Analyst and Checker

```slc
@block CONTRACT ai_contract
priority: critical
intent: "Authoritative request and strict-JSON response schemas for both Groq stages"
scope: module
depends_on: [backend_specs/arch/analyst.md#analyst_module]

content:
  provider: "Groq chat completions"
  auth: "{GROQ_API_KEY} from the environment only"
  response_format: "json_schema with strict: true — every property required, additionalProperties false"
  temperature: 0.1
  timeout_seconds: 30
  retries: 2

  analyst_request:
    model: "{WATCHER_ANALYST_MODEL} default openai/gpt-oss-120b"
    system: "defensive security analyst; advisory only; evidence-bound; must not claim certainty without evidence"
    user_payload:
      scan_id: string
      host_platform: string
      truncated: bool
      candidates:
        - change_type: "NEW or CHANGED"
          name: string
          exe: "string or null"
          cmdline: "string or null"
          parent_name: "string or null"
          username: "always the literal {USER}"
          indicators: list[string]
          gaps: list[string]

  analyst_response:
    risk: "LOW | MEDIUM | HIGH"
    confidence: "number 0..1"
    indicators: list[string]
    reasoning: string
    recommended_action: string
    needs_human_review: bool
    evidence_gaps: list[string]

  checker_request:
    model: "{WATCHER_CHECKER_MODEL} default openai/gpt-oss-20b"
    system: "independent reviewer; hunt unsupported claims, false positives, missing evidence, contradictions, over-aggressive risk; you may lower risk, never raise it"
    user_payload:
      evidence: "the identical analyst user_payload"
      analyst_assessment: "the analyst_response object"

  checker_response:
    agrees: bool
    final_risk: "LOW | MEDIUM | HIGH"
    confidence: "number 0..1"
    unsupported_claims: list[string]
    false_positive_risk: "LOW | MEDIUM | HIGH"
    missing_evidence: list[string]
    contradictions: list[string]
    needs_human_review: bool
    reasoning: string

  rules:
    - "Both calls are strict-schema. A schema-invalid response is a failure, not a result."
    - "Neither stage receives tools, shell access, or the ability to request more data."
    - "final_risk = min(analyst.risk, checker.final_risk) is computed in Python, never asked for."
    - "No raw username, home path, API key, or file content is ever placed in a payload."
@end
```
