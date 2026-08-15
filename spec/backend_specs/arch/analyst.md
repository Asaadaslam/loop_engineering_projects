# ARCH — Analyst (AI Stage 1)

```slc
@block ARCH analyst_module
priority: critical
intent: "Groq analyst — explain why evidence may be suspicious, with no authority to conclude"
scope: module
depends_on: [backend_specs/arch/detection.md#detection_module]

content:
  data_model:
    - EvidenceBundle:
        scan_id: string
        candidates: list[CandidateEvidence]
        truncated: bool
        host_platform: string
    - CandidateEvidence:
        change_type: enum[NEW, CHANGED]
        name: string
        exe: string | null
        cmdline: string | null
        parent_name: string | null
        username: string
        indicators: list[string]
        gaps: list[string]
    - AnalystAssessment:
        risk: enum[LOW, MEDIUM, HIGH]
        confidence: float
        indicators: list[string]
        reasoning: string
        recommended_action: string
        needs_human_review: bool
        evidence_gaps: list[string]

  flows:
    - select: "only NEW or CHANGED processes carrying at least one indicator become candidates; the list is capped and truncated is set when it was"
    - redact: "username -> {USER}; the home directory prefix -> {HOME}; nothing else about the host leaves the machine"
    - call: "one Groq chat completion, strict JSON schema, low temperature, bounded timeout and retries"

  boundaries:
    - "The analyst receives evidence Python collected. It never requests more data and has no tools."
    - "The analyst may not claim certainty without evidence; unsupported claims are the checker's job to catch."
    - "A response failing schema validation is a failure, not a low-confidence result."
    - "No candidates means no call is made — an empty scan costs nothing."
@end
```
