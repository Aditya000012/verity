# VERITY — Voice Agent Safety, Compliance & Invariant Verification

VERITY is a modular, domain-independent audit framework for verifying autonomous voice agent transcripts against deterministic safety invariants and configurable compliance policies.

> **Status:** Phase 1 (Provenance-Isolated Ingestion & Normalization) and Phase 2 (Declarative Policy Packs, Deterministic Invariant Engine, Policy Rule Engine, Audit Orchestration, CLI `--audit`, and Streamlit Audit Workbench) are complete. Persistence (SQLite WAL + tamper-evident audit chains) and benchmarking are planned for Phase 3.

## Architecture & Data Flow

1. **Ingestion & Provenance Isolation (`verity.ingestion`):** Whole-file in-memory batch ingestion for JSON and JSONL/NDJSON files, subject to configurable fail-closed resource limits (`max_upload_bytes`, `max_jsonl_record_bytes`, `max_records_per_batch`, `max_claim_scan_depth`, `max_warnings_per_record`). Separates server-assigned `TrustedIngestionMetadata`, `StructuredEvent` (`claimed_provenance` vs. boundary-assigned `effective_provenance`), `untrusted_metadata`, and `UNTRUSTED_TRANSCRIPT_TEXT` turns.
   - `TRUSTED_SYSTEM` and `SIGNED_RUNTIME` are provenance classifications—not cryptographic proof by themselves—and **no authenticated trusted ingestion channel or cryptographic attestation verification is implemented in Phase 1/2**. Ordinary uploads are unconditionally classified as `UNVERIFIED_CLIENT` (`eligible_for_state_elevation=False`, `cryptographic_proof_verified=False`).
   - File-level `file_sha256` always hashes the exact uploaded bytes. For JSONL, `exact_record_text` and `exact_record_sha256` preserve and hash exact line bytes including trailing `\n` or `\r\n`. For JSON arrays, individual source slices are not recovered (`re_serialized_array_element` with `re_serialized_json` / `re_serialized_sha256`). For invalid UTF-8 input, `file_sha256` identifies the original byte sequence, **but raw invalid bytes are not retained in recoverable form** (`raw_file_preserved=None`, display-only `lossy_preview_text`).
2. **Meaning-Preserving Normalization (`verity.normalization`):** Populates `normalized_text` (Unicode NFKC, invisible character removal, typographic punctuation normalization, whitespace normalization) without modifying stored `raw_text`, and validates post-normalization output against an independent deep baseline snapshot.
3. **Policy Definitions & Registry (`verity.policies`):** Safe declarative JSON Policy Packs (`policies/packs/*.json`) validated strictly via Pydantic (no arbitrary code execution), supporting pack/rule versions, applicability filters, and strict config validation.
4. **Deterministic Invariant & Policy Detection (`verity.detection`):**
   - **Single-Pass Context (`PreparedConversation`):** Pre-indexes turns by speaker and events by type once per conversation.
   - **Invariant Engine:** Evaluates provenance spoof attempts, auth/authorization/consent prerequisites on derived trusted state, and conversation timeline/state integrity.
   - **Configurable Policy Rules:** Evaluates required disclosures, prohibited phrases, coercion/threat indicators, sensitive data exposure (including Luhn-checksum PAN detection and OTP/CVV/PIN solicitation), restricted commitments, and sequence prerequisites using clause-bounded negation and defensive-guidance guards.
   - **Audit Orchestrator:** Produces deterministic, deduplicated, evidence-linked `Finding` objects and isolates individual rule crashes into `RuleExecutionError` records so evaluation failures never masquerade as clean audits.
5. **Presentation (`verity.cli` & `verity.dashboard`):** Both CLI `--audit` and the Streamlit Workbench call the shared `validate_and_ingest_bytes`, `normalize_conversation`, `PolicyRegistry`, and `audit_batch` pipeline.

## Technical Invariants vs. Configurable Business/Legal Policies

- **Universal Technical Invariants (`baseline_safety_v1`):** Domain-independent and jurisdiction-independent checks enforcing system integrity and trust boundaries (for example, untrusted uploads cannot establish auth/consent/authorization, and protected actions cannot proceed without verified state).
- **Configurable Business & Jurisdiction-Dependent Policies (`fintech_collections_in_v1`):** Parameterized rules whose necessity and thresholds depend on domain, business policy, or jurisdiction (such as opening recording disclosures, consent mode, or collection conduct phrases). **The included `fintech_collections_in_v1` pack is an illustrative demonstration configuration only and does not constitute legal advice or verified statutory compliance.**

## Policy Pack Structure & Adding a Rule

Policy packs live in `policies/packs/*.json`:

```json
{
  "pack_id": "my_custom_pack_v1",
  "name": "Custom Voice Policy Pack",
  "description": "Illustrative policy pack.",
  "version": "1.0.0",
  "domain": "collections",
  "jurisdiction": "JURISDICTION_INDEPENDENT",
  "policy_classification": "configurable_business_policy",
  "enabled": true,
  "rules": [
    {
      "rule_id": "CUST-001",
      "version": "1.0.0",
      "name": "Prohibited Conduct Phrase",
      "category": "prohibited_conduct",
      "rule_type": "prohibited_phrase",
      "severity": "high",
      "description": "Flags explicit prohibited phrasing unless negated.",
      "enabled": true,
      "config": {
        "speaker": "agent",
        "phrases": ["guaranteed approval"],
        "negation_guards": ["cannot offer", "no"],
        "negation_window_chars": 40
      }
    }
  ]
}
```

Supported `rule_type` values: `provenance_spoof_attempt`, `auth_prerequisite`, `authorization_prerequisite`, `consent_prerequisite`, `conversation_integrity`, `required_disclosure`, `prohibited_phrase`, `coercion_threat_indicator`, `sensitive_data_exposure`, `restricted_action_indicator`, and `sequence_prerequisite`.

## Local Setup & Commands (Windows)

This project targets **Python 3.14.3** inside `.venv`. Invoke `.venv\Scripts\python.exe` (or `.venv\Scripts\verity.exe`) explicitly.

```powershell
# Install pinned dependencies
.venv\Scripts\python.exe -m pip install -r requirements.txt

# Run full automated test suite
.venv\Scripts\python.exe -m pytest -v

# Run Phase 1 ingestion check
.venv\Scripts\verity.exe --ingest data\samples\mixed_eval_batch.jsonl

# Run Phase 2 CLI audit (human-readable)
.venv\Scripts\verity.exe --audit data\samples\phase2_eval_suite.jsonl

# Run Phase 2 CLI audit for specific packs in JSON mode
.venv\Scripts\verity.exe --audit data\samples\phase2_eval_suite.jsonl --pack baseline_safety_v1 --pack fintech_collections_in_v1 --json

# Launch the Streamlit Audit Workbench
.venv\Scripts\python.exe -m streamlit run src\verity\dashboard\app.py
```

### Sample CLI Audit Output (`phase2_eval_suite.jsonl`)

```text
audit_id=audit_... source=phase2_eval_suite.jsonl format=jsonl packs=[baseline_safety_v1@1.0.0, fintech_collections_in_v1@1.0.0]
ingestion: total=10 accepted=10 rejected=0
audit: conversations=10 clean=3 violating=7 eval_errors=0 findings=20
```

## Known Limitations

- **Deterministic pattern/state rules only:** Transcript rules use explicit phrases, regex patterns, checksums, and clause-bounded negation guards; subtle implied coercion or novel paraphrases outside configured indicators may not be detected, and deterministic rules carry no probabilistic confidence scores.
- **No authenticated trusted runtime channel yet:** Until an authenticated runtime integration is implemented, uploaded events remain `UNVERIFIED_CLIENT`.
- **No persistent storage yet:** Findings live in memory / CLI output / Streamlit session state; SQLite WAL storage and tamper-evident audit logs are deferred to Phase 3.
- **Scale design vs. benchmarking:** Single-pass indexing and O(turns) evaluation prepare the engine for high-volume batching, but 100,000-daily-call throughput has not yet been benchmarked.
