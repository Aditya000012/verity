# VERITY — Voice Agent Safety, Compliance & Invariant Verification

VERITY is a modular, domain-independent audit framework for verifying autonomous voice agent transcripts against deterministic safety invariants and configurable compliance policies.

> **Status:** Phase 1 (Provenance-Isolated Ingestion & Normalization), Phase 2 (Declarative Policy Packs, Deterministic Invariants, Policy Rules & Audit Orchestration), and Phase 3 (SQLite WAL Persistence & Tamper-Evident Audit History) are complete. Dedicated 100,000-call benchmarking is deferred to Phase 4.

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
5. **Persistence & Tamper-Evident History (`verity.storage`):** Transactional SQLite WAL storage (`AuditRepository`) persisting ingestion batch summaries, audit runs, conversation outcomes, findings, bounded evidence references, and a canonical SHA-256 hash-chained `audit_events` log (`verify_audit_chain`).
6. **Presentation (`verity.cli` & `verity.dashboard`):** Both CLI (`--audit`, `--history`, `--show-audit`, `--verify-log`) and the Streamlit Workbench call the shared ingestion, detection, and storage services.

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

# Run Phase 2/3 CLI audit (validates, audits, persists; add --verify for one-command integrity check)
.venv\Scripts\verity.exe --audit data\samples\phase2_eval_suite.jsonl --verify

# Inspect persisted audit history, a specific audit run, and verify hash chain
.venv\Scripts\verity.exe --history
.venv\Scripts\verity.exe --show-audit <audit_id>
.venv\Scripts\verity.exe --verify-log

# Run CLI audit for specific packs in JSON mode (or --no-persist for dry-run)
.venv\Scripts\verity.exe --audit data\samples\phase2_eval_suite.jsonl --pack baseline_safety_v1 --pack fintech_collections_in_v1 --json

# Run Phase 4 reproducible benchmark (stores artifacts in system TEMP by default)
.venv\Scripts\verity.exe --benchmark --size 1000 --batch-size 500 --seed 42 --with-concurrency

# Launch the Streamlit Audit Workbench
.venv\Scripts\python.exe -m streamlit run src\verity\dashboard\app.py
```

## Persistence & Tamper-Evident Audit History (Phase 3)

- **Database Location & Configuration:** Defaults to `<repo_root>/data/verity.db` regardless of current working directory, configurable via `VERITY_DB_PATH` or `--db <path>` (visible via `.venv\Scripts\verity.exe --show-config`).
- **Schema & Migrations:** Versioned SQLite schema (`SCHEMA_VERSION = 1`, tracked in `schema_migrations`) enforcing `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = NORMAL`, and `PRAGMA busy_timeout = 5000`.
- **What Is Persisted:** Ingestion batch summaries (`ingestion_batches`, including file SHA-256 and structured rejection reasons—without retaining full raw transcript files), `audit_runs` (exact policy pack IDs/versions and aggregate counts), `conversation_audit_results`, `findings`, `evidence_references`, and `audit_events`. Storing audit evidence references is distinct from storing full raw transcripts and does not imply automated privacy-law compliance.
- **Transactional & Idempotency Guarantees:** Detection executes before opening a `BEGIN IMMEDIATE` write transaction. Persisting an identical `audit_id`/`batch_id` is idempotent (`already_exists`, zero duplicate events), while conflicting content raises `StorageConflictError` and rolls back completely.
- **Canonical Hash Chain (`verity-hash-v1`):** Each event binds `hash_version`, monotonic `seq_id` (starting at `1` with genesis `prev_hash = "0" * 64`), `event_id`, `event_type`, UTC ISO-8601 `occurred_at_utc`, `batch_id`, `audit_id`, canonical `payload_json` (`sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=False`, `allow_nan=False`), and `prev_hash` via SHA-256. `verify_audit_chain` streams rows incrementally and independently recomputes every hash and sequence link.
- **Threat Model & Limitations:** SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers guard against accidental mutation, **not** a privileged attacker with filesystem or SQLite admin access (who could drop triggers, delete tail rows, or rewrite and rehash the entire database). The local hash chain is therefore **tamper-evident**, not absolutely immutable. Future production hardening can export signed `(seq_id, tip_hash)` checkpoints to remote WORM storage or a KMS-backed anchoring service.
- **SQLite Concurrency & Safe Backups:** SQLite serializes writes through a single writer lock (`BEGIN IMMEDIATE` + bounded pre-begin retry); it is suited for local/single-node workloads, not 100,000 simultaneous database writers. Back up live WAL databases safely using SQLite's online backup API (`sqlite3 .backup` / `Connection.backup()`) rather than copying raw `.db` files without `.db-wal` / `.db-shm`.

### Sample CLI Audit Output (`phase2_eval_suite.jsonl`)

```text
audit_id=audit_... source=phase2_eval_suite.jsonl format=jsonl packs=[baseline_safety_v1@1.0.0, fintech_collections_in_v1@1.0.0]
ingestion: total=10 accepted=10 rejected=0
audit: conversations=10 clean=3 violating=7 eval_errors=0 findings=20
```

## Known Limitations

- **Deterministic pattern/state rules only:** Transcript rules use explicit phrases, regex patterns, checksums, and clause-bounded negation guards; subtle implied coercion or novel paraphrases outside configured indicators may not be detected, and deterministic rules carry no probabilistic confidence scores.
- **No authenticated trusted runtime channel yet:** Until an authenticated runtime integration is implemented, uploaded events remain `UNVERIFIED_CLIENT`.
- **Single-node local SQLite persistence:** Audit runs and hash-chained events persist locally in SQLite WAL without remote cryptographic anchoring yet.
- **Scale design vs. benchmarking:** Single-pass indexing, O(turns) evaluation, and batched SQLite persistence prepare for high-volume workloads, but 100,000-daily-call throughput has not yet been benchmarked.
