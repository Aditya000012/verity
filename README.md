# VERITY — Voice Agent Safety, Compliance & Invariant Verification

VERITY is a modular, domain-independent audit framework for verifying autonomous voice agent transcripts against deterministic safety invariants and configurable compliance policies.

> **Status:** **Phases 1–5 are complete:** Phase 1 (Provenance-Isolated Ingestion & Normalization), Phase 2 (Declarative Policy Packs, Deterministic Invariants, Policy Rules & Audit Orchestration), Phase 3 (SQLite WAL Persistence & Tamper-Evident Audit History), Phase 4 (Reproducible Multi-Stage Benchmarking & SQLite Concurrency Analysis), and Phase 5 (Adversarial Evaluation, Metamorphic Testing & Generalization Metrics).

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
6. **Performance Benchmarking (`verity.benchmark`):** Reproducible synthetic workload generator, isolated per-stage latency/throughput/memory telemetry (`ingestion`, `evaluation`, `persistence`, `verification`, `end_to_end`), and SQLite WAL concurrency suite (`measure_concurrency_scaling`); documented in [`docs/performance_and_scalability.md`](docs/performance_and_scalability.md).
7. **Adversarial & Procedural Evaluation (`verity.evaluation`):** Non-overlapping `dev` (`52`), `validation` (`52`), and untouched procedural `final_test` (`60`, `seed=20261206`) evaluation corpora with pack-applicability-aware rule-instance accounting and ambiguous-case separation; documented in [`docs/adversarial_evaluation.md`](docs/adversarial_evaluation.md).
8. **Presentation (`verity.cli` & `verity.dashboard`):** Both CLI (`--audit`, `--history`, `--show-audit`, `--verify-log`, `--benchmark`) and the 8-section dark-themed Streamlit Enterprise Workbench invoke the shared backend services directly.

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

# Launch the Streamlit Enterprise Workbench
.venv\Scripts\python.exe -m streamlit run src\verity\dashboard\app.py
```

## Dashboard Workflows (Streamlit Workbench)

The dark-themed workbench ([`src/verity/dashboard/app.py`](src/verity/dashboard/app.py), configured via [`.streamlit/config.toml`](.streamlit/config.toml)) provides 8 workspace sections backed directly by VERITY's Python modules:

1. **Overview:** Executive KPI strip (`Total Records`, `Accepted`, `Quarantined (Rejected)`, `Clean Calls`, `Violating Calls`, `Total Findings`, `Eval Errors`), severity distribution chart, most frequently triggered rules chart, and recent SQLite audit activity.
2. **Audit Workbench:** Upload JSON/JSONL batches or load sample files (`data/samples/`), inspect `file_sha256` & raw/lossy evidence, review accepted records, and inspect fail-closed quarantined records. Uploaded files are tracked by `(filename, sha256, size)` signature so filter/tab/verification reruns never re-ingest or wipe active audit results.
3. **Findings Explorer:** Multi-dimensional filters (`Severity`, `Category`, `Rule ID`, `Call ID`), deterministic sorting, full rule/pack versioned explanations, transcript excerpts, structured `evidence_references`, plus validated **Audit JSON** and **Filtered Findings CSV** downloads.
4. **Provenance Inspector:** Compares verbatim `raw_text` vs. `normalized_text`, boundary-derived trust states (`auth_state`, `authorized_actions`, `consent_state`), isolated `untrusted_metadata`, and quarantined privilege claims (`ignored_untrusted_claims`) without presenting uploaded metadata as authenticated evidence.
5. **Audit Integrity:** Inspects persisted `audit_runs`, canonical hash-chained `audit_events`, and historical finding/evidence snapshots, and executes independent `verify_audit_log()` checks with explicit disclosure that local SQLite chaining is tamper-evident rather than privileged-admin immutable.
6. **Evaluation Lab:** Runs read-only confusion-matrix evaluations across `final_test` (`60` procedural cases, `seed=20261206`), `validation` (`52` cases), and `dev` (`52` cases), reporting case-level & pack-applicability-aware rule-instance metrics, excluded ambiguous cases, and manifest SHA-256 provenance (explicitly scoped as synthetic/procedural evaluation, not production proof).
7. **Performance Lab:** Executes opt-in small/medium live benchmarks in system `TEMP` (`verity.benchmark.run_benchmark`), views stored historical `benchmark_report_*.json` artifacts, and highlights honest Phase 4 scalability baselines (`1,000` calls in `4.28s`; `10,000` calls in `38.42s`; `100,000` calls in `353.81s / ~5.9m`, exceeding 3 minutes).
8. **Policy Explorer:** Inspects registered declarative JSON packs (`policies/packs/*.json`) including applicability rules, categories, severities, descriptions, and rule configurations.

## Sample Data & Evaluation Corpora

- **Interactive Samples (`data/samples/`):** `mixed_eval_batch.jsonl` (accepted + fail-closed quarantined edge cases), `phase2_eval_suite.jsonl` (`10` calls → `3` clean, `7` violating, `20` findings, `0` evaluation errors), `valid_conversations.jsonl`.
- **Adversarial & Procedural Corpora (`data/eval/`):** `adversarial_corpus.jsonl` + `manifest.json` (`dev` + `validation`), `final_test_corpus.jsonl` + `final_test_manifest.json` (`60` untouched procedural cases generated reproducibly by `scripts/build_final_test_corpus.py`, `seed=20261206`).

## Deployment Considerations

- **Python & Dependency Compatibility:** [`pyproject.toml`](pyproject.toml) requires **`requires-python = ">=3.14,<3.15"`** and pins core runtime packages (`streamlit==1.68.0`, `orjson==3.13.0`, `pandas==3.1.2`, `plotly==7.2.0`, `pydantic==2.14.4`, `rapidfuzz==3.14.7`, matching [`requirements.txt`](requirements.txt)). Hosted platforms (e.g., Streamlit Community Cloud, Docker, Cloud Run) must target **Python 3.14** explicitly; images defaulting to Python 3.11–3.13 will fail installation unless `requires-python` is intentionally adjusted and re-verified.
- **Ephemeral Filesystems vs. SQLite Storage:** Local `data/verity.db` SQLite WAL storage is **not durable or shared** on ephemeral container hosts or multi-replica deployments—container restarts or horizontal scaling lose or diverge local audit history. For single-node persistence, point `VERITY_DB_PATH` at a dedicated persistent block volume; for multi-instance production deployments, replace local SQLite storage with a centralized ACID database and remote WORM/KMS hash-chain anchoring.
- **Secrets Hygiene:** Do not commit credentials or `.streamlit/secrets.toml` to the repository. Non-secret theme and browser telemetry preferences live in [`.streamlit/config.toml`](.streamlit/config.toml).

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
- **Scale design vs. benchmarking:** Single-pass indexing, O(turns) evaluation, and batched SQLite WAL persistence scale to `282.64 calls/sec` end-to-end on synthetic workloads (`100,000` calls completed in `353.81s` / `~5.9 minutes` with `188.4 MiB` peak RSS and `integrity_verified=True` in [`docs/performance_and_scalability.md`](docs/performance_and_scalability.md)); single-node SQLite serializes concurrent writers rather than scaling horizontally across multiple writer hosts.
