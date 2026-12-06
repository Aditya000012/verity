# VERITY — Submission Summary

- **Problem:** Problem 4 — AI Voice Agent Safety, Compliance & Invariant Verification
- **Candidate:** `[Candidate Full Name]` | **Institution/Roll ID:** `[Institution / Roll Identifier]`
- **Repository:** `https://github.com/Aditya000012/verity`
- **Target Commit:** `[Final Commit SHA; pre-commit base HEAD: 6342c1cbb2c5d1eded9edfb4f15a476f819383ea]`

## 1. Problem Definition
Voice agents handling collections and customer servicing process transcripts, ASR confidence scores, and runtime tool events targeting `100,000` calls/day (`1.1574/s` avg; `11.5741/s` 10x burst). Safe auditing requires blocking client provenance spoofing (`auth=verified`, prompt injection), catching multi-turn stateful and obfuscated violations, handling out-of-order or interrupted arrivals, and maintaining tamper-evident call traceability.

## 2. Solution Approach
VERITY acts as a fail-closed verification service rather than a probabilistic LLM judge. When a caller issues opt-out or prompt injection and the agent continues pitching or contradicts grounded facts, external events pass `VerityIngestionHTTPServer` under `UNVERIFIED_CLIENT` isolation into a durable SQLite WAL `ingress_queue`. `ContinuousAuditWorker` reassembles interleaved frames, runs single-pass deterministic rules and `TrustedGroundingContext` checks with `RuleExecutionError` isolation, and commits findings plus 10-stage `call_trace_lifecycle` records inside a SHA-256 hash chain.

## 3. User Interface Design
VERITY provides a standalone CLI (`verity`, including `--run-sample`, `--serve-http`, `--metrics`, `--trace-call`, `--export-json/csv`), HTTP health/metrics/trace endpoints (`/v1/health`, `/v1/metrics`, `/v1/calls/{call_id}/trace`), and an optional 8-page light-mode Streamlit Enterprise Workbench isolating untrusted client quarantine, normalized provenance inspection, interactive findings filtering, chain verification, evaluation metrics, and benchmark inspection.

## 4. System Architecture and Technical Approach
Modular Python 3.14 packages bundled with self-contained policies and samples (`verity._bundled`):
1. `integrations`: Versioned `verity-voice-event/v1.0` contract, extensible `VoicePlatformAdapter` (`LocalWebhookTelephonyAdapter`), local producer, and stdlib HTTP boundary (`POST /v1/events` write-before-ACK).
2. `ingestion` & `streaming`: Fail-closed validation, `ConversationReconstructor`, and `ContinuousAuditWorker` with bounded queues, retry backoff, dead-lettering, and crash recovery.
3. `normalization`, `policies`, & `detection`: Non-destructive NFKC/homoglyph spans, Pydantic packs (`baseline_safety_v1`, demo `fintech_collections_in_v1`, extended `enterprise_safety_v1`), and single-pass multi-turn invariants.
4. `storage`, `observability`, `evaluation`, & `benchmark`: SQLite WAL (`SCHEMA_VERSION = 4`), `verity-hash-v1` chain, JSON metrics, SHA-256-verified holdout evaluator, and batch/sustained load suites.

## 5. Invariants, Concurrency and Edge Conditions
Strict invariants prevent client headers or payloads from elevating provenance, keep `raw_text` immutable, convert crashed rules into `evaluation_error`, enforce idempotent retries (`200`) vs. conflicting duplicates (`409`), quarantine failed (`conversation_failed`) and incomplete calls, reject queue saturation (`429`), and detect tampered completions or downgraded lifecycle/trace rows (`LIFECYCLE_MISMATCH`, `CALL_TRACE_MISMATCH`). Under SQLite WAL (`busy_timeout=5000`), `BEGIN IMMEDIATE` serialized four concurrent writers across 1,000 calls (`1,828.01/s`, 0 errors). Crashed workers never mark uncommitted calls completed.

## 6. Empirical Benchmarks and Performance Metrics
Windows 11 (`AMD64`, Intel Core i5-1240P, 16 CPUs), Python `3.14.3`:
- **Clean-Environment Sample (`scripts/run_sample.ps1`):** Clean venv install, audit (`10` calls, `20` findings, `VALID` chain), verification, and export in **63.60s** wall-clock (`61.55s` script run; `<3 min`).
- **Batch Engine Ceiling (`batch_size=500`, `seed=42`):** `100,000` calls `228.67/s` (`437.31s`), `218,068` findings, `0` errors, `360.38 MiB` DB, `132.37 MiB` RSS; `10,000` calls `229.50/s` (streaming `213.27/s`).
- **Sustained Live HTTP + Worker (Controlled Finite Window, NOT 24-hour endurance):** `2.04/s` arrival / `2.03/s` drain (`40` calls / `210` events / `19.71s`, `p99=235.97ms`, `395` reads, `0` errors); **`19.63/s` arrival / `19.35/s` drain 10x burst** (`120` calls / `630` events / `6.20s`, `peak_backlog=44`, drained `+0.0897s`, `p99=529.61ms`, `89` reads, `0` errors); `30`-call recovery in `0.1318s` (`0` lost, `0` duplicates, `VALID` chain).
- **Dev vs. Frozen Holdout Evaluation:** Tuned development/procedural splits (`dev`, `validation`, `final_test`, `dev-generalization-v1`) achieved `F1=1.0`. Frozen untuned `holdout-independent-v1` scored `Recall=0.5455` before Stage 3 fixes (with 3 manifest rule-ID aliases) and `F1=1.0` case-level retroactively. Frozen single-shot **`holdout-second-v2`** (`18` cases, SHA-256 verified synthetic corpus — not externally validated production data): case `Precision=1.0, Recall=0.9091, F1=0.9524` (`TP=10, FP=0, TN=5, FN=1`), rule-instance `Precision=1.0, Recall=0.9167, F1=0.9565` (`2` ambiguous, `42` inapplicable excluded), missing `1` subtle coercion case (`h2_pos_subtle_coercion_11`).

## 7. Trade-Off Analysis and Scalability Limits
Deterministic pattern and stateful evaluators sacrifice semantic recall on unmodeled implicit coercion (shown by `1` missed subtle coercion paraphrase on frozen `holdout-second-v2`) for explainability, determinism, and sub-2ms median evaluation. Single-node SQLite WAL provides zero-ops durability with `~197x` batch engine headroom and **`~1.70x` live HTTP headroom over the `11.5741/s` 10x burst target**, but hits single-writer `BEGIN IMMEDIATE` contention and ~`3.6 GB/day` growth at `10x` (`1,000,000/day`). Scale-out requires PostgreSQL, Kafka/SQS, and remote WORM/KMS anchoring.

## 8. AI Assistance Audit Log
Google Antigravity (Gemini coding assistant) assisted architecture review, implementation, and testing. Real defects caught and fixed: (1) per-record SQLite read opens capped streaming at `101/s` (connection reuse raised to `213-220/s`); (2) cross-thread SQLite handles caused `ProgrammingError` in `ContinuousAuditWorker` (fixed via thread-owned lazy handles); (3) duplicate `processed_queue_ids` updates and missing SHA-256 verification before holdout scoring (`holdout_suite.py`, `metrics.py`); (4) Windows `WinError 10053` TCP RST on early HTTP `400`/`411`/`413` responses fixed via RFC 7230 half-close teardown; (5) split `[dashboard]` extra cut clean sample install to `~46-64s`.
