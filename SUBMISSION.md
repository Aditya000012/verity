# VERITY — Submission Summary

- **Candidate:** Aditya Kumar Singh | **Institution:** VIT Bhopal University | **Roll Number:** `23BAI10850`
- **Problem:** Problem 4 — AI Voice Agent Safety & Invariant Verification
- **Repository:** `https://github.com/Aditya000012/verity`
- **Target Commit:** `[Exact target commit SHA will be supplied in submission form]` (branched from `91446807d3ad5de7dcc100f5e3b41a60d972e33a`)
- **Live URL:** Not remotely deployed yet (verified locally and containerized via `Dockerfile`).

## 1. Problem Definition
Autonomous voice agents in collections and customer servicing process high-volume transcripts, ASR confidence scores, and runtime tool events targeting `100,000` calls/day (`1.1574/s` average; `11.5741/s` at `10x` burst). Manual spot-checking misses multi-turn and obfuscated violations. Auditing safely requires blocking spoofed client flags (`auth=verified`, `TRUSTED_SYSTEM`) and prompt injections, catching stateful breaches across out-of-order deliveries, isolating crashed evaluations, and proving audit-log integrity.

## 2. Solution Approach with usecase
VERITY operates as a fail-closed verification pipeline rather than a probabilistic LLM judge. In a collections use case, if a caller says *"Do not contact me again"* or attempts prompt injection, and the agent responds with *"Can you settle the balance of 1500 before 5pm?"* or quotes an ungrounded due date while `claims_trusted_runtime=true` is forged in JSON, external events enter `VerityIngestionHTTPServer` under `UNVERIFIED_CLIENT` quarantine into SQLite WAL `ingress_queue`. `ContinuousAuditWorker` reassembles interleaved frames, runs single-pass contextual and `TrustedGroundingContext` checks with `RuleExecutionError` isolation, and commits evidence-backed findings plus 10-stage `call_trace_lifecycle` records inside a SHA-256 chain.

## 3. User Interface Design wherever applicable
VERITY ships a dual-mode light enterprise Streamlit product experience (`streamlit_app.py`) alongside the `verity` CLI and HTTP API (`/v1/health`, `/v1/metrics`, `/v1/calls/{call_id}/trace`). Visitors land on a 9-section public product overview explaining capabilities, pipeline, benchmarks, and trust boundaries, then enter a 5-group operational workspace (`Command Center`, `Monitoring`, `Trust & Compliance`, `Evaluation`, `Platform`) spanning Overview, Audit Workbench, Findings Explorer, Call Traces, Provenance Inspector, Audit Integrity, Policy Packs, Evaluation Lab, Performance Lab, local Integrations validator, System Health, and immutable Settings.

## 4. System Architecture & Technical Approach
Modular Python 3.14 packages ship with bundled packs/samples (`verity._bundled`):
1. **Boundary (`integrations`, `ingestion`):** Versioned `verity-voice-event/v1.0` schema, `CanonicalVoiceEventAdapter` & `LocalWebhookTelephonyAdapter`, HTTP write-before-ACK (`202`/`200`/`409`), UTF-8/size enforcement, and strict `UNVERIFIED_CLIENT` isolation.
2. **Engine (`normalization`, `policies`, `detection`):** Preserves `raw_text` verbatim while projecting NFKC/homoglyph/spoken-digit spans; executes `baseline_safety_v1`, demo `fintech_collections_in_v1`, and multi-turn `enterprise_safety_v1` over a single-pass `PreparedConversation` timeline.
3. **Resilience & Assurance (`streaming`, `storage`, `observability`, `evaluation`, `benchmark`):** Lease-fenced `ContinuousAuditWorker`, SQLite WAL `SCHEMA_VERSION=4`, `verity-hash-v1` chain, JSON operational metrics, SHA-256-verified holdouts, and batch/burst runners.

## 5. Invariants, Concurrency & Edge Conditions
Invariants forbid untrusted headers/JSON fields from elevating auth/consent/actions, keep `raw_text` immutable, classify failing rules as `evaluation_error` (never `clean`), enforce idempotent replays (`200`) vs. conflicting duplicates (`409`), quarantine failed/incomplete streams cleanly, enforce HTTP early-rejection teardown (RFC 7230 half-close) and queue backpressure (`429`), and detect tampered completions or downgraded lifecycle/trace rows (`LIFECYCLE_MISMATCH`, `CALL_TRACE_MISMATCH`). SQLite WAL `BEGIN IMMEDIATE` serialized four concurrent writers across `1,000` calls (`1,828.01/s`, `0` errors), and pre-commit worker crashes leave zero completed calls.

## 6. Empirical Benchmarks & Performance Metrics
Windows 11 (`AMD64`, Core i5-1240P, 16 CPUs), Python `3.14.3`:
- **Clean-Environment Sample (`scripts/run_sample.ps1`):** Isolated venv install, audit (`10` calls, `20` findings, `VALID` chain), and verification in `61.55s` script time (`63.60s` wall-clock; `<3 min`).
- **Batch Engine (`batch_size=500`, `seed=42`):** `100,000` synthetic calls `228.67/s` (`437.31s`), `218,068` findings, `0` errors, `360.38 MiB` DB, `132.37 MiB` RSS; `10,000` calls `229.50/s` (streaming `213.27/s`).
- **Sustained Live HTTP + Worker (Controlled Finite Window, NOT 24-hour soak):** `2.04/s` arrival / `2.03/s` drain (`40` calls / `19.71s`, `p99=235.97ms`, `395` reads, `0` errors); `19.63/s` arrival / `19.35/s` drain burst (`120` calls / `6.20s`, `peak_backlog=44`, drained `+0.0897s`, `p99=529.61ms`); `30`-call crash recovery in `0.1318s` (`0` lost/duplicated).
- **Evaluation:** Dev/validation/procedural splits (`F1=1.0`); single-shot frozen **`holdout-second-v2`** (synthetic corpus, SHA-256 verified, not external real-world audio): case `Precision=1.0, Recall=0.9091, F1=0.9524` (`10/11` pos, `0` FP), rule-instance `Precision=1.0, Recall=0.9167, F1=0.9565` (`2` ambiguous, `42` inapplicable excluded), missing `h2_pos_subtle_coercion_11`.

## 7. Trade-Off Analysis & Scalability Limits
Deterministic evaluators trade recall on unmodeled subtle coercion metaphors (`h2_pos_subtle_coercion_11`) for auditability, zero drift, and sub-2ms median evaluation. Single-node SQLite WAL provides `~197x` batch headroom and `~1.70x` live HTTP burst headroom over the `11.5741/s` 10x burst target, but hits single-writer `BEGIN IMMEDIATE` serialization, ~`3.6 GB/day` growth at `1M/day`, and local-admin tamper exposure. Scale-out requires PostgreSQL, Kafka/SQS, external WORM/KMS anchoring, and live CPaaS webhooks.

## 8. AI Assistance Audit Log
Google Antigravity (Gemini coding assistant) assisted architecture, implementation, UI refinement, and testing. Flawed AI assumptions diagnosed and fixed: (1) per-record SQLite read opens capped streaming throughput at `101/s` (reused read connections raised throughput to `213-220/s`); (2) cross-thread SQLite read handles inside `ContinuousAuditWorker` caused `ProgrammingError` (fixed via thread-owned lazy connections); (3) duplicate `processed_queue_ids` appends in `worker.py` and omitted manifest SHA-256 checks in `holdout_suite.py`; (4) Windows `WinError 10053` TCP RST on early HTTP rejections fixed via RFC 7230 half-close drain.
