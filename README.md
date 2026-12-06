# VERITY — AI Voice Agent Safety, Compliance & Invariant Verification

VERITY is a deterministic, domain-independent assurance platform that continuously ingests autonomous voice-agent events over batch or HTTP/streaming boundaries, enforces fail-closed provenance isolation, evaluates safety and policy invariants, persists end-to-end per-call traceability and hash-chained audit trails in SQLite WAL (`SCHEMA_VERSION = 4`), and exposes live operational metrics.

---

## Problem Definition

Regulated voice agents (collections, financial servicing, support, healthcare) depend on transcripts, ASR confidence scores, and runtime tool events. Safe auditing requires solving three problems:

1. **Untrusted-client spoofing:** Spoofed payload flags (`auth_state=verified`, `SIGNED_RUNTIME`, HTTP headers) or prompt injections must never suppress policy rules.
2. **Continuous stateful & obfuscated failures:** Real calls arrive incrementally, sometimes out of order, interrupted, or retried, spanning opt-out continuations, consent reversals, missed escalations, contradicted fees, and homoglyph/spoken-digit PII.
3. **Resilient traceability & tamper evidence:** Crashed workers, queue saturation, or silent rule exceptions must never leave partial audits appearing clean.

---

## Product Capabilities & Architecture

```text
  [Voice Platform / Webhook / SimulatedProducer]
           │  verity-voice-event/v1.0 + VoicePlatformAdapter
           ▼
  [VerityIngestionHTTPServer (:8080) / VoiceIngestionGateway]
           │  UNVERIFIED_CLIENT isolation, persist-before-ACK (SQLite WAL ingress_queue)
           ▼
  [ContinuousAuditWorker] ◀──▶ [ConversationReconstructor]
           │  Bounded chunks, out-of-order assembly, safe retries, failure quarantine
           ▼
  [Normalization + Policies + Detection]
           │  raw_text immutable + NFKC/homoglyph spans, single-pass PreparedConversation,
           │  baseline/fintech/extended packs, TrustedGroundingContext, RuleExecutionError
           ▼
  [AuditRepository (SQLite WAL SCHEMA_VERSION=4, BEGIN IMMEDIATE)]
           │  ingestion_batches, audit_runs, findings, evidence_references,
           │  audit_lifecycle_runs, call_trace_lifecycle, worker_state, audit_events (SHA-256)
           ▼
  [CLI (--metrics, --trace-call, --run-sample, exports) & Optional Streamlit Workbench]
```

---

## Provider-Neutral Integration Contract & HTTP Boundary

- **Contract (`verity-voice-event/v1.0` in `verity.integrations.contracts`):** Versioned Pydantic schema validating `event_kind` (`conversation_started`, `transcript_turn`, `structured_event`, `conversation_completed`, `conversation_failed`, `conversation_record`), caller/agent role mapping, timestamps, sequence numbers, metadata, and call failure codes/reasons.
- **Adapter Interface (`VoicePlatformAdapter`):** Extensible translation contract with built-in `CanonicalVoiceEventAdapter` and `LocalWebhookTelephonyAdapter` (`call.started`, `call.utterance`, `call.tool_event`, `call.failed`, `call.ended`) plus local `SimulatedVoiceProducer`.
- **Provenance Boundary:** External HTTP headers (`X-Verity-Trust-Tier`) and JSON provenance claims cannot elevate `EffectiveProvenance` unless an authenticated cryptographic runtime channel (`TrustedEventIngestionInterface`) is enabled; by default all uploads/webhooks enter strictly as `UNVERIFIED_CLIENT`.
- **HTTP Endpoints (`VerityIngestionHTTPServer` via stdlib `ThreadingHTTPServer`):**
  - `POST /v1/events?adapter=canonical|webhook` — enforces size (`413`), syntax (`400`), contract schema (`422`), queue backpressure (`429`), conflicting duplicate retries (`409`), idempotent duplicate retries (`200`), and durable write-before-ACK acceptance (`202`).
  - `GET /v1/health`, `GET /v1/metrics`, `GET /v1/calls/{call_id}/trace`.
- **Note on External Integrations:** Only local/simulated producers and adapters are implemented and tested; no live third-party telephony/CPaaS cloud webhook or KMS attestation provider is connected.

---

## Continuous Auditing Service & Call-to-Audit Traceability

- **Durable Queue & Worker (`ContinuousAuditWorker`):** Drains `ingress_queue` via atomic SQLite leases (`claim_ingress_batch`), reconstructs calls across interleaved events, evaluates policies, and commits queue ACKs, checkpoints, batch audits, and hash-chain events in one transaction.
- **Explicit Lifecycle:** Supports `start()`, `process_once()`, `drain()`, `stop(graceful=..., incomplete_policy=...)`, and `recover()`. Transient failures move items to `retry_wait` with backoff or `dead_letter` without marking calls completed; crashed leases expire and recover without duplicate terminal audits.
- **10-Stage Call Traceability (`call_trace_lifecycle`):** Every accepted call records timestamped progress through `received`, `provenance_validated`, `event_persisted`, `reconstructing`, `applicability_resolved`, `evaluating`, `findings_generated`, `persisted`, terminal state (`completed`, `completed_with_errors`, `rejected`, `failed`), and `recovered`, queryable via `verity --trace-call <call_id>` or `GET /v1/calls/{call_id}/trace`.

---

## Audit Persistence, Integrity & Reporting

- **SQLite WAL `SCHEMA_VERSION = 4`:** Adds `ingress_queue`, `call_trace_lifecycle`, and `worker_state` alongside `ingestion_batches`, `audit_runs`, `conversation_audit_results`, `findings`, `evidence_references`, `stream_checkpoints`, `audit_lifecycle_runs`, and `audit_events`.
- **Tamper-Evident Verification (`verity-hash-v1`):** SHA-256 chain + append-only triggers + symmetric cross-table verification catching `LIFECYCLE_MISMATCH` and `CALL_TRACE_MISMATCH` downgrades (`verify-log` exit code `3`).
- **Observability (`verity.observability`):** Derives `accepted_calls`, `rejected_calls`, `completed_calls`, `processing_failures`, `pending_backlog`, `retry_counts`, `duplicate_events`, `conflicting_duplicates`, `incomplete_calls`, `evaluation_throughput_cps`, p50/p95/p99 end-to-end call latencies, `worker_status`, `last_successful_checkpoint`, and `audit_integrity_status` strictly from SQLite tables (`verity --metrics` / `GET /v1/metrics`).
- **Reporting:** `build_audit_report()`, `export_audit_report_json()`, and `export_findings_csv()` export persisted audit records (`--show-audit <id> --export-json <file> --export-csv <file>`).

---

## Performance Benchmarks, 100k Capacity & 10x Burst Validation

Measured on **Windows 11 (`AMD64`, 12th Gen Intel Core i5-1240P, 16 logical CPUs, Python `3.14.3`)**:

### A. Engine Processing Capacity (`seed=42`, `batch_size=500`)
| Workload | Batch E2E | Ingestion | Evaluation | Persistence | Verification | Streaming E2E | DB Size | Peak RSS |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **1,000 calls** | `214.03/s` (`4.67s`) | `531.99/s` | `616.54/s` | `1,824.36/s` | `1,606.40/s` | `219.92/s` (`4.55s`) | `3.97 MiB` | `102.38 MiB` |
| **10,000 calls** | `229.50/s` (`43.57s`) | `565.91/s` | `665.49/s` | `1,750.25/s` | `1,936.92/s` | `213.27/s` (`46.89s`) | `36.59 MiB` | `106.49 MiB` |
| **100,000 calls** | **`228.67/s` (`437.31s`)** | `546.26/s` | `667.67/s` | `1,741.91/s` | `2,124.84/s` | *n/a* | `360.38 MiB` | `132.37 MiB` |

### B. Live Continuous HTTP + Worker Controlled Sustained, 10x Burst & Recovery (`verity --benchmark-sustained --sustained-calls 40 --burst-calls 120 --recovery-calls 30 --json`)
Target daily volume = **100,000 calls/day** (`1.1574 calls/sec` avg, `11.5741 calls/sec` at `10x` burst):
- **Controlled Sustained Window (`40` calls, `210` HTTP events @ `2.0 calls/s` across `19.71s`, including duplicates/conflicts/delayed/incomplete/failed traffic):** Achieved **`2.04/s`** arrival, **`2.03/s`** drain, `peak_pending_backlog=5`, `final_pending_backlog=0` (`153` queue-depth samples), e2e latency `p50=147.82ms`, `p95=212.62ms`, `p99=235.97ms`, `395` concurrent reads (`0` errors), DB growth `+700,416` bytes, RSS peak `51.05 MB`, `integrity_verified=true`.
- **10x Burst Window (`120` calls, `630` HTTP events @ `20.0 calls/s` across `6.20s`):** Achieved **`19.63/s`** arrival, **`19.35/s`** drain, `peak_pending_backlog=44`, drained cleanly in **`0.0897s`** additional time (`final_pending_backlog=0`, `45` timeline samples), e2e latency `p50=226.30ms`, `p95=443.35ms`, `p99=529.61ms`, `89` concurrent reads (`0` errors), DB growth `+1.77 MB`, RSS peak `54.38 MB`, `integrity_verified=true`.
- **Worker Crash Recovery (`30` queued calls, injected pre-commit crash):** Zero false completions during failure; restarted worker drained all `30` calls in **`0.1318s`** with `0` lost calls, `0` duplicate audits, and `VALID` chain. *(Note: this measures a controlled finite window and recovery stress test, not a 24-hour production endurance soak.)*

Reproduce both suites locally:
```powershell
verity --benchmark --size 100000 --batch-size 500 --seed 42 --with-concurrency --json
verity --benchmark-sustained --sustained-calls 40 --burst-calls 120 --recovery-calls 30 --batch-size 100 --seed 20261206 --json
```

---

## Independent Holdout & Adversarial Evaluation

VERITY enforces SHA-256 manifest verification before holdout scoring (`load_adversarial_corpus` / `evaluate_independent_holdout`) and separates development corpora from frozen holdouts (`data/eval/`):
- **Core Splits (baseline + fintech packs):** `dev` (`52`, `F1=1.0`, `5` ambiguous excluded), `validation` (`52`, `F1=1.0`, `5` ambiguous excluded), `final_test` (`60`, `F1=1.0`, `6` ambiguous excluded).
- **Stage 3 Generalization Dev Corpus (`dev-generalization-v1`, `13` cases):** `TP=7, FP=0, TN=6, FN=0` (`F1=1.0`, non-Latin Russian prose verified unaltered).
- **Initial Frozen Holdout (`holdout-independent-v1`, `18` cases):** Pre-remediation baseline achieved `TP=6, FP=0, TN=5, FN=5` (`Recall=0.5455`, `F1=0.7059`, `2` ambiguous excluded). Post-Stage-3 normalization/detection fixes reach case-level `TP=11, FP=0, TN=5, FN=0` (`Recall=1.0, F1=1.0`); its frozen manifest also carried `3` alias rule IDs (`BASE-INV-001`, `FIN-COERCE-001`, `FIN-COMMIT-001`) now explicitly reported in `unknown_expected_rule_ids`.
- **Second Frozen Independent Holdout (`holdout-second-v2`, `18` cases, SHA-256 `3d21c64b...`, evaluated single-shot after rule freeze with `strict_rule_ids=True`):**
  - Case-level: `TP=10, FP=0, TN=5, FN=1` (**Precision `1.0`, Recall `0.9091`, F1 `0.9524`**, `FPR=0.0`, `2` ambiguous excluded).
  - Rule-instance: `TP=11, FP=0, TN=266, FN=1` (**Precision `1.0`, Recall `0.9167`, F1 `0.9565`**, `42` inapplicable cells excluded).
  - *Honest generalization note:* Zero false positives occurred across negative controls, while `1` novel implicit coercion metaphor (`h2_pos_subtle_coercion_11`) missed, marking the natural recall boundary of deterministic pattern guards.

---

## Installation & One-Command Verification

Requires **Python 3.14.x** (`>=3.14,<3.15`). Policy packs, sample batches, evaluation corpora, and assets ship inside `verity._bundled`.

```powershell
# Lean core + CLI (fast standalone wheel install)
pip install .
# With light-mode Streamlit Enterprise Workbench
pip install ".[dashboard]"
# Editable dev install (core + dashboard + build + pytest)
pip install -e ".[all]"
```

**Mandatory <3-minute clean build, install, sample run, and verification (`61.55s` script run / `63.60s` wall-clock):**
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_sample.ps1
```

---

## CLI Usage, Enterprise Workbench & Container Deployment

```powershell
# CLI workflows
verity --run-sample
verity --serve-http --host 127.0.0.1 --port 8080
verity --metrics [--json]
verity --trace-call <call_id> [--json]
verity --audit data\samples\phase2_eval_suite.jsonl --verify
verity --stream events.jsonl --stream-batch-size 100 --resume --verify
verity --history [--limit 20] --json
verity --show-audit <audit_id> --export-json report.json --export-csv findings.csv
verity --verify-log [--db PATH]

# Streamlit Enterprise Workbench (requires ".[dashboard]")
streamlit run streamlit_app.py

# Container deployment (Python 3.14 + writable /data volume)
docker build -t verity-workbench .
docker run -p 8501:8501 -v verity_data:/data -e VERITY_DB_PATH=/data/verity.db verity-workbench
```

Runtime environment overrides: `VERITY_DB_PATH` (defaults to `data/verity.db` in checkout or `~/.verity/verity.db` in wheel installs) and `VERITY_POLICY_DIR`.

---

## Operational Limitations & Scaling Path

- **Deterministic pattern/state detection:** Unmodeled novel semantic metaphors can still yield FNs (`0.9091` case recall on frozen single-shot `holdout-second-v2`, a frozen synthetic evaluation corpus rather than externally validated production data); rules return binary verdicts rather than calibrated probabilities.
- **No external runtime cryptographic trust or telephony webhook SaaS connected:** Inbound callers remain `UNVERIFIED_CLIENT`.
- **Single-node SQLite WAL boundary:** Single-host `BEGIN IMMEDIATE` writer lock and local `verity-hash-v1` storage suffice for `100,000 calls/day` with `~197x` batch-engine headroom (`228.67/s` vs `1.1574/s` avg) and **`~1.70x` live HTTP burst headroom** (`19.63/s` vs `11.5741/s` `10x` burst target) across controlled finite windows, not 24-hour endurance tests. Local `verity-hash-v1` is not immune to privileged filesystem tampering, and `10x` sustained daily volume (`1,000,000 calls/day`) or multi-host HA requires migrating to PostgreSQL, Kafka/SQS, and remote WORM/KMS anchoring.
