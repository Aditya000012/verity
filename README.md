# VERITY — Voice Agent Safety, Compliance & Invariant Verification Platform

**VERITY** continuously evaluates autonomous voice-agent conversations against safety policies and operational invariants, reconstructs end-to-end call lifecycles, and produces evidence-linked findings inside a tamper-evident audit log. Built on a fail-closed Python/SQLite WAL verification core targeting `100,000` daily calls (`1.1574 calls/sec` average; `11.5741 calls/sec` at `10x` burst), VERITY pairs an independent developer landing showcase with a 12-module operational workbench.

- **Live Application:** https://verityvoiceaudit.streamlit.app/
- **GitHub Repository:** https://github.com/Aditya000012/verity
- **Container Entrypoint:** [Dockerfile](Dockerfile) (`streamlit_app.py` on port `8501`)

---

## Problem Statement

Autonomous voice agents operating across collections, financial servicing, and customer support rely on live ASR transcripts, speech-confidence scores, and runtime tool events. Post-hoc random transcript sampling is insufficient at high call volumes and leaves critical blind spots:

1. **Untrusted-Client & Prompt-Injection Spoofing:** Callers or compromised clients can inject instruction overrides or forge `auth_state=verified` / `TRUSTED_SYSTEM` metadata to suppress controls.
2. **Multi-Turn & Obfuscated Violations:** Policy breaches frequently span multiple turns (ignored opt-outs, revoked consent, missing supervisor escalations), disguised credentials (Cyrillic homoglyphs, spoken digits), or contradicted account amounts.
3. **Resilience & Tamper-Evident Accountability:** Crashed workers, out-of-order deliveries, duplicate retries, and silent rule exceptions must never produce falsely clean audits or unverifiable logs.

---

## Product Overview & Key Capabilities

VERITY delivers two cohesive surfaces over one deterministic verification core:
- **Dual-Mode Product Experience (`Streamlit`):** Opens directly on the VERITY developer product landing page (featuring a live-style workspace preview and a 6-surface interactive showcase) and transitions via **Explore Platform** into a 5-group operational workspace (`Command Center`, `Monitoring`, `Trust & Compliance`, `Evaluation`, `Platform`).
- **Continuous Ingestion & HTTP Boundary:** Accepts `verity-voice-event/v1.0` canonical and webhook payloads (`POST /v1/events`), persisting durably into SQLite WAL `ingress_queue` before acknowledgment (`202` accepted, `200` idempotent replay, `409` conflict, `429` backpressure).
- **Quarantined Provenance & Non-Destructive Normalization:** Enforces `UNVERIFIED_CLIENT` isolation on external inputs, keeps `raw_text` verbatim, and maps NFKC/zero-width/homoglyph/spoken-digit projections safely to raw evidence spans.
- **Deterministic Contextual & Invariant Engine:** Evaluates baseline safety invariants (`INV-PROV-001`, `INV-AUTH-001`, `INV-AUTHZ-001`, `INV-CONSENT-001`, `INV-INT-001`), financial demo rules (`fintech_collections_in_v1`), and multi-turn contextual packs (`enterprise_safety_v1`) with `RuleExecutionError` isolation.
- **10-Stage Call Traceability & Tamper-Evident Chain:** Tracks every call chronologically across `call_trace_lifecycle` inside an append-only SHA-256 `verity-hash-v1` chain with trigger guards and cross-table commitment verification.
- **Evaluation, Benchmarks & Reporting:** Bundles SHA-256-verified confusion matrices (strictly separating dev splits from frozen holdouts and ambiguous/inapplicable cells), 100k batch and controlled live burst benchmarks, CLI inspection, and CSV/JSON exports.

*Visual Preview:* Open [verityvoiceaudit.streamlit.app](https://verityvoiceaudit.streamlit.app/) or run `streamlit run streamlit_app.py` locally to explore both the interactive Product Landing Page and the 12-module Enterprise Workbench.

---

## Architecture & Data Flow

```mermaid
flowchart LR
    VP["Voice Platform / Webhook / SimulatedProducer"] -->|verity-voice-event/v1.0| HTTP["VerityIngestionHTTPServer & Adapters"]
    HTTP -->|UNVERIFIED_CLIENT + write-before-ACK| IQ["SQLite WAL ingress_queue"]
    IQ -->|Atomic leases| WK["ContinuousAuditWorker & ConversationReconstructor"]
    WK -->|Immutable raw_text + spans| NORM["Normalization & Projection"]
    NORM -->|PreparedConversation + TrustedGrounding| ENG["Policy Packs & Deterministic Evaluators"]
    ENG -->|Findings + Rule Errors| DB["SQLite WAL Ledger & call_trace_lifecycle"]
    DB -->|SHA-256 verity-hash-v1| VER["verify_audit_log() & Metrics"]
    DB -->|Read-only queries| UI["Streamlit Workbench & CLI"]
```

**End-to-End Processing Pipeline:**
`Voice Events` → `Ingestion & Provenance Quarantine` → `Out-of-Order Reconstruction` → `Non-Destructive Normalization` → `Applicability & Policy Evaluation` → `Evidence-Linked Findings` → `Transactional Audit & Trace Persistence` → `SHA-256 Chain Verification`.

### Module-by-Module Inventory (`src/verity/`)

| Package / Module | Responsibility |
| --- | --- |
| `integrations/` | Versioned `verity-voice-event/v1.0` contracts, `CanonicalVoiceEventAdapter`, `LocalWebhookTelephonyAdapter`, `VoiceIngestionGateway`, local `SimulatedVoiceProducer`, and stdlib `VerityIngestionHTTPServer`. |
| `ingestion/` | Fail-closed JSON/JSONL parsing, UTF-8/size/turn/timestamp validation, untrusted metadata isolation, `TrustedEventIngestionInterface` boundary (`DEFAULT_TRUSTED_BOUNDARY`), and immutable raw `RecordEvidence`. |
| `normalization/` | Non-destructive `normalize_conversation()` keeping `raw_text` untouched while building span-mapped NFKC, zero-width stripping, mixed/confusable Cyrillic-Greek homoglyph folding, and spoken-digit projections. |
| `policies/` | Pydantic `PolicyPack`/`PolicyRule` schemas, dependency (`depends_on_packs`) and jurisdiction/domain/effective-date applicability checks, plus cross-pack rule ID validation (`PolicyRegistry`). |
| `detection/` | Single-pass `PreparedConversation` timeline builder, invariant checks (`invariants.py`), credential/coercion/waiver/sequence evaluators (`rules.py`), opt-out/escalation/grounding/ASR/injection checks (`advanced_rules.py`), Luhn & clause helpers (`helpers.py`), and crash-isolating `audit_batch()`. |
| `streaming/` | Memory-bounded chunked JSONL reader (`reader.py`), `ConversationReconstructor` (reordering, deduplication, incomplete-call policies), `StreamProcessor`, and continuous lease-fenced `ContinuousAuditWorker` (`worker.py`). |
| `storage/` | SQLite WAL engine (`SCHEMA_VERSION = 4`), `AuditRepository`, explicit audit lifecycle (`lifecycle.py`), SHA-256 canonical chaining (`audit_log.py`), cross-table integrity verifier (`verification.py`), and JSON/CSV exporters (`reporting.py`). |
| `observability/` | Structured JSON logging (`verity.operations`, `verity.http`, `verity.worker`, zero raw transcript emission) and live SQLite operational snapshots (`collect_operational_metrics()`). |
| `evaluation/` | Confusion-matrix engine (`metrics.py`) with SHA-256 manifest enforcement, `unknown_expected_rule_ids` accounting, Phase 3 procedural suite, and frozen synthetic holdout harness (`holdout_suite.py`). |
| `benchmark/` | Deterministic conversation workload generator, 5-stage microbenchmark & 4-writer WAL concurrency suite (`runner.py`), and live HTTP/worker sustained + 10x burst + crash-recovery runner (`sustained.py`). |
| `dashboard/` | Public Landing Page + 12-module Enterprise Workbench built with native Streamlit components, Plotly charts, cached split evaluator, and pure presenters (`presenters.py`, `components.py`, `services.py`). |
| `cli.py`, `config.py`, `resources.py` | Standalone CLI (`verity`), env-overridable `Settings`, and dual checkout / wheel resource resolution (`_bundled/`). |

**Technology Stack:** Python `3.14` (`>=3.14,<3.15`), Pydantic `2.14.4`, `orjson` `3.13.0`, RapidFuzz `3.14.7`, SQLite WAL (`sqlite3`), Streamlit `1.68.0`, Plotly `7.2.0`, pandas `3.1.2`, pytest `9.2.0`.

---

## Repository Structure

```text
Verity/
├── .streamlit/config.toml            # Light enterprise theme, fonts, semantic & dataframe colors
├── policies/
│   ├── packs/                        # baseline_safety_v1.json, fintech_collections_in_v1.json (unchanged)
│   └── extended_packs/               # enterprise_safety_v1.json (multi-turn & contextual rules)
├── data/
│   ├── samples/                      # phase2_eval_suite.jsonl, mixed_eval_batch.jsonl, valid_conversations.jsonl
│   └── eval/                         # adversarial, final_test, dev_generalization & frozen holdout corpora + manifests
├── docs/                             # adversarial_evaluation.md, performance_and_scalability.md
├── scripts/
│   ├── run_sample.ps1                # <3m clean venv build, install, sample audit, verify & export
│   └── build_final_test_corpus.py    # Deterministic procedural final_test generator (seed=20261206)
├── src/verity/                       # Core Python packages + dashboard/ + mirrored _bundled/ wheel assets
├── streamlit_app.py                  # Root Streamlit Cloud / PaaS / Docker entrypoint
├── Dockerfile & .dockerignore        # Python 3.14-slim container build exposing Enterprise Workbench (:8501)
├── pyproject.toml & requirements.txt # Packaging metadata and pinned environment dependencies
├── SUBMISSION.md                     # Structured 8-section technical summary (<=800 words)
└── tests/                            # Full automated regression test suite
```

---

## Installation & Quickstart

### Prerequisites
- **Python `3.14.x`** (`requires-python = ">=3.14,<3.15"`)

### Windows PowerShell Setup
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Editable install with core CLI + Streamlit dashboard + pytest/build tools:
pip install -e ".[all]"

# Or lean CLI/backend only (fast standalone wheel):
pip install .

# Or CLI + Streamlit Enterprise Workbench only:
pip install ".[dashboard]"
```

### Linux / macOS / General Python Setup
```bash
python3.14 -m venv .venv
source .venv/bin/activate
pip install -e ".[all]"
```

### Clean-Environment Sample Execution (<3 Minutes)
Verified end-to-end in an isolated Python 3.14 temporary virtual environment (`39.29s` latest run; `61.55s` initial cold run):
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\run_sample.ps1
```

---

## Running VERITY (CLI & Product UI)

### Interactive Product UI (Landing Page + Enterprise Workbench)
```powershell
streamlit run streamlit_app.py
```
1. Opens the **VERITY Public Product Landing Page** featuring a workspace snapshot preview, an interactive 6-view Product Showcase, threat-model contrast, 4-phase verification flow, capabilities matrix, controlled benchmark telemetry, and operational boundaries.
2. Click **"Explore Platform"** (or open `?view=workspace`) to enter the grouped operational workspace (`Command Center`, `Monitoring`, `Trust & Compliance`, `Evaluation`, `Platform`), load sample or custom JSONL batches, inspect quarantined records, verify SHA-256 hash chains, inspect 10-stage `call_trace_lifecycle` entries, test adapter payloads locally, or inspect evaluation matrices.

### CLI Examples
```powershell
# Bundled sample audit + isolated temp DB + independent integrity verification
verity --run-sample [--json]

# Continuous HTTP ingestion server + background worker
verity --serve-http --host 127.0.0.1 --port 8080

# Live operational metrics and 10-stage call trace from persisted SQLite tables
verity --metrics [--json]
verity --trace-call <call_id> [--json]

# Batch audit / chunked streaming audit with resume checkpointing
verity --audit data\samples\phase2_eval_suite.jsonl --verify --export-json report.json --export-csv findings.csv
verity --stream events.jsonl --stream-batch-size 100 --resume --verify

# Historical audit inspection & independent tamper-evident verification
verity --history --limit 20 --json
verity --show-audit <audit_id> --export-json report.json
verity --verify-log [--db path\to\verity.db]

# Benchmarks
verity --benchmark --size 10000 --batch-size 500 --seed 42 --with-concurrency --json
verity --benchmark-sustained --sustained-calls 40 --burst-calls 120 --recovery-calls 30 --json
```

---

## Integration Contract & HTTP API Documentation

Every incoming payload is translated into `VoiceEventContract` (`contract_version = "verity-voice-event/v1.0"`), assigned unconditional `UNVERIFIED_CLIENT` effective provenance, validated for size/schema bounds, and durably written to SQLite `ingress_queue` prior to HTTP acknowledgment.

| Endpoint | Behavior & Response Codes |
| --- | --- |
| `POST /v1/events?adapter=canonical\|webhook` | Accepts single or incremental voice event JSON (`canonical` or `webhook`). Returns `202` (`accepted_new`), `200` (`duplicate_idempotent`), `409` (`conflicting_duplicate`), `422` (contract validation error), `400` (malformed JSON / UTF-8 / incomplete body / bad `Content-Length`), `411` (`Transfer-Encoding` rejected), `413` (exceeds `max_event_bytes`), `429` (queue backpressure), or `503` (storage error). |
| `GET /v1/health` | Returns `200` JSON with `status`, `service`, `version`, `schema_version`, and UTC timestamp. |
| `GET /v1/metrics` | Returns live `OperationalMetricsSnapshot` computed strictly from SQLite tables + `verify_audit_log()`. |
| `GET /v1/calls/{call_id}/trace` | Returns persisted 10-stage `CallTraceRecord` (`200`), `404` if unknown, or `400` on invalid `call_id`. |

---

## Evaluation Methodology & Results

**Methodology:** VERITY separates tuned development corpora from frozen holdouts, verifies `provenance.corpus_sha256` inside `load_adversarial_corpus` / `evaluate_independent_holdout` before scoring (failing closed on tamper), excludes `ambiguous=True` boundary cases from primary `TP/FP/TN/FN` so uncertainty never inflates True Negatives, excludes inapplicable pack cells, and tracks unrecognized expected rules via `unknown_expected_rule_ids` / `strict_rule_ids=True`.

| Corpus / Split | Policy Scope | Cases (`Pos / Neg / Amb`) | Case Metrics (`P / R / F1`) | Rule-Instance Metrics | Notes & Honest Disclosures |
| --- | --- | --- | --- | --- | --- |
| `dev` & `validation` | `baseline` + `fintech` | `52` each (`33 / 14 / 5`) | `1.0 / 1.0 / 1.0` | `F1=1.0` | Diagnostic & mirrored structure splits. |
| `final_test` (`seed=20261206`) | `baseline` + `fintech` | `60` (`38 / 16 / 6`) | `1.0 / 1.0 / 1.0` | `TP=94, FP=0, TN=512, FN=0` | `42` inapplicable cells excluded. |
| `dev-generalization-v1` | All 3 packs | `13` (`7 / 6 / 0`) | `1.0 / 1.0 / 1.0` | `TP=7, FP=0, TN=6, FN=0` | Pre-fix `Recall=0.1429` (`1/7`); verifies Russian non-Latin preservation. |
| `holdout-independent-v1` | All 3 packs | `18` (`11 / 5 / 2`) | Pre-fix `0.7059` -> Post-fix `1.0` | Post-fix `TP=8, FP=3, TN=267, FN=3` | Manifest had `3` alias rule IDs (`BASE-INV-001`, `FIN-COERCE-001`, `FIN-COMMIT-001`); corpus frozen. |
| **`holdout-second-v2` (Frozen Single-Shot)** | All 3 packs | `18` (`11 / 5 / 2`) | **`1.0 / 0.9091 / 0.9524`** | **`1.0 / 0.9167 / 0.9565`** (`TP=11, FP=0, TN=266, FN=1`) | Verified SHA-256 `3d21c64b...`, `strict_rule_ids=True`. Synthetic frozen corpus (NOT live external data); missed `h2_pos_subtle_coercion_11`. |

---

## Benchmark Methodology & Verified Results

Measured on **Windows 11 (`AMD64`), 12th Gen Intel Core i5-1240P (16 logical CPUs), Python `3.14.3`**:

### A. Batch Engine Ceiling vs. Streaming (`seed=42`, `batch_size=500`)
- **`100,000` Conversations (Synthetic):** **`228.67 calls/s`** end-to-end (`437.31s`), ingestion `546.26/s`, evaluation `667.67/s`, persistence `1,741.91/s`, verification `2,124.84/s`, `218,068` findings, `0` eval errors, `360.38 MiB` DB, `132.37 MiB` peak RSS (`~197x` above the `1.1574/s` 100k/day average rate).
- **`10,000` Conversations:** Batch `229.50/s` (`43.57s`) | Chunked JSONL streaming `213.27/s` (`46.89s`).
- **Concurrency (`1,000` calls, `4` SQLite WAL writers):** `1,828.01 calls/s` (`0` lock/storage errors via `BEGIN IMMEDIATE`).

### B. Live HTTP + Worker Controlled Window (`verity --benchmark-sustained`)
> Note: Finite controlled load-window experiments testing queue mechanics, duplicates, conflicts, delayed events, incomplete calls, and crash recovery — **not** 24-hour endurance soaks.

- **Sustained Window (`40` calls / `210` HTTP events @ `2.0/s` target across `19.71s`):** `2.04/s` arrival, `2.03/s` drain, `peak_pending_backlog=5`, `final_pending_backlog=0`, `p50=147.82ms`, `p99=235.97ms`, `395` concurrent reads (`0` errors), DB `+700,416 B` (`929,792 B`), `integrity_verified=true`.
- **10x Burst Window (`120` calls / `630` HTTP events @ `20.0/s` target across `6.20s`):** **`19.63/s` arrival** (**`~1.70x`** above the `11.5741/s` 10x burst target), **`19.35/s` drain**, `peak_pending_backlog=44`, drained completely in `+0.0897s`, `p50=226.30ms`, `p99=529.61ms`, `89` concurrent reads (`0` errors), DB `+1.77 MiB`, `integrity_verified=true`.
- **Crash & Recovery Stress (`30` queued calls, injected pre-commit worker crash):** `0` false completions mid-crash; recovered `30/30` in **`0.1318s`** (`0` lost calls, `0` duplicate audits, `VALID` hash chain).

---

## Configuration, Environment Variables & Deployment

| Variable | Purpose & Default |
| --- | --- |
| `VERITY_DB_PATH` | SQLite WAL file location (`data/verity.db` in checkout; `~/.verity/verity.db` in wheel installs; `/data/verity.db` in Docker). |
| `VERITY_POLICY_DIR` | Directory containing active JSON policy packs (defaults to `policies/packs/` or `_bundled/policies/packs/`). |
| `STREAMLIT_SERVER_HEADLESS` | Set `true` for server/container execution. |

### Container Deployment (`Dockerfile`)
Built on `python:3.14-slim` cleanly satisfying `>=3.14,<3.15` (note: managed runtimes without Python `3.14` cannot satisfy `pyproject.toml` without a container):
```powershell
docker build -t verity-workbench .
docker run -d -p 8501:8501 -v verity_data:/data -e VERITY_DB_PATH=/data/verity.db verity-workbench
```
Health check: `GET http://localhost:8501/_stcore/health` returns `ok`.

---

## Testing & Packaging Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -ra -v
.\.venv\Scripts\python.exe -m pip check
git diff --check
.\.venv\Scripts\python.exe -m build
```

---

## Security Boundaries, Limitations & Future Work

1. **No Live CPaaS / mTLS / KMS Integration:** Webhook adapters and HTTP server run locally/simulated; external uploads stay isolated as `UNVERIFIED_CLIENT`. Production trusted telemetry requires implementing an mTLS/HMAC/KMS-backed `TrustedEventIngestionInterface`.
2. **Single-Node SQLite WAL Serialization & Local Tamper-Evidence:** `BEGIN IMMEDIATE` serializes writers on one host, and ~`3.6 GB/day` raw footprint at `1M calls/day` requires PostgreSQL + Kafka/SQS + incremental segment verification + remote WORM/KMS hash anchoring.
3. **Deterministic Pattern Limits:** Regex/phrase guards trade zero hallucination and explainability for bounded recall on novel implicit coercion metaphors (`1` missed in frozen `holdout-second-v2`), motivating an isolated, human-calibrated semantic classifier layer in future releases.
4. **No Open-Source License Published:** Repository is provided without a separate `LICENSE` file.
