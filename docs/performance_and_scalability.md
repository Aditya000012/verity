# VERITY — Phase 4 Performance Benchmarking & Scalability Analysis

> **Scope & Disclaimer:** All benchmark numbers below are measured on deterministic synthetic JSONL conversations (`verity.benchmark.generator`) under the exact hardware/software configuration listed below. Synthetic benchmarks establish engineering performance baselines on this testbed and do not constitute production SLA guarantees or legal compliance certification.

---

## 1. Environment Metadata

- **Application:** `VERITY v0.1.0` (Git base commit `dfef831`)
- **Python:** `3.14.3` (`.venv\Scripts\python.exe`, 64-bit)
- **OS / Architecture:** `Windows 11 (10.0.26300)` / `AMD64`
- **CPU:** `12th Gen Intel(R) Core(TM) i5-1240P` (`16` logical CPUs)
- **Database Engine:** Python `sqlite3` (WAL mode, `synchronous = NORMAL`, `foreign_keys = ON`, `busy_timeout = 5000`)
- **Timing & Memory Telemetry:**
  - Wall-clock latency & stage elapsed time: `time.perf_counter()`
  - Python heap allocation: `tracemalloc` (`get_traced_memory()`, `reset_peak()` per stage/batch)
  - OS Process RSS / Peak Working Set: Windows `K32GetProcessMemoryInfo` via standard-library `ctypes` (`WorkingSetSize` / `PeakWorkingSetSize`, zero external dependencies)

---

## 2. Benchmark & Workload Methodology

### Deterministic Workload Synthesis (`verity.benchmark.generator`)
- Seeded via `random.Random(seed)` (`seed=42` for reference runs).
- Default archetype mix: `45%` clean transcripts, `35%` single-violation conversations (disclosure omission, unverified account disclosure, coercion/threat indicator, synthetic Luhn test card `4111...`/OTP prompt, unauthorized fee-waiver event), `15%` multi-violation conversations, `5%` timeline/provenance-claim anomalies; `rejected_ratio=0.0` unless testing quarantine handling.
- Domain/jurisdiction mix: `55%` `collections` (`IN-DEMO`), `30%` `customer_support` (`GENERAL`), `15%` `general` (`UNSPECIFIED`).
- Conversation length: varied `3..10` turns per call (`turns=3..10`), randomized timestamps/timezones, zero personal data or real credentials.
- Evaluated policy packs: `baseline_safety_v1@1.0.0` + `fintech_collections_in_v1@1.0.0`.

### Stage Isolation & Latency Granularity
Workloads are generated in bounded JSONL batches (`batch_size` `500` or `1,000` conversations/batch) **outside** pipeline timers:
- **Stage A (`ingestion`):** Measures `validate_and_ingest_bytes(...)` including UTF-8 decode, file/line SHA-256 hashing, schema validation, untrusted-field scanning, normalization (`normalize_conversation`), and isolated post-normalization snapshot comparison. Latency percentiles (`p50`, `p95`, `p99`) are recorded at **`per_conversation` granularity** via per-record `perf_counter()` bracketing (`record_timings_ms`).
- **Stage B (`evaluation`):** Measures `audit_batch(...)` across both policy packs without persistence. Latency percentiles are recorded at **`per_conversation` granularity**.
- **Stage C (`persistence`):** Measures `AuditRepository.save_batch_audit(...)` transactional writes (`BEGIN IMMEDIATE` across batches, runs, conversations, findings, evidence references, and hash-chained `audit_events`). Latency percentiles are recorded at **`per_batch` granularity**.
- **Stage D (`verification`):** Measures full read-only `AuditRepository.verify_audit_log()` scanning `audit_events` plus full relational commitment recomputation (`ingestion_batches`, `audit_runs`, `conversation_audit_results`, `findings`, `evidence_references`). Reported as **`full_verification`** duration (per-conversation `p95`/`p99` are omitted rather than fabricated).
- **Stage E (`end_to_end`):** Cumulative pipeline elapsed time (`A + B + C + D`), end-to-end throughput (`total_conversations / total_elapsed`), final SQLite footprint (`db + wal + shm`), peak heap/RSS, and `integrity_verified` status.

---

## 3. Exact Reproducible Commands

```powershell
# Sample evaluation 3-minute acceptance check (single command, exit 0 in ~0.76s)
.venv\Scripts\verity.exe --audit data\samples\phase2_eval_suite.jsonl --verify --db %TEMP%\verity_sample.db

# Quick 1,000-conversation benchmark + 40-batch SQLite concurrency suite
.venv\Scripts\verity.exe --benchmark --size 1000 --batch-size 500 --seed 42 --with-concurrency

# Representative 10,000-conversation benchmark
.venv\Scripts\verity.exe --benchmark --size 10000 --batch-size 500 --seed 42

# Full 100,000-conversation scalability benchmark (~5.9 minutes)
.venv\Scripts\verity.exe --benchmark --size 100000 --batch-size 1000 --seed 42
```

*(Generated temporary DBs and JSON reports default to `<TEMP>\verity_benchmarks` outside tracked repository paths.)*

---

## 4. Profiled Bottlenecks & Evidence-Backed Optimizations

`cProfile` profiling on the 1,000-conversation baseline (`17.23s` profiled total) exposed three dominant hotspots (all fixed without weakening any security, canonicalization, or integrity check):

1. **Canonical JSON encoding in `canonicalize_json` (`4.112s` / `16,050` calls in 1k profile):**
   - *Cause:* `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)` dropped to pure-Python `iterencode`.
   - *Fix ([`audit_log.py`](file:///c:/PERSONAL/Verity/src/verity/storage/audit_log.py), [`verification.py`](file:///c:/PERSONAL/Verity/src/verity/storage/verification.py)):* Iterative non-finite float guard + Rust-backed `orjson.dumps(..., OPT_SORT_KEYS)` whenever no finite floats exist (byte-identical to `json.dumps` on all strings/ints/bools/nulls/containers while falling back to `json.dumps` if any float is present so `verity-hash-v1` remains 100% compatible with `1e-5` float formatting); switched `_parse_strict_json` to `orjson.loads` (which rejects `NaN`/`Infinity` and surrogates in native code).
2. **Redundant Pydantic JSON round-trips in normalizer & ingestion (`5.269s` in 1k profile, `12,568` `model_validate` + `23,136` `model_dump` calls):**
   - *Cause:* `_apply_and_verify_normalizer` ran `Conversation.model_validate(pre_norm.model_dump(mode="json"))` twice on an already-validated `pre_norm`, `validate_and_ingest_bytes` re-dumped/re-validated just to set `derived_trust_state`, `normalize_turn`/`normalize_conversation` re-validated already-valid models before `_apply_and_verify_normalizer` revalidated again, and `_find_duplicates` built `Counter`+sorted lists on duplicate-free collections.
   - *Fix ([`validator.py`](file:///c:/PERSONAL/Verity/src/verity/ingestion/validator.py), [`normalizer.py`](file:///c:/PERSONAL/Verity/src/verity/normalization/normalizer.py), [`models.py`](file:///c:/PERSONAL/Verity/src/verity/ingestion/models.py)):* Deep isolation via `pre_norm.model_copy(deep=True)` for baseline & normalizer input while preserving full `Conversation.model_validate(candidate.model_dump(mode="json"))` on normalizer return; `model_copy(update=...)` for trusted post-validation enrichment & turn normalization; single-pass set duplicate check in `_find_duplicates`; precompiled `_SPLIT_KEY_RE`.
3. **Duplicate `ensure_initialized()` write lock per batch ([`repository.py`](file:///c:/PERSONAL/Verity/src/verity/storage/repository.py)):**
   - *Fix:* Cache initialization state per `AuditRepository` instance once initialized (when `db_path` exists), eliminating a redundant second `BEGIN IMMEDIATE` schema transaction per persisted batch.

---

## 5. Before / After Benchmark Results (`seed=42`, `turns=3..10`)

### 1,000-Conversation Comparison (`batch_size=500`)
| Stage | Baseline Time / TPS | Optimized Time / TPS | Speedup | Per-Item p95 / p99 | Peak Heap / OS RSS |
| --- | --- | --- | --- | --- | --- |
| `ingestion` | `3.5884s` / `278.68/s` | `2.0200s` / `495.06/s` | **1.78x** | `p95=3.442ms`, `p99=4.371ms` | `27.97 MB` heap |
| `evaluation` | `1.4728s` / `678.97/s` | `0.8839s` / `1131.40/s` | **1.67x** | `p95=2.130ms`, `p99=3.257ms` | `31.58 MB` heap |
| `persistence` | `2.3205s` / `430.94/s` | `0.7210s` / `1386.94/s` | **3.22x** | `p95=383.029ms/batch` | `22.55 MB` heap |
| `verification` | `3.3196s` / `301.25/s` | `0.6517s` / `1534.56/s` | **5.09x** | `full_verification` | `28.59 MB` heap |
| **`end_to_end`** | **`10.7013s` / `93.45/s`** | **`4.2765s` / `233.84/s`** | **2.50x** | — | **`31.58 MB` heap / `101.9 MiB` peak RSS (`40.0 MiB` baseline)** |

### 10,000-Conversation Comparison (`batch_size=500`, `22,151` findings persisted & verified)
| Stage | Baseline Time / TPS | Optimized Time / TPS | Speedup | Optimized Latency | Optimized Memory |
| --- | --- | --- | --- | --- | --- |
| `ingestion` | `25.7494s` / `388.36/s` | `19.2140s` / `520.46/s` | **1.34x** | `avg=1.921ms`, `p95=3.216ms`, `p99=4.049ms` | `28.61 MB` heap |
| `evaluation` | `10.2157s` / `978.89/s` | `8.4097s` / `1189.10/s` | **1.21x** | `avg=0.841ms`, `p95=1.854ms`, `p99=2.902ms` | `31.77 MB` heap |
| `persistence` | `15.2854s` / `654.22/s` | `5.8687s` / `1703.94/s` | **2.60x** | `p95=348.460ms/batch`, `p99=390.616ms/batch` | `22.82 MB` heap |
| `verification` | `11.8086s` / `846.84/s` | `4.9319s` / `2027.62/s` | **2.39x** | `avg=0.493ms` (amortized full verify) | `28.50 MB` heap |
| **`end_to_end`** | **`63.0591s` / `158.58/s`** | **`38.4243s` / `260.25/s`** | **1.64x** | `avg=3.842ms` | **`31.77 MB` heap / `104.4 MiB` peak RSS (`40.2 MiB` baseline)** |
| **DB Footprint** | `36,642,816 B` (~34.9 MiB) | `36,622,336 B` (~34.9 MiB) | `—` | `integrity_verified=True` (`40` events) | — |

### 100,000-Conversation Full Scalability Run (`batch_size=1000`, `100` batches, `218,068` findings)
| Stage | Conversations | Elapsed Time | Throughput | Latency | Peak Heap (`tracemalloc`) |
| --- | --- | --- | --- | --- | --- |
| `ingestion` | `100,000` | `177.9639s` | `561.91/s` | `p95=2.621ms`, `p99=3.304ms` (`per_conversation`) | `61.37 MB` |
| `evaluation` | `100,000` | `76.0428s` | `1315.05/s` | `p95=1.560ms`, `p99=2.241ms` (`per_conversation`) | `68.05 MB` |
| `persistence` | `100,000` | `54.9202s` | `1820.82/s` | `p95=632.67ms`, `p99=656.73ms` (`per_batch`) | `50.14 MB` |
| `verification` | `100,000` | `44.8854s` | `2227.90/s` | `0.449ms/conv` amortized (`full_verification`) | `58.07 MB` |
| **`end_to_end`** | **`100,000`** | **`353.8123s` (~5.9m)** | **`282.64/s`** | **`3.538ms` mean total** | **`68.05 MB` heap / `188.4 MiB` peak RSS (`40.0 MiB` baseline)** |

*(Note: `100k` uses `batch_size=1000` vs `batch_size=500` on `1k`/`10k`, accounting for ~2x per-batch heap peak; DB size `361,148,416 B` / `344.4 MiB`, `200` hash-chained events, `integrity_verified=True`. Windows `K32GetProcessMemoryInfo.PeakWorkingSetSize` tracks process-lifetime kernel high-water mark rather than per-stage reset peaks.)*

---

## 6. Concurrency & SQLite Scalability Behavior (`measure_concurrency_scaling`)

Measured on `1,000` pre-evaluated conversations (`40` batches x `25` conversations; timing includes `ThreadPoolExecutor` setup/teardown) against SQLite WAL:
- **`wal_1_writer_sequential`:** `40/40` writes succeeded (`0` errors) in `0.5826s` (**`1716.41 conv/s`** sequential baseline).
- **`wal_1_writer_4_readers`:** `40/40` writes succeeded (`0` errors) in `2.2318s` (**`448.07 write conv/s`**) while `4` tight-polling reader threads executed **`388` `list_audit_runs` queries (`173.85 read queries/s`, `0` errors)** sharing the CPython GIL; final hash chain valid.
- **`wal_4_concurrent_writers`:** `4` writer threads across `40` batches serialized cleanly via `BEGIN IMMEDIATE` + bounded retries; `40/40` succeeded (`0` errors) in `0.5711s` (**`1750.92 conv/s`** — essentially identical to sequential 1-writer throughput, confirming SQLite serializes writes rather than scaling writers horizontally).

---

## 7. Capacity Assessment: 100,000 Calls/Day & Path to 10x (1M Calls/Day)

- **Daily Average Rate (`100,000 calls / 86,400 s` = `1.16 calls/sec`):** Single-process throughput (`282.64 calls/sec` end-to-end measured on 100k conversations) provides **>240x headroom** over steady-state daily average load and completes 100k calls in **~5.9 minutes** with **`188.4 MiB` peak process RSS** (`68.05 MB` Python heap) when streamed in `1,000`-conversation batches.
- **Burst & Memory Bounds:** Chunked streaming keeps Python heap bounded (`31.77 MB` at `batch_size=500`, `68.05 MB` at `batch_size=1,000`) regardless of total daily volume (`1k -> 10k -> 100k`). A *single* unchunked 100,000-conversation upload still intentionally fails closed at `IngestionLimits` (`max_upload_bytes = 10 MiB`, `max_records_per_batch = 10,000`).
- **Single-Command Sample Evaluation 3-Minute Requirement:** `verity --audit data\samples\phase2_eval_suite.jsonl --verify --db ...` executed ingestion, normalization, policy evaluation, SQLite persistence, and independent integrity verification in **`0.763s`** (vs `180s` budget).
- **What Changes for 10x Load (1,000,000 Calls/Day, higher sustained bursts, multi-host):**
  1. **Multi-worker CPU parallelism (`ProcessPoolExecutor` / queue workers):** Ingestion (`561.9/s`, `50.3%` of E2E CPU) and evaluation (`1,315.1/s`, `21.5%` of E2E CPU) are CPU-bound and embarrassingly parallel across processes (note Python 3.14 standard GIL). With multiple worker processes on multi-core hosts, ingestion+detection scale before hitting DB write limits.
  2. **Incremental / Periodic Verification:** Running `verify_audit_log()` from `seq_id=1` after every batch is `O(N)` per full verification (`44.9s` at `344.4 MiB` / `100k` conversations). At 1M+ rows, verification should verify incremental new segments from a trusted external `(seq_id, tip_hash)` checkpoint rather than full-table re-scans on every write.
  3. **Client-Server Storage Backend:** Replace single-file SQLite WAL behind [`AuditRepository`](file:///c:/PERSONAL/Verity/src/verity/storage/repository.py) with PostgreSQL (or partitioned append-only log + object store) for multi-host active writers and ~3.6 GB/day raw growth at 1M calls/day.
