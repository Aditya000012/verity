# VERITY — Voice Agent Safety, Compliance & Invariant Verification

VERITY is a modular, domain-independent audit framework for verifying autonomous voice agent transcripts against configurable safety invariants and contextual compliance policies.

> **Status:** Phase 1 (Transcript Ingestion, Provenance Validation, Normalization & Upload/Quarantine UI) complete. Policy detection, SQLite persistence, and full MVP views are planned for subsequent vertical slices.

## Architectural Principles

- **Domain-Independent Core & Policy Packs:** Reusable invariant and contextual evaluators are parameterized by declarative Policy Packs keyed by domain and jurisdiction. A fintech collections pack will serve as an initial **demonstration configuration**, not a claim of verified Indian regulatory compliance.
- **Trusted Ingestion Boundary & Provenance:** Transcripts are partitioned into trusted ingestion metadata, structured events, untrusted metadata, and raw utterance text. `TRUSTED_SYSTEM` and `SIGNED_RUNTIME` are provenance classifications—not cryptographic proof by themselves—and **no authenticated trusted ingestion channel or cryptographic attestation verification is implemented in Phase 1**. Consequently, every event arriving via ordinary JSON/JSONL batch uploads is unconditionally classified as `UNVERIFIED_CLIENT` (`eligible_for_state_elevation=False`, `cryptographic_proof_verified=False`) while preserving original provenance claims as untrusted evidence. Untrusted metadata, nested payloads, and utterance text can never establish authentication, consent, or tool authorization state.
- **Whole-File In-Memory Batch Ingestion & Evidence Semantics:** Uploaded files are loaded into memory as an un-streamed batch subject to configurable fail-closed resource limits (`max_upload_bytes`, `max_jsonl_record_bytes`, `max_records_per_batch`, `max_claim_scan_depth`, `max_warnings_per_record`). File-level `file_sha256` always hashes the exact uploaded bytes. For JSONL, `exact_record_text` and `exact_record_sha256` preserve and hash the exact line bytes **including** the trailing line terminator (`\n` or `\r\n`) when present. For JSON arrays, individual record bytes are not recovered (`re_serialized_array_element`, using `re_serialized_json` / `re_serialized_sha256` with `exact_record_text=None`). For invalid UTF-8 input, `file_sha256` identifies the original byte sequence, **but those raw bytes are not retained in recoverable form** by the in-memory result model (`raw_file_preserved=None`, `exact_record_text=None`, `exact_record_sha256=None`); `lossy_preview_text` and `lossy_file_preview` are replacement-decoded strings for display only and do not preserve original bytes.
- **Explainable Deterministic Baseline First:** Contextual policies start with deterministic, explainable checks (negation scope, speaker attribution, grounding verification, prompt-injection compliance). Machine learning is optional and excluded from the MVP unless evaluation demonstrates measurable improvement over the deterministic baseline.
- **Tamper-Evident Audit Trail:** Audit events in SQLite use a SHA-256 hash chain and SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers for tamper-evidence (not absolute immutability, as local DB files and triggers can be bypassed with host filesystem access). Local `audit_anchor.json` exports serve strictly as development verification artifacts; production deployments require separately protected or remote signed anchoring.
- **Focused MVP Dashboard:** Limited to three views backed by SQLite queries: **Overview**, **Transcript Inspector**, and **Upload & Quarantine**.

## Local Environment Setup (Windows)

This project targets **Python 3.14.3** inside `.venv`. If a different Python version is on your global `PATH`, invoke `.venv\Scripts\python.exe` explicitly.

```powershell
# Verify virtual environment interpreter
.venv\Scripts\python.exe --version

# Install pinned dependencies
.venv\Scripts\python.exe -m pip install -r requirements.txt

# Run tests
.venv\Scripts\python.exe -m pytest -v

# Run CLI ingestion on a sample batch
.venv\Scripts\verity.exe --ingest data\samples\mixed_eval_batch.jsonl

# Launch the Streamlit Upload & Quarantine interface
.venv\Scripts\python.exe -m streamlit run src\verity\dashboard\app.py
```
