# VERITY — Voice Agent Safety, Compliance & Invariant Verification

VERITY is a modular, domain-independent audit framework for verifying autonomous voice agent transcripts against configurable safety invariants and contextual compliance policies.

> **Status:** Phase 0 (Project Bootstrap) complete. Core detection, ingestion, storage, and dashboard modules are planned for subsequent vertical slices.

## Architectural Principles

- **Domain-Independent Core & Policy Packs:** Reusable invariant and contextual evaluators are parameterized by declarative Policy Packs keyed by domain and jurisdiction. A fintech collections pack will serve as an initial **demonstration configuration**, not a claim of verified Indian regulatory compliance.
- **Trusted Ingestion Boundary & Provenance:** Transcripts are partitioned into trusted metadata, structured events, untrusted metadata, and raw utterance text. `TRUSTED_SYSTEM` and `SIGNED_RUNTIME` are provenance classifications assigned at the trusted ingestion boundary—not cryptographic proof by themselves. Untrusted metadata and utterance text can never establish authentication, consent, or tool authorization state.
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
.venv\Scripts\python.exe -m pytest

# Run minimal CLI entry point
$env:PYTHONPATH = "src"
.venv\Scripts\python.exe -m verity --version
```
