"""Public-facing VERITY product landing page introducing voice-agent verification and workspace entry."""

from __future__ import annotations

import streamlit as st

from verity import __version__
from verity.dashboard.services import ASSETS_DIR


def _enter_workspace(target_page: str = "overview") -> None:
    st.session_state["verity_view_mode"] = "workspace"
    st.session_state["verity_requested_page"] = target_page
    st.rerun()


# 1. Top Product Header Bar
with st.container(horizontal=True, vertical_alignment="center"):
    with st.container(horizontal=True, vertical_alignment="center", gap="small"):
        st.image(str(ASSETS_DIR / "verity_icon.svg"), width=28, alt="VERITY shield emblem")
        st.markdown("**VERITY** · AI Voice Agent Safety & Invariant Verification")
    with st.container(horizontal=True, horizontal_alignment="right", width="content", gap="small"):
        st.badge("Yubi Problem 4 Submission", icon=":material/shield:", color="blue")
        st.badge(f"v{__version__}", color="gray")
        if st.button(
            "Open VERITY Platform",
            type="primary",
            key="landing_top_open_btn",
            icon=":material/arrow_forward:",
        ):
            _enter_workspace("overview")

st.space("medium")

# 1. Hero Section
hero_left, hero_right = st.columns([3, 2], gap="large", vertical_alignment="center")
with hero_left:
    st.badge("Deterministic Continuous Voice Auditing", icon=":material/verified_user:", color="blue")
    st.markdown("# Audit every autonomous voice interaction against safety and policy invariants.")
    st.write(
        "VERITY is a domain-independent, fail-closed assurance platform built for high-volume "
        "autonomous voice agents. Every transcript turn, speech-recognition confidence score, and "
        "runtime event enters through an untrusted provenance boundary and exits with evidence-linked "
        "findings inside a tamper-evident SHA-256 SQLite audit chain."
    )
    with st.container(horizontal=True, gap="medium"):
        if st.button(
            "Open VERITY Platform",
            type="primary",
            key="landing_open_platform_btn",
            icon=":material/dashboard:",
        ):
            _enter_workspace("overview")
        if st.button(
            "Inspect Evaluation & Benchmarks",
            key="landing_explore_eval_btn",
            icon=":material/science:",
        ):
            _enter_workspace("evaluation_lab")

with hero_right:
    with st.container(border=True):
        st.markdown("**Operational Verification Snapshot**")
        st.caption("Verified engine baseline & controlled test measurements (synthetic evaluation)")
        m_grid = st.grid(2, gap="small")
        m_grid.metric("100k Batch Throughput", "228.67 calls/s", "0 eval errors", border=True)
        m_grid.metric("10x HTTP Burst Drain", "19.63 calls/s", "~1.70x over 11.57/s target", border=True)
        m_grid.metric("Frozen Holdout F1", "0.9524", "10/11 pos · 0 FP", border=True)
        m_grid.metric("Audit Chain Mode", "verity-hash-v1", "SQLite WAL triggers", border=True)
        st.caption("Untrusted payloads never elevate auth, consent, or authorization tiers.")

st.space("large")

# 2. Problem & 3. Solution Sections
prob_col, sol_col = st.columns(2, gap="large")
with prob_col:
    with st.container(border=True, height="stretch"):
        st.markdown("### Why Voice-Agent Auditing Fails Today")
        st.write(
            "Autonomous collections, servicing, and support voice agents operate at scale where manual "
            "spot-checking covers less than a fraction of calls and exposes organizations to three failure modes:"
        )
        st.markdown(
            "- **Unsafe Agent Commitments & Conduct:** Unauthorized late-fee waivers, coercive pressure, or missing mandatory disclosures.\n"
            "- **Multi-Turn & ASR Evasion:** Consent reversals, ignored opt-out or escalation requests, homoglyph spoofing, and low-ASR misunderstandings.\n"
            "- **Untrusted Payload Spoofing:** Prompt injections or forged client telemetry attempting to self-attest `auth_verified=true`."
        )

with sol_col:
    with st.container(border=True, height="stretch"):
        st.markdown("### VERITY's Fail-Closed Verification Approach")
        st.write(
            "Rather than relying on an opaque LLM judge that drifts across runs, VERITY separates untrusted "
            "transport from deterministic policy execution:"
        )
        st.markdown(
            "- **Strict Provenance Quarantine:** External JSON uploads and webhooks remain unconditionally `UNVERIFIED_CLIENT`.\n"
            "- **Deterministic Context & Invariants:** Immutable `raw_text`, homoglyph/spoken-digit projection, single-pass multi-turn state tracking, and `RuleExecutionError` isolation.\n"
            "- **Tamper-Evident Auditability:** Atomic SQLite WAL persistence links findings to verbatim evidence and SHA-256 chained audit logs."
        )

st.space("large")

# 4. Core Capabilities Grid
st.markdown("### Platform Capabilities")
st.caption("Six integrated engineering subsystems backing batch, live HTTP, and continuous worker auditing.")
cap_grid = st.grid(3, min_column_width=240, gap="medium")
capabilities = [
    (
        ":material/stream:",
        "Streaming & Call Reconstruction",
        "Assembles out-of-order incremental events from durable SQLite queues with idempotent retry deduplication and crash recovery.",
    ),
    (
        ":material/gavel:",
        "Context-Aware Safety Engine",
        "Evaluates multi-turn opt-out cessation, consent withdrawal, supervisor escalation handoffs, and prompt-injection compliance.",
    ),
    (
        ":material/verified_user:",
        "Invariant & Grounding Checks",
        "Enforces authentication prerequisites, temporal monotonicity, Luhn PAN validation, and out-of-band TrustedGroundingContext checks.",
    ),
    (
        ":material/shield_lock:",
        "Tamper-Evident Audit Integrity",
        "Maintains verity-hash-v1 SHA-256 event chains with SQLite triggers and cross-table commitment checks catching lifecycle tampering.",
    ),
    (
        ":material/hub:",
        "Provider-Neutral Ingestion Boundary",
        "Exposes versioned verity-voice-event/v1.0 contracts, telephony webhook adapters, and persist-before-ACK HTTP endpoints.",
    ),
    (
        ":material/speed:",
        "Evaluation & Scale Telemetry",
        "Ships SHA-256-verified confusion matrices (excluding ambiguous/inapplicable cells) plus batch, 10x burst, and recovery benchmarks.",
    ),
]
for icon, cap_title, cap_desc in capabilities:
    with cap_grid.cell():
        with st.container(border=True, height="stretch"):
            st.markdown(f"**{icon} {cap_title}**")
            st.write(cap_desc)

st.space("large")

# 5. How It Works Pipeline
st.markdown("### How VERITY Processes Every Call")
st.caption("End-to-end deterministic verification pipeline mapped 1-to-1 to runtime packages.")
pipeline_steps = [
    ("1. Voice Events", "verity-voice-event/v1.0 webhooks or JSONL"),
    ("2. Ingestion", "UTF-8, size bounds & UNVERIFIED_CLIENT quarantine"),
    ("3. Reconstruction", "Out-of-order merge, dedup & conflict isolation"),
    ("4. Normalization", "Immutable raw_text + NFKC/homoglyph spans"),
    ("5. Policy Eval", "Single-pass invariants + domain policy packs"),
    ("6. Findings", "Verbatim excerpts & turn/event evidence links"),
    ("7. Persistent Audit", "Atomic SQLite WAL batches & call_trace_lifecycle"),
    ("8. Integrity Verify", "verity-hash-v1 chain & cross-table verification"),
]
pipe_cols = st.grid(4, min_column_width=190, gap="small")
for step_title, step_desc in pipeline_steps:
    with pipe_cols.cell():
        with st.container(border=True, height="stretch"):
            st.markdown(f"**{step_title}**")
            st.caption(step_desc)

st.space("large")

# 6. Architecture & 7. Verified Performance & Evaluation
arch_col, perf_col = st.columns([1, 1], gap="large")
with arch_col:
    st.markdown("### Modular Architecture")
    with st.container(border=True):
        st.markdown(
            """
            1. **Boundary Layer (`integrations`, `ingestion`):** Untrusted adapters and HTTP `POST /v1/events` write events durably before acknowledgment (`202 Accepted`, `200 Idempotent`, `409 Conflict`).
            2. **Worker & Assembly (`streaming`):** `ContinuousAuditWorker` claims atomic leases, reassembles interleaved frames cleanly, and quarantines failed or incomplete streams.
            3. **Assurance Engine (`normalization`, `policies`, `detection`):** Deterministic evaluators isolate crashes into `evaluation_error` rather than silently reporting clean.
            4. **Ledger & Assurance (`storage`, `observability`, `evaluation`, `benchmark`):** SQLite WAL `SCHEMA_VERSION=4`, 10-stage traceability, holdout verifiers, and latency benchmarking.
            """
        )

with perf_col:
    st.markdown("### Measured Performance & Holdout Results")
    with st.container(border=True):
        st.markdown(
            """
            - **100,000-Call Engine Batch (`seed=42`, `batch_size=500`):** `228.67 calls/s` end-to-end (`437.31s`), `218,068` findings, `0` evaluation errors, `360.38 MiB` DB, `132.37 MiB` peak RSS.
            - **Live HTTP Controlled Window (NOT a 24-hour soak):** Sustained `2.04 calls/s` (`p99=235.97ms`); `10x` burst `19.63 calls/s` (`~1.70x` above `11.5741/s` 10x target, `peak_backlog=44`, drained `+0.0897s`, `p99=529.61ms`); `30`-call crash recovery in `0.1318s` (`0` lost/duplicated).
            - **Synthetic Evaluation vs. Frozen Holdout:** Development/procedural suites reach `F1=1.0`; single-shot frozen synthetic `holdout-second-v2` (`18` cases, SHA-256 verified) scored **Precision `1.0`, Recall `0.9091`, F1 `0.9524`** (`1` missed subtle coercion paraphrase: `h2_pos_subtle_coercion_11`).
            """
        )
        st.caption(
            "Disclaimer: All corpus and benchmark tests use seeded synthetic data on single-node Windows/Python 3.14; they do not prove unconstrained production audio recall."
        )

st.space("large")

# 8. Limitations & Trust Boundaries
st.markdown("### Honest Limitations & Operational Boundaries")
with st.container(border=True):
    lim_l, lim_r = st.columns(2, gap="medium")
    with lim_l:
        st.markdown(
            "- **Local Single-Node SQLite WAL:** `BEGIN IMMEDIATE` serializes writers on one host; ~`3.6 GB/day` raw growth at `1M calls/day` requires PostgreSQL + Kafka/SQS to scale out.\n"
            "- **Tamper-Evident, Not Admin-Immutable:** SQLite triggers detect modification on `verify-log`, but cannot defeat privileged OS/filesystem tampering without remote WORM/KMS signing."
        )
    with lim_r:
        st.markdown(
            "- **No External CPaaS or Cryptographic Runtime Connected:** Webhook adapters and HTTP server run locally/simulated under `UNVERIFIED_CLIENT` isolation.\n"
            "- **No Certification Claim:** Policy packs demonstrate deterministic rule behavior and are not legal/statutory compliance certifications."
        )

st.space("medium")

# 9. Footer
with st.container(border=True):
    f1, f2, f3 = st.columns([2, 2, 1], vertical_alignment="center")
    with f1:
        st.markdown("**VERITY** · AI Voice Agent Safety & Invariant Verification")
        st.caption("Repository: https://github.com/Aditya000012/verity · Yubi Challenge Problem 4")
    with f2:
        st.caption("CLI: `verity --run-sample` · Documentation: `README.md` & `SUBMISSION.md`")
    with f3:
        if st.button(
            "Open VERITY Platform",
            type="primary",
            width="stretch",
            key="landing_footer_open_platform_btn",
            icon=":material/arrow_forward:",
        ):
            _enter_workspace("overview")
