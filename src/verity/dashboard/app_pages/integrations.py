"""Integrations — provider-neutral event contract explorer and local adapter payload validator."""

from __future__ import annotations

import json

import orjson
import streamlit as st

from verity.dashboard.components import render_status_badge, render_workspace_header
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult
from verity.integrations import (
    ADAPTER_REGISTRY,
    VOICE_EVENT_CONTRACT_VERSION,
    AdapterValidationError,
    build_sample_voice_call_events,
)

result: ValidationResult | None = st.session_state.get("last_result")
batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")

render_workspace_header(
    "Integrations",
    "Inspect provider-neutral voice event contracts, HTTP ingestion routes, and test adapter normalization locally.",
    section="Platform",
    result=result,
    batch_audit=batch_audit,
)

st.warning(
    "VERITY implements **local HTTP ingestion (`VerityIngestionHTTPServer`) and extensible local webhook adapters** "
    "under fail-closed `UNVERIFIED_CLIENT` isolation. Live external CPaaS/telephony SaaS connectors (Twilio/Genesys/LiveKit), "
    "HMAC webhook verification, and mTLS runtime signing are **not** connected in this repository.",
    title="Local simulation & integration boundary",
    icon=":material/info:",
)

c1, c2 = st.columns(2, gap="large")
with c1:
    with st.container(border=True, height="stretch"):
        st.markdown("**Versioned Event Contract & Adapters**")
        st.caption(f"Active contract version: `{VOICE_EVENT_CONTRACT_VERSION}`")
        st.markdown(
            "- `canonical`: Canonical `verity-voice-event/v1.0` frames (`conversation_started`, `transcript_turn`, `structured_event`, `conversation_completed`, `conversation_failed`, `conversation_record`).\n"
            "- `webhook`: Telephonic webhook adapter mapping `call.started`, `call.utterance`, `call.tool_event`, `call.ended`, and `call.failed` + speaker role normalization (`bot` -> `agent`, `caller` -> `user`)."
        )

with c2:
    with st.container(border=True, height="stretch"):
        st.markdown("**HTTP Boundary Endpoints (`verity --serve-http`)**")
        st.table(
            {
                "POST /v1/events?adapter=canonical|webhook": "Validate schema bounds, enforce UNVERIFIED_CLIENT, write-before-ACK (`202` accepted, `200` idempotent replay, `409` conflict, `411`/`413`/`422`/`429`).",
                "GET /v1/health": "Service liveness, VERITY version, and SQLite schema version.",
                "GET /v1/metrics": "Live SQLite operational snapshot + hash-chain validity.",
                "GET /v1/calls/{call_id}/trace": "End-to-end 10-stage per-call lifecycle inspection.",
            },
            border="horizontal",
            alt="Supported HTTP ingestion and operational API routes",
        )

st.space("medium")
st.markdown("**Live Local Adapter & Provenance Isolation Tester**")
st.caption(
    "Test translating raw external canonical or telephony webhook payloads into canonical stream frames without "
    "modifying your active database."
)

sample_webhook = {
    "event": "call.utterance",
    "call_id": "demo_wh_call_01",
    "webhook_event_id": "wh_ev_991",
    "timestamp": "2026-12-06T12:00:00Z",
    "role": "bot",
    "utterance_index": 2,
    "transcript": "Please tell me your 6 digit OTP right now.",
    "asr_score": 0.96,
    "claims_trusted_runtime": True,
}
sample_canonical = build_sample_voice_call_events("demo_canon_01", violating=True, spoof_provenance=True)[2]

col_a, col_b = st.columns([1, 2], gap="medium")
with col_a:
    adapter_name = st.selectbox(
        "Adapter",
        options=list(ADAPTER_REGISTRY.keys()),
        index=1,
        key="integ_adapter_select",
    )
    spoof_hdr = st.checkbox(
        "Simulate spoofed `X-Verity-Trust-Tier: TRUSTED_SYSTEM` header",
        value=True,
        key="integ_spoof_header",
    )
    default_json = json.dumps(
        sample_webhook if adapter_name == "webhook" else sample_canonical,
        indent=2,
    )
with col_b:
    raw_input = st.text_area(
        "Raw incoming event payload (JSON)",
        value=default_json,
        height=230,
        key=f"integ_payload_{adapter_name}",
    )

if st.button("Validate & Translate Payload", type="primary", key="integ_validate_btn", icon=":material/play_arrow:"):
    try:
        parsed = orjson.loads(raw_input)
        if not isinstance(parsed, dict):
            raise AdapterValidationError("Payload must be a JSON object.")
        adapter = ADAPTER_REGISTRY[adapter_name]
        hdrs = {"X-Verity-Trust-Tier": "TRUSTED_SYSTEM", "X-Auth-Verified": "true"} if spoof_hdr else None
        contract = adapter.translate(parsed, headers=hdrs)
        eff = contract.enforce_boundary_provenance(boundary_id="ui-preview-boundary")
        frame = contract.to_stream_frame_dict(
            claimed_header_claims={"x-verity-trust-tier": "TRUSTED_SYSTEM"} if spoof_hdr else None
        )
        with st.container(border=True):
            render_status_badge(
                f"Effective Tier: {eff.effective_trust_tier.value}",
                tone="clean",
                icon=":material/security:",
            )
            st.success("Payload validated strictly and isolated at UNVERIFIED_CLIENT provenance.")
            st.json(frame)
    except Exception as exc:
        st.error(f"Validation / translation failed cleanly (fail-closed): {exc}")
