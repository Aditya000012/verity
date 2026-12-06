"""Provenance Inspector — clear separation of raw/normalized text, claimed vs. derived trust."""

from __future__ import annotations

import streamlit as st

from verity.dashboard.components import render_workspace_header
from verity.dashboard.presenters import (
    build_findings_dataframe,
    build_structured_events_dataframe,
    build_trusted_metadata_summary,
    build_turns_dataframe,
    filter_findings,
    get_accepted_by_call_id,
)
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult

result: ValidationResult | None = st.session_state.get("last_result")
batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")

render_workspace_header(
    "Provenance Inspector",
    "Verify transcript normalization fidelity and boundary-enforced separation between untrusted claims and derived state.",
    section="Trust & Compliance",
    result=result,
    batch_audit=batch_audit,
)

if result is None or not result.accepted:
    st.info(
        "No accepted conversations available yet. Upload or load a sample batch from the sidebar first.",
        icon=":material/verified_user:",
    )
else:
    call_ids = [rec.conversation.call_id for rec in result.accepted]
    chosen_call_id = st.selectbox(
        "Inspect accepted call",
        options=call_ids,
        key="prov_selected_call_id",
    )
    rec = get_accepted_by_call_id(result, chosen_call_id)
    assert rec is not None
    conv = rec.conversation

    st.info(
        conv.derived_trust_state.trust_boundary_note,
        title="Trust Boundary Enforcement",
        icon=":material/security:",
    )

    with st.container(horizontal=True, gap="large"):
        st.metric("Derived Auth State", conv.derived_trust_state.auth_state, width="content")
        st.metric(
            "Authorized Actions",
            ", ".join(conv.derived_trust_state.authorized_actions) or "none",
            width="content",
        )
        st.metric("Derived Consent State", conv.derived_trust_state.consent_state, width="content")
        st.metric(
            "Denied Untrusted Claims",
            len(conv.derived_trust_state.ignored_untrusted_claims),
            width="content",
        )

    if conv.derived_trust_state.ignored_untrusted_claims:
        st.space("small")
        st.markdown("**Untrusted claims denied state-elevation authority**")
        for claim in conv.derived_trust_state.ignored_untrusted_claims:
            st.warning(
                f"**[{claim.source_zone}]** `{claim.field_path}` = `{claim.claimed_value!r}` — {claim.reason}",
                icon=":material/gpp_bad:",
            )

    if batch_audit is not None:
        call_findings = filter_findings(batch_audit, call_ids=[chosen_call_id])
        if call_findings:
            st.space("small")
            st.markdown("**Findings triggered on this call**")
            st.dataframe(
                build_findings_dataframe(call_findings),
                hide_index=True,
                column_order=["finding_id", "severity", "rule_id", "title", "turns", "events"],
                alt="Findings detected for the selected call",
            )

    st.space("small")
    st.markdown("**Transcript turns (`raw_text` preserved verbatim alongside `normalized_text`)**")
    st.dataframe(
        build_turns_dataframe(conv),
        hide_index=True,
        column_config={
            "turn_index": st.column_config.NumberColumn("Turn", width="small"),
            "speaker": st.column_config.TextColumn("Speaker", width="small"),
            "content_trust": st.column_config.TextColumn("Trust Label", width="medium"),
            "raw_text": st.column_config.TextColumn("Raw Transcript", width="large"),
            "normalized_text": st.column_config.TextColumn("Normalized Text", width="large"),
            "normalizations": st.column_config.TextColumn("Normalizations", width="medium"),
            "asr_confidence": st.column_config.NumberColumn("ASR", format="%.2f", width="small"),
        },
        alt="Utterance turns displaying raw_text, normalized_text, and untrusted transcript labeling",
    )

    st.space("small")
    st.markdown("**Boundary-assigned ingestion metadata**")
    st.table(
        build_trusted_metadata_summary(conv),
        border="horizontal",
        alt="Boundary-assigned trusted metadata summary",
    )

    st.space("small")
    st.markdown("**Structured events (claimed vs. effective provenance)**")
    ev_df = build_structured_events_dataframe(conv)
    if ev_df.empty:
        st.caption("No structured events supplied on this conversation.")
    else:
        st.dataframe(
            ev_df,
            hide_index=True,
            alt="Structured events comparing claimed provenance against enforced effective provenance",
        )

    with st.expander("Raw JSON provenance & isolated untrusted metadata (secondary diagnostic view)", expanded=False):
        j1, j2 = st.columns(2)
        with j1:
            st.markdown("**Derived trust state**")
            st.json(conv.derived_trust_state.model_dump(mode="json"))
            st.markdown("**Record evidence provenance**")
            st.json(conv.record_evidence.model_dump(mode="json"))
        with j2:
            st.markdown("**Isolated untrusted metadata (never trusted)**")
            st.json(conv.untrusted_metadata)
