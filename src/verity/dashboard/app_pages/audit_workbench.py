"""Audit Workbench — deliberate separation of ingestion/quarantine and policy evaluation."""

from __future__ import annotations

import streamlit as st

from verity.dashboard.components import render_workspace_header
from verity.dashboard.presenters import (
    build_accepted_dataframe,
    build_rejected_dataframe,
    count_indeterminate_calls,
)
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult

result: ValidationResult | None = st.session_state.get("last_result")
batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")

render_workspace_header(
    "Audit Workbench",
    "Stage transcript batches via untrusted client ingestion, inspect quarantined records, and trigger deterministic auditing.",
    section="Monitoring",
    result=result,
    batch_audit=batch_audit,
)

if result is None:
    st.info(
        "No transcript batch is loaded. Upload a `.json` or `.jsonl` file or select a sample batch "
        "in the left sidebar and click **Load Sample Batch**.",
        icon=":material/inbox:",
    )
else:
    src_kind = st.session_state.get("active_source_kind") or "session"

    st.markdown("**Stage 1 — Ingestion & provenance isolation**")
    with st.container(horizontal=True, gap="large"):
        st.metric("Batch ID", result.batch_id, width="content")
        st.metric("Format", result.source_format.upper(), width="content")
        st.metric("Accepted", result.accepted_count, width="content")
        st.metric("Quarantined", result.rejected_count, width="content")
    st.caption(
        f"Source: `{result.source_name}` ({src_kind}) · "
        f"File SHA-256: `{result.file_sha256}` · Ingested: `{result.ingested_at_utc.isoformat()}`"
    )

    st.space("small")
    st.markdown("**Stage 2 — Policy evaluation status**")
    if batch_audit is None:
        st.warning(
            "Batch is validated and staged, but policy evaluation has not run yet. "
            "Review active packs in the sidebar and click **Run Policy Audit**.",
            icon=":material/play_circle:",
        )
    else:
        indet = count_indeterminate_calls(batch_audit)
        clean_only = max(0, batch_audit.clean_count - indet)
        st.success(
            f"Evaluated as `{batch_audit.audit_id}`: {clean_only} clean, "
            f"{batch_audit.violating_count} violating, {indet} indeterminate, "
            f"{batch_audit.total_findings} findings, "
            f"{batch_audit.total_evaluation_errors} evaluation errors.",
            icon=":material/check_circle:",
        )

    with st.expander("Original uploaded file evidence", expanded=False):
        utf8_label = (
            str(result.utf8_valid)
            if result.utf8_valid is not None
            else "Not decoded (rejected prior to UTF-8 decode)"
        )
        st.caption(f"File SHA-256: `{result.file_sha256}` · Valid UTF-8: `{utf8_label}`")
        if result.raw_file_preserved is not None:
            st.code(result.raw_file_preserved, language="text")
        elif result.utf8_valid is False:
            st.warning(
                "Invalid UTF-8 bytes are identified by File SHA-256 above and not retained verbatim; "
                "lossy preview shown below."
            )
            st.code(result.lossy_file_preview or "", language="text")
        else:
            st.warning(
                "Raw file text was omitted because upload size exceeded limits; File SHA-256 "
                "identifies the exact uploaded bytes."
            )

    st.space("small")
    st.markdown("**Accepted conversations**")
    accepted_df = build_accepted_dataframe(result)
    if accepted_df.empty:
        st.warning("Zero records passed schema and provenance validation in this batch.")
    else:
        st.dataframe(
            accepted_df,
            hide_index=True,
            column_order=[
                "record_index",
                "call_id",
                "domain",
                "jurisdiction",
                "turns",
                "events",
                "auth_state",
                "consent_state",
                "ignored_claims",
                "file_sha256_short",
            ],
            alt="Accepted voice agent conversations with boundary-derived trust states",
        )

    st.space("small")
    st.markdown("**Quarantined / rejected records**")
    rejected_df = build_rejected_dataframe(result)
    if rejected_df.empty:
        st.caption("Zero records quarantined in this batch.")
    else:
        st.dataframe(
            rejected_df,
            hide_index=True,
            column_order=[
                "record_index",
                "source_line",
                "call_id_hint",
                "error_codes",
                "evidence_kind",
                "record_sha256_short",
            ],
            alt="Quarantined records rejected fail-closed during schema or limit enforcement",
        )
        with st.container(border=True):
            selected_idx = st.selectbox(
                "Inspect quarantined record evidence",
                options=[r.record_index for r in result.rejected],
                format_func=lambda idx: (
                    f"Record #{idx}"
                    + (
                        f" (line {next(r.source_line for r in result.rejected if r.record_index == idx)})"
                        if next(r.source_line for r in result.rejected if r.record_index == idx) is not None
                        else ""
                    )
                ),
                key="workbench_quarantine_idx",
            )
            rej = next(r for r in result.rejected if r.record_index == selected_idx)
            ev = rej.record_evidence
            st.caption(
                f"File SHA-256: `{ev.file_sha256}` · Evidence kind: `{ev.evidence_kind}`"
            )
            for err in rej.errors:
                st.error(f"**{err.code}** (`{err.field}`): {err.message}")
            if ev.exact_record_text is not None:
                st.caption(f"Exact record source (SHA-256: `{ev.exact_record_sha256}`)")
                st.code(ev.exact_record_text, language="text")
            elif ev.evidence_kind == "invalid_utf8_bytes":
                st.warning(
                    "Invalid UTF-8 bytes are identified by File SHA-256 above and not retained in recoverable form."
                )
                st.code(ev.lossy_preview_text or "", language="text")
            elif ev.evidence_kind == "oversized_input_rejected":
                st.warning("Input exceeded configured size limit; only File SHA-256 is retained.")
            else:
                st.caption("Re-serialized JSON element:")
                st.code(ev.re_serialized_json or "", language="json")
