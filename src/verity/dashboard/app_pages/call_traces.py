"""Call Traces — dedicated 10-stage per-call lifecycle traceability and stream replay inspector."""

from __future__ import annotations

import streamlit as st

from verity.config import Settings
from verity.dashboard.components import render_empty_state, render_status_badge, render_workspace_header
from verity.dashboard.presenters import build_call_trace_steps_dataframe, build_call_traces_dataframe
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult
from verity.storage import AuditRepository, StorageError

settings = Settings()
result: ValidationResult | None = st.session_state.get("last_result")
batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")
repo = AuditRepository(settings.db_path)

render_workspace_header(
    "Call Traces",
    "Track end-to-end 10-stage per-call progression, duplicate/conflict isolation, and audit linkage from SQLite ingress.",
    section="Monitoring",
    result=result,
    batch_audit=batch_audit,
)

st.info(
    "Each row comes strictly from persisted `call_trace_lifecycle` records updated atomically alongside queue "
    "acknowledgments and batch commits during continuous worker or HTTP ingestion.",
    title="Continuous call traceability source",
    icon=":material/timeline:",
)

if not repo.db_path.exists():
    render_empty_state(
        "No call-trace database initialized yet",
        f"No SQLite database exists at `{repo.db_path}`.",
        icon=":material/database:",
        hint="Start the HTTP + worker daemon (`verity --serve-http`) or run a streaming benchmark to populate 10-stage call traces.",
    )
else:
    try:
        traces = repo.list_call_traces(limit=200)
    except StorageError as exc:
        st.error(f"Could not query call traceability records: {exc}")
        traces = []

    if not traces:
        render_empty_state(
            "Zero streaming call traces persisted yet",
            "Batch uploads (`Audit Workbench`) persist under `audit_runs`, whereas incremental HTTP/worker calls populate `call_trace_lifecycle`.",
            icon=":material/stream:",
            hint="Run `verity --serve-http` or `verity --benchmark-sustained` and query `verity --trace-call <call_id>`.",
        )
    else:
        stage_opts = sorted({t.current_stage.value for t in traces})
        selected_stages = st.multiselect(
            "Filter by lifecycle stage",
            options=stage_opts,
            default=stage_opts,
            key="ct_stage_filter",
        )
        filtered = [t for t in traces if not selected_stages or t.current_stage.value in selected_stages]

        completed_n = sum(1 for t in filtered if t.current_stage.value == "completed")
        failed_n = sum(1 for t in filtered if t.current_stage.value in {"failed", "rejected"})
        conflict_n = sum(t.conflicting_duplicate_count for t in filtered)
        retry_n = sum(t.retry_count for t in filtered)

        with st.container(horizontal=True, gap="medium"):
            st.metric("Tracked Calls", len(filtered), border=True, width="content")
            st.metric("Completed Calls", completed_n, border=True, width="content")
            st.metric("Failed / Rejected", failed_n, border=True, width="content")
            st.metric("Retries Recorded", retry_n, border=True, width="content")
            st.metric("Conflicting Replays", conflict_n, border=True, width="content")

        st.space("small")
        st.markdown("**Persisted call lifecycle ledger (`call_trace_lifecycle`)**")
        st.dataframe(
            build_call_traces_dataframe(filtered),
            hide_index=True,
            alt="10-stage call traceability summary table with retries, duplicates, conflicts, and linked audit_id",
        )

        if filtered:
            chosen_cid = st.selectbox(
                "Inspect chronological stage transitions for call",
                options=[t.call_id for t in filtered],
                format_func=lambda cid: next(
                    f"{t.call_id} — {t.current_stage.value} ({len(t.finding_ids)} findings, {len(t.stage_history)} steps)"
                    for t in filtered
                    if t.call_id == cid
                ),
                key="ct_selected_call_id",
            )
            tr = next(t for t in filtered if t.call_id == chosen_cid)
            with st.container(border=True):
                with st.container(horizontal=True, vertical_alignment="center"):
                    st.markdown(f"#### `{tr.call_id}`")
                    tone = (
                        "clean"
                        if tr.current_stage.value == "completed"
                        else ("error" if tr.current_stage.value in {"failed", "rejected"} else "warning")
                    )
                    render_status_badge(tr.current_stage.value, tone=tone, icon=":material/label:")
                st.caption(
                    f"Stream: `{tr.stream_id}` · Source Channel: `{tr.source_channel}` · "
                    f"Provenance Tier: `{tr.provenance_tier}` · Audit ID: `{tr.audit_id or 'pending'}` · "
                    f"Batch ID: `{tr.batch_id or 'pending'}`"
                )
                if tr.failure_category or tr.failure_reason:
                    st.error(f"Failure / Rejection [{tr.failure_category}]: {tr.failure_reason}")
                st.markdown("**Applicable vs. Inapplicable Policy Packs**")
                st.caption(
                    f"Applicable: `{tr.applicable_packs or ['none']}` · "
                    f"Inapplicable: `{tr.inapplicable_packs or ['none']}` · "
                    f"Findings: `{tr.finding_ids or ['none']}`"
                )
                st.dataframe(
                    build_call_trace_steps_dataframe(tr),
                    hide_index=True,
                    alt="Ordered chronological stage transition history for the selected call",
                )
