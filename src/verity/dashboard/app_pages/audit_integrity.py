"""Audit Integrity — tamper-evident hash-chain verification, event ledger, and audit reconstruction."""

from __future__ import annotations

import streamlit as st

from verity.config import Settings
from verity.dashboard.components import render_chain_verification_controls, render_workspace_header
from verity.dashboard.presenters import (
    build_audit_events_dataframe,
    build_call_trace_steps_dataframe,
    build_call_traces_dataframe,
    build_findings_dataframe,
    build_history_runs_dataframe,
    build_stored_conversations_dataframe,
    build_stored_findings_dataframe,
)
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult
from verity.storage import AuditRepository, StorageError

settings = Settings()
result: ValidationResult | None = st.session_state.get("last_result")
batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")
repo = AuditRepository(settings.db_path)

render_workspace_header(
    "Audit Integrity",
    "Verify the canonical SHA-256 event hash chain and inspect immutable historical audit snapshots.",
    section="Trust & Compliance",
    result=result,
    batch_audit=batch_audit,
)

st.warning(
    "SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers and SHA-256 `verity-hash-v1` chaining provide "
    "**local tamper-evident verification**. They do **not** guarantee absolute immutability against a "
    "privileged attacker with direct filesystem or SQLite administrative access; production durability "
    "requires exporting signed checkpoints to remote WORM or KMS-backed storage.",
    title="Scope of local tamper-evident storage",
    icon=":material/shield_lock:",
)
st.caption(f"SQLite WAL store: `{repo.db_path}`")

render_chain_verification_controls(repo, button_key="integrity_verify_btn")

if not repo.db_path.exists():
    st.info(
        "No SQLite database exists yet at the configured path. Run an audit with persistence enabled to initialize history.",
        icon=":material/database:",
    )
else:
    try:
        runs = repo.list_audit_runs(limit=100)
        events = repo.list_events(limit=100)
    except StorageError as exc:
        st.error(f"Could not query persisted audit storage: {exc}")
        runs = []
        events = []

    with st.container(horizontal=True, gap="large"):
        st.metric("Stored Audit Runs", len(runs), width="content")
        st.metric("Listed Chain Events", len(events), width="content")
        st.metric("Latest Sequence ID", events[-1].seq_id if events else 0, width="content")

    if events:
        st.space("small")
        st.markdown("**Hash-chained event sequence ledger (`audit_events`)**")
        st.dataframe(
            build_audit_events_dataframe(events),
            hide_index=True,
            column_config={
                "seq_id": st.column_config.NumberColumn("Seq", width="small"),
                "event_type": st.column_config.TextColumn("Event Type", width="medium"),
                "event_hash_short": st.column_config.TextColumn("Event Hash", width="small"),
                "prev_hash_short": st.column_config.TextColumn("Prev Hash", width="small"),
            },
            alt="Canonical SHA-256 hash-chained audit events ordered monotonically by seq_id",
        )

    if not runs:
        st.caption("Database initialized; zero persisted audit runs stored yet.")
    else:
        st.space("small")
        st.markdown("**Stored audit runs**")
        st.dataframe(
            build_history_runs_dataframe(runs),
            hide_index=True,
            alt="Persisted audit runs stored in local SQLite storage",
        )

        selected_audit_id = st.selectbox(
            "Reconstruct stored audit snapshot",
            options=[r.audit_id for r in runs],
            format_func=lambda aid: next(
                f"{r.audit_id} — {r.overall_status} ({r.total_findings} findings, {r.evaluated_at_utc.isoformat()})"
                for r in runs
                if r.audit_id == aid
            ),
            key="integrity_selected_audit_id",
        )
        try:
            stored_record = repo.get_audit_run(selected_audit_id)
        except StorageError as exc:
            st.error(f"Could not reconstruct stored audit {selected_audit_id!r}: {exc}")
            stored_record = None

        if stored_record is not None:
            if stored_record.batch is not None:
                st.caption(
                    f"Historical snapshot (not re-evaluated) · Batch `{stored_record.batch.batch_id}` · "
                    f"File SHA-256 `{stored_record.batch.file_sha256}` · "
                    f"Accepted `{stored_record.batch.accepted_count}` / Rejected `{stored_record.batch.rejected_count}`"
                )
            st.dataframe(
                build_stored_conversations_dataframe(stored_record),
                hide_index=True,
                alt="Reconstructed conversation audit outcomes for selected persisted run",
            )

            stored_findings_df = build_stored_findings_dataframe(stored_record)
            if stored_findings_df.empty:
                st.success("Zero findings stored for this audit run.")
            else:
                st.space("small")
                st.markdown("**Stored findings & evidence references**")
                st.dataframe(
                    stored_findings_df,
                    hide_index=True,
                    column_order=["finding_id", "call_id", "severity", "rule_id", "title", "turns"],
                    alt="Stored findings for selected audit run",
                )
                all_stored = [f for cr in stored_record.conversation_results for f in cr.findings]
                chosen_fid = st.selectbox(
                    "Inspect stored finding evidence",
                    options=[f.finding_id for f in all_stored],
                    format_func=lambda fid: next(
                        f"{f.finding_id} — {f.call_id} / {f.rule_id} ({f.severity.value})"
                        for f in all_stored
                        if f.finding_id == fid
                    ),
                    key="integrity_stored_finding_selector",
                )
                sf = next(f for f in all_stored if f.finding_id == chosen_fid)
                with st.container(border=True):
                    st.markdown(f"**{sf.title}** (`{sf.rule_id}@{sf.rule_version}`)")
                    st.write(sf.explanation)
                    if sf.excerpts:
                        for ex in sf.excerpts:
                            st.code(ex, language="text")
                    with st.expander("Stored evidence references", expanded=False):
                        st.json([ref.model_dump(mode="json") for ref in sf.evidence_references])

    st.space("medium")
    st.markdown("**10-stage streaming call traceability (`call_trace_lifecycle`)**")
    try:
        call_traces = repo.list_call_traces(limit=50)
    except StorageError as exc:
        st.error(f"Could not query call traceability records: {exc}")
        call_traces = []

    if not call_traces:
        st.caption(
            "No streaming or HTTP call lifecycle traces recorded in this database yet. "
            "Submit events via `verity --serve-http` or `ContinuousAuditWorker` to populate 10-stage timelines."
        )
    else:
        st.dataframe(
            build_call_traces_dataframe(call_traces),
            hide_index=True,
            alt="Persisted 10-stage call traceability lifecycle records ordered by update time",
        )
        selected_cid = st.selectbox(
            "Inspect stage timeline for call",
            options=[tr.call_id for tr in call_traces],
            format_func=lambda cid: next(
                f"{tr.call_id} — {tr.current_stage.value} (findings={len(tr.finding_ids)}, conflicts={tr.conflicting_duplicate_count})"
                for tr in call_traces
                if tr.call_id == cid
            ),
            key="integrity_selected_call_trace_id",
        )
        chosen_trace = next(tr for tr in call_traces if tr.call_id == selected_cid)
        st.caption(
            f"Stream: `{chosen_trace.stream_id}` · Channel: `{chosen_trace.source_channel}` · "
            f"Provenance: `{chosen_trace.provenance_tier}` · Audit ID: `{chosen_trace.audit_id or 'pending'}`"
        )
        st.dataframe(
            build_call_trace_steps_dataframe(chosen_trace),
            hide_index=True,
            alt="Ordered chronological stage transition steps for the selected call",
        )
