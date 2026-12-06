"""Overview workspace — executive audit activity, severity distribution, and quick verification."""

from __future__ import annotations

import streamlit as st

from verity.config import Settings
from verity.dashboard.components import (
    render_chain_verification_controls,
    render_clean_bar_chart,
    render_kpi_strip,
    render_workspace_header,
)
from verity.dashboard.presenters import (
    build_audit_conversations_dataframe,
    build_batch_outcome_counts_dataframe,
    build_evaluation_errors_dataframe,
    build_history_runs_dataframe,
    build_rule_counts_dataframe,
    build_severity_counts_dataframe,
    filter_findings,
)
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult
from verity.storage import AuditRepository, PersistAuditOutcome, StorageError

_OUTCOME_CHART_COLORS = {
    "Clean": "#15803D",
    "Violating": "#B91C1C",
    "Indeterminate": "#A16207",
    "Quarantined": "#64748B",
}

_SEVERITY_CHART_COLORS = {
    "critical": "#B91C1C",
    "high": "#C2410C",
    "medium": "#A16207",
    "low": "#1D4ED8",
    "informational": "#64748B",
}

settings = Settings()
result: ValidationResult | None = st.session_state.get("last_result")
batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")
persist_outcome: PersistAuditOutcome | None = st.session_state.get("last_persist")

render_workspace_header(
    "Overview",
    "Executive command center answering what has been processed, what outcomes/violations occurred, what remains indeterminate, and whether SQLite audit integrity is healthy.",
    section="Command Center",
    result=result,
    batch_audit=batch_audit,
)

render_kpi_strip(result, batch_audit)

repo = AuditRepository(settings.db_path)
recent_runs = []
history_error: str | None = None
if repo.db_path.exists():
    try:
        recent_runs = repo.list_audit_runs(limit=10)
    except StorageError as exc:
        history_error = str(exc)

if result is None:
    st.info(
        "Upload a `.json` or `.jsonl` transcript batch or select a sample batch in the sidebar, "
        "click **Load Sample Batch**, then run **Run Policy Audit**.",
        icon=":material/upload_file:",
    )
elif batch_audit is None:
    st.info(
        f"Batch `{result.batch_id}` ({result.source_name}) is staged: "
        f"{result.accepted_count} accepted, {result.rejected_count} quarantined. "
        "Select policy packs in the sidebar and click **Run Policy Audit**.",
        icon=":material/pending_actions:",
    )
else:
    persist_note = (
        f"Persisted (`{persist_outcome.status}`, chain tip `{persist_outcome.latest_chain_hash[:12]}...`)"
        if persist_outcome is not None
        else "Not persisted (--no-persist)"
    )
    packs_note = ", ".join(
        f"`{p['pack_id']}@{p['version']}`" for p in batch_audit.policy_packs_used
    )
    st.caption(
        f"Audit `{batch_audit.audit_id}` · Evaluated `{batch_audit.evaluated_at_utc.isoformat()}` · "
        f"Packs: {packs_note} · {persist_note}"
    )

    if batch_audit.total_evaluation_errors > 0:
        st.error(
            f"{batch_audit.total_evaluation_errors} rule execution error(s) occurred; "
            "affected conversations are never reported as clean.",
            icon=":material/error:",
        )
        st.dataframe(
            build_evaluation_errors_dataframe(batch_audit),
            hide_index=True,
            alt="Rule execution errors encountered during evaluation",
        )

    all_findings = filter_findings(batch_audit)
    if not all_findings:
        if batch_audit.total_evaluation_errors == 0:
            st.success(
                "All audited conversations completed with zero policy or invariant violations.",
                icon=":material/verified:",
            )
    else:
        st.space("small")
        chart_grid = st.grid(3, min_column_width=240, gap="large")
        with chart_grid.cell():
            outcome_df = build_batch_outcome_counts_dataframe(result, batch_audit)
            render_clean_bar_chart(
                outcome_df,
                x="outcome",
                y="count",
                title="Batch outcome breakdown",
                x_label="Outcome bucket",
                y_label="Calls / Records",
                value_unit="calls",
                color_col="outcome",
                color_map=_OUTCOME_CHART_COLORS,
                alt="Count of Clean, Violating, Indeterminate, and Quarantined conversations",
            )
        with chart_grid.cell():
            sev_df = build_severity_counts_dataframe(all_findings)
            render_clean_bar_chart(
                sev_df,
                x="severity",
                y="count",
                title="Findings by severity",
                x_label="Severity level",
                y_label="Findings",
                value_unit="findings",
                color_col="severity",
                color_map=_SEVERITY_CHART_COLORS,
                alt="Severity distribution of findings in the active audit",
            )
        with chart_grid.cell():
            rule_df = build_rule_counts_dataframe(all_findings)
            render_clean_bar_chart(
                rule_df,
                x="rule_id",
                y="count",
                title="Top triggered rules",
                x_label="Rule ID",
                y_label="Triggers",
                value_unit="triggers",
                alt="Triggered rule counts sorted in descending order",
            )

    conv_df = build_audit_conversations_dataframe(batch_audit)
    if not conv_df.empty:
        st.space("small")
        st.markdown("**Audited conversations**")
        st.dataframe(
            conv_df,
            hide_index=True,
            column_config={
                "outcome": st.column_config.TextColumn("Outcome", width="medium"),
                "findings_count": st.column_config.NumberColumn("Findings", format="%d"),
                "indeterminate_findings": st.column_config.NumberColumn("Indet.", format="%d"),
                "evaluation_errors": st.column_config.NumberColumn("Eval errors", format="%d"),
            },
            alt="Per-conversation audit outcomes, indeterminate findings, and applicable policy packs",
        )

st.space("medium")
st.markdown("**Persisted SQLite operational state & integrity check**")
if repo.db_path.exists():
    try:
        op_snap = repo.get_operational_metrics(verify_integrity=False)
        with st.container(horizontal=True, gap="medium"):
            st.metric("Stored Completed Calls", op_snap.completed_calls, border=True, width="content")
            st.metric("Pending Queue Backlog", op_snap.pending_backlog, border=True, width="content")
            st.metric("Idempotent Duplicates", op_snap.duplicate_events, border=True, width="content")
            st.metric("Conflicting Replays", op_snap.conflicting_duplicates, border=True, width="content")
            st.metric("Stream Worker Status", op_snap.worker_status, border=True, width="content")
    except StorageError as exc:
        st.warning(f"Could not read live operational metrics snapshot: {exc}")

render_chain_verification_controls(repo, button_key="overview_verify_btn")

if history_error:
    st.error(f"Could not read persisted audit history: {history_error}")
elif not recent_runs:
    st.caption(f"No persisted audit runs recorded yet at `{repo.db_path}`.")
else:
    st.dataframe(
        build_history_runs_dataframe(recent_runs),
        hide_index=True,
        column_order=[
            "audit_id",
            "source_name",
            "overall_status",
            "conversations",
            "clean",
            "violating",
            "findings",
            "evaluated_at_utc",
        ],
        alt="Most recent persisted audit runs stored in local SQLite WAL",
    )
