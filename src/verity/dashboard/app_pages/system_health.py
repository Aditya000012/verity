"""System Health — real persisted SQLite backlog, worker state, latency, and hash-chain metrics."""

from __future__ import annotations

import streamlit as st

from verity.config import Settings
from verity.dashboard.components import (
    render_chain_verification_controls,
    render_empty_state,
    render_status_badge,
    render_workspace_header,
)
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult
from verity.observability import collect_operational_metrics
from verity.storage import AuditRepository, StorageError

settings = Settings()
result: ValidationResult | None = st.session_state.get("last_result")
batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")
repo = AuditRepository(settings.db_path)

render_workspace_header(
    "System Health",
    "Live operational telemetry derived strictly from persisted SQLite WAL tables and hash-chain verification.",
    section="Platform",
    result=result,
    batch_audit=batch_audit,
)

st.caption(
    "Measurements reflect actual SQLite state at `VERITY_DB_PATH` (`verity --metrics`). "
    "No synthetic values or simulated SLAs are invented when no stream worker has run."
)

if st.button("Refresh Operational Metrics", key="syshealth_refresh_btn", icon=":material/refresh:"):
    st.rerun()

if not repo.db_path.exists():
    render_empty_state(
        "Database not initialized yet",
        f"SQLite file does not exist yet at `{repo.db_path}`.",
        icon=":material/database:",
        hint="Persist a batch audit from the sidebar or run `verity --run-sample` / `verity --serve-http` to inspect live metrics.",
    )
else:
    try:
        snap = collect_operational_metrics(repo, verify_integrity=True)
    except StorageError as exc:
        st.error(f"Could not read operational metrics from SQLite: {exc}")
    else:
        chain_valid = snap.audit_integrity_status.get("valid")
        with st.container(horizontal=True, gap="small", vertical_alignment="center"):
            render_status_badge(
                f"Worker: {snap.worker_status}",
                tone="healthy" if snap.worker_status == "running" else "neutral",
                icon=":material/engineering:",
            )
            render_status_badge(
                "Audit Chain VALID" if chain_valid else "Integrity Issue Detected",
                tone="healthy" if chain_valid else "error",
                icon=":material/verified:" if chain_valid else ":material/error:",
            )

        st.space("small")
        with st.grid(4, min_column_width=170, gap="medium"):
            st.metric("Completed Calls", snap.completed_calls, border=True, height="stretch")
            st.metric("Rejected / Failed Calls", snap.rejected_calls + snap.failed_calls, border=True, height="stretch")
            st.metric("Pending Backlog", snap.pending_backlog, border=True, height="stretch")
            st.metric("Dead-Letter Events", snap.dead_letter_events, border=True, height="stretch")
            st.metric("Idempotent Duplicates", snap.duplicate_events, border=True, height="stretch")
            st.metric("Conflicting Replays", snap.conflicting_duplicates, border=True, height="stretch")
            st.metric("Total Findings Stored", snap.total_findings, border=True, height="stretch")
            st.metric(
                "SQLite DB Footprint",
                f"{round(snap.db_size_bytes / (1024 * 1024), 2)} MiB"
                if snap.db_size_bytes >= 1024 * 1024
                else f"{round(snap.db_size_bytes / 1024, 1)} KiB",
                border=True,
                height="stretch",
            )

        lat = snap.end_to_end_latency_ms
        st.space("small")
        c1, c2 = st.columns(2, gap="large")
        with c1:
            with st.container(border=True, height="stretch"):
                st.markdown("**Streaming Worker & Queue Latency**")
                st.table(
                    {
                        "Worker ID": str(snap.worker_id or "none"),
                        "Worker Status": str(snap.worker_status),
                        "Heartbeat (UTC)": str(snap.worker_heartbeat_at_utc.isoformat() if snap.worker_heartbeat_at_utc else "n/a"),
                        "Measured Calls": str(lat.get("sample_count", 0)),
                        "Mean Latency": f"{lat.get('mean_ms', 0.0)} ms",
                        "p50 / p95 / p99": f"{lat.get('p50_ms')} / {lat.get('p95_ms')} / {lat.get('p99_ms')} ms",
                        "Observed Throughput": f"{snap.evaluation_throughput_cps} calls/s",
                    },
                    border="horizontal",
                    alt="Live worker state and streaming call-to-audit latency percentiles",
                )
        with c2:
            with st.container(border=True, height="stretch"):
                st.markdown("**Audit Chain & Stream Checkpoint**")
                st.json(
                    {
                        "audit_integrity_status": snap.audit_integrity_status,
                        "last_successful_checkpoint": snap.last_successful_checkpoint,
                    }
                )

        st.space("small")
        render_chain_verification_controls(repo, button_key="syshealth_verify_btn")
