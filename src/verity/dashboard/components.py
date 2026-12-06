"""Reusable enterprise UI components for consistent typography, charts, and verification."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from verity import __version__
from verity.dashboard.presenters import count_indeterminate_calls
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult
from verity.storage import AuditRepository, StorageError


def render_workspace_header(
    title: str,
    subtitle: str,
    *,
    result: ValidationResult | None = None,
    batch_audit: BatchAuditResult | None = None,
) -> None:
    """Render compact enterprise top bar with page identity and live batch context."""
    with st.container(horizontal=True, vertical_alignment="center"):
        with st.container(gap=None):
            st.markdown(f"## {title}")
            st.caption(subtitle)
        with st.container(horizontal=True, horizontal_alignment="right", width="content"):
            if result is None:
                st.badge("No active batch", icon=":material/inbox:", color="gray")
            elif batch_audit is None:
                st.badge(
                    f"{result.source_name} · Pending audit",
                    icon=":material/pending_actions:",
                    color="orange",
                )
            elif batch_audit.total_evaluation_errors > 0:
                st.badge(
                    f"{batch_audit.audit_id} · Eval errors",
                    icon=":material/error:",
                    color="red",
                )
            elif batch_audit.total_findings > 0:
                st.badge(
                    f"{batch_audit.audit_id} · {batch_audit.total_findings} findings",
                    icon=":material/policy:",
                    color="blue",
                )
            else:
                st.badge(
                    f"{batch_audit.audit_id} · Clean",
                    icon=":material/verified:",
                    color="green",
                )
            st.badge(f"v{__version__}", color="gray")
    st.space("small")


def render_kpi_strip(result: ValidationResult | None, batch_audit: BatchAuditResult | None) -> None:
    """Render responsive metric row distinguishing clean, violating, indeterminate, and quarantined outcomes."""
    if result is None:
        return
    with st.container(horizontal=True, gap="medium"):
        st.metric("Total Records", result.total_records, border=True, width="content")
        st.metric("Accepted", result.accepted_count, border=True, width="content")
        st.metric("Quarantined (Rejected)", result.rejected_count, border=True, width="content")
        if batch_audit is not None:
            indet = count_indeterminate_calls(batch_audit)
            clean_confirmed = max(0, batch_audit.clean_count - indet)
            st.metric("Clean Calls", clean_confirmed, border=True, width="content")
            st.metric("Violating Calls", batch_audit.violating_count, border=True, width="content")
            st.metric("Indeterminate Calls", indet, border=True, width="content")
            st.metric("Total Findings", batch_audit.total_findings, border=True, width="content")
            st.metric("Eval Errors", batch_audit.total_evaluation_errors, border=True, width="content")
        else:
            st.metric("Clean Calls", "-", border=True, width="content")
            st.metric("Violating Calls", "-", border=True, width="content")
            st.metric("Indeterminate Calls", "-", border=True, width="content")
            st.metric("Total Findings", "-", border=True, width="content")
            st.metric("Eval Errors", "-", border=True, width="content")


def render_chain_verification_controls(repo: AuditRepository, *, button_key: str) -> None:
    """Shared tamper-evident chain verification trigger and outcome bar."""
    with st.container(horizontal=True, vertical_alignment="center", gap="medium"):
        verify_clicked = st.button(
            "Verify Audit Log Integrity",
            width="content",
            key=button_key,
            icon=":material/verified_user:",
        )
        status_slot = st.container()
    if verify_clicked:
        if not repo.db_path.exists():
            status_slot.warning(f"Database file does not exist yet at `{repo.db_path}`.")
        else:
            try:
                st.session_state["last_chain_verification"] = repo.verify_audit_log()
            except StorageError as exc:
                status_slot.error(f"Verification failed due to storage error: {exc}")

    ver = st.session_state.get("last_chain_verification")
    if ver is not None:
        if ver.valid:
            status_slot.success(
                f"Chain VALID ({ver.events_checked} event(s) verified, "
                f"version={ver.hash_version}, tip={ver.tip_hash[:16]}...)",
                icon=":material/verified:",
            )
        else:
            status_slot.error(
                f"CORRUPTION DETECTED [{ver.failure_category}] at seq_id={ver.first_failing_seq_id}: "
                f"{ver.message}",
                icon=":material/dangerous:",
            )


def render_clean_bar_chart(
    df: pd.DataFrame,
    *,
    x: str,
    y: str,
    title: str,
    alt: str,
    color_col: str | None = None,
    color_map: dict[str, str] | None = None,
    height: int = 260,
) -> None:
    """Render an understated light-mode bar chart matching VERITY enterprise surfaces."""
    st.markdown(f"**{title}**")
    if color_col and color_map:
        fig = px.bar(df, x=x, y=y, color=color_col, color_discrete_map=color_map)
        fig.update_layout(showlegend=False)
    else:
        fig = px.bar(df, x=x, y=y, color_discrete_sequence=["#1D4ED8"])
    fig.update_layout(
        height=height,
        paper_bgcolor="#FFFFFF",
        plot_bgcolor="#FFFFFF",
        font=dict(color="#334155", size=12),
        margin=dict(t=10, b=28, l=32, r=12),
        xaxis=dict(title=None, showgrid=False, linecolor="#E2E8F0", tickfont=dict(size=11)),
        yaxis=dict(
            title=None,
            showgrid=True,
            gridcolor="#F1F5F9",
            zerolinecolor="#E2E8F0",
            rangemode="tozero",
        ),
    )
    fig.update_traces(
        marker_line_width=0,
        hovertemplate="%{x}: %{y}<extra></extra>",
    )
    st.plotly_chart(
        fig,
        width="stretch",
        config={"displayModeBar": False},
        alt=alt,
    )
