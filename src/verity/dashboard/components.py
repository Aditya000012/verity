"""VERITY Enterprise Design System — consistent typography, semantic tokens, KPI cards, charts, and layout primitives."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from verity import __version__
from verity.dashboard.presenters import count_indeterminate_calls
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult
from verity.storage import AuditRepository, StorageError

# Restrained enterprise semantic tokens paired with icons and text labels.
SEMANTIC_COLORS: dict[str, str] = {
    "clean": "#15803D",
    "healthy": "#15803D",
    "violating": "#B91C1C",
    "critical": "#B91C1C",
    "high": "#C2410C",
    "indeterminate": "#A16207",
    "medium": "#A16207",
    "quarantined": "#64748B",
    "neutral": "#475569",
    "primary": "#1D4ED8",
}

SEVERITY_COLORS: dict[str, str] = {
    "critical": SEMANTIC_COLORS["critical"],
    "high": SEMANTIC_COLORS["high"],
    "medium": SEMANTIC_COLORS["medium"],
    "low": SEMANTIC_COLORS["primary"],
    "informational": SEMANTIC_COLORS["quarantined"],
}

OUTCOME_COLORS: dict[str, str] = {
    "Clean": SEMANTIC_COLORS["clean"],
    "Violating": SEMANTIC_COLORS["violating"],
    "Indeterminate": SEMANTIC_COLORS["indeterminate"],
    "Quarantined": SEMANTIC_COLORS["quarantined"],
}


def render_empty_state(
    title: str,
    message: str,
    *,
    icon: str = ":material/inbox:",
    hint: str | None = None,
) -> None:
    """Render a consistent bordered empty state avoiding blank sections or silent zeroes."""
    with st.container(border=True):
        st.markdown(f"**{icon} {title}**")
        st.write(message)
        if hint:
            st.caption(hint)


def render_status_badge(
    label: str,
    *,
    tone: str = "neutral",
    icon: str | None = None,
) -> None:
    """Render an accessible status pill pairing icon + text + restrained semantic hue."""
    color_map = {
        "clean": "green",
        "healthy": "green",
        "violating": "red",
        "error": "red",
        "warning": "orange",
        "indeterminate": "orange",
        "info": "blue",
        "neutral": "gray",
    }
    st.badge(label, icon=icon, color=color_map.get(tone, "gray"))


def render_workspace_header(
    title: str,
    subtitle: str,
    *,
    section: str | None = None,
    result: ValidationResult | None = None,
    batch_audit: BatchAuditResult | None = None,
) -> None:
    """Render enterprise page header with breadcrumb context, purpose caption, and active batch state."""
    if section:
        st.caption(f"VERITY Workspace  /  {section}  /  {title}")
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
        st.metric(
            "Total Records",
            result.total_records,
            border=True,
            width="content",
            help="Total lines or objects inspected in the active uploaded or sample batch.",
        )
        st.metric(
            "Accepted",
            result.accepted_count,
            border=True,
            width="content",
            help="Validated records admitted under UNVERIFIED_CLIENT provenance isolation.",
        )
        st.metric(
            "Quarantined (Rejected)",
            result.rejected_count,
            border=True,
            width="content",
            help="Records failing schema, UTF-8, timestamp, size, or duplicate call_id bounds.",
        )
        if batch_audit is not None:
            indet = count_indeterminate_calls(batch_audit)
            clean_confirmed = max(0, batch_audit.clean_count - indet)
            st.metric(
                "Clean Calls",
                clean_confirmed,
                border=True,
                width="content",
                help="Accepted calls passing all applicable packs with zero findings or errors.",
            )
            st.metric(
                "Violating Calls",
                batch_audit.violating_count,
                border=True,
                width="content",
                help="Accepted calls emitting one or more DETECTED or POTENTIAL_VIOLATION findings.",
            )
            st.metric(
                "Indeterminate Calls",
                indet,
                border=True,
                width="content",
                help="Calls lacking required grounding/ASR certainty without confirmed violation.",
            )
            st.metric(
                "Total Findings",
                batch_audit.total_findings,
                border=True,
                width="content",
                help="Total individual evidence-linked findings generated across evaluated calls.",
            )
            st.metric(
                "Eval Errors",
                batch_audit.total_evaluation_errors,
                border=True,
                width="content",
                help="Isolated rule execution failures; calls with errors are never reported clean.",
            )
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
    x_label: str | None = None,
    y_label: str | None = None,
    value_unit: str = "",
    color_col: str | None = None,
    color_map: dict[str, str] | None = None,
    height: int = 260,
) -> None:
    """Render an understated light-mode bar chart matching VERITY enterprise surfaces."""
    st.markdown(f"**{title}**")
    if df.empty:
        render_empty_state(
            "No chart data available",
            f"No measurements available to plot {title.lower()}.",
            icon=":material/bar_chart:",
        )
        return
    if color_col and color_map:
        fig = px.bar(df, x=x, y=y, color=color_col, color_discrete_map=color_map)
        fig.update_layout(showlegend=False)
    else:
        fig = px.bar(df, x=x, y=y, color_discrete_sequence=[SEMANTIC_COLORS["primary"]])
    unit_suffix = f" {value_unit}".rstrip()
    fig.update_layout(
        height=height,
        paper_bgcolor="#FFFFFF",
        plot_bgcolor="#FFFFFF",
        font=dict(color="#334155", size=12),
        margin=dict(t=12, b=32, l=42, r=12),
        xaxis=dict(
            title=x_label,
            showgrid=False,
            linecolor="#E2E8F0",
            tickfont=dict(size=11),
        ),
        yaxis=dict(
            title=y_label,
            showgrid=True,
            gridcolor="#F1F5F9",
            zerolinecolor="#E2E8F0",
            rangemode="tozero",
        ),
    )
    fig.update_traces(
        marker_line_width=0,
        hovertemplate=f"%{{x}}: %{{y}}{unit_suffix}<extra></extra>",
    )
    st.plotly_chart(
        fig,
        width="stretch",
        config={"displayModeBar": False},
        alt=alt,
    )
