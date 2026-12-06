"""Findings Explorer — filterable, sortable investigation table with dedicated evidence inspection."""

from __future__ import annotations

import streamlit as st

from verity.dashboard.components import render_workspace_header
from verity.dashboard.presenters import (
    build_findings_dataframe,
    export_batch_audit_json,
    export_findings_csv,
    filter_findings,
    sort_findings,
)
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult

result: ValidationResult | None = st.session_state.get("last_result")
batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")

render_workspace_header(
    "Findings Explorer",
    "Filter, sort, and inspect evidence-linked policy violations and export validated audit artifacts.",
    section="Monitoring",
    result=result,
    batch_audit=batch_audit,
)

if batch_audit is None:
    st.info(
        "No policy audit has run on the current batch yet. Trigger **Run Policy Audit** in the sidebar to populate findings.",
        icon=":material/search:",
    )
else:
    all_findings = filter_findings(batch_audit)
    if not all_findings:
        st.success(
            "Zero policy or invariant findings were emitted in this audit run.",
            icon=":material/verified:",
        )
        st.download_button(
            "Export Full Audit JSON",
            data=export_batch_audit_json(batch_audit),
            file_name=f"{batch_audit.audit_id}.json",
            mime="application/json",
            icon=":material/data_object:",
        )
    else:
        sev_opts = sorted({f.severity.value for f in all_findings})
        cat_opts = sorted({f.category.value for f in all_findings})
        rule_opts = sorted({f.rule_id for f in all_findings})
        call_opts = sorted({f.call_id for f in all_findings})

        with st.grid(4, min_column_width=160, gap="small"):
            chosen_sevs = st.multiselect(
                "Severity", options=sev_opts, key="fx_filter_sev", persist_state="session"
            )
            chosen_cats = st.multiselect(
                "Category", options=cat_opts, key="fx_filter_cat", persist_state="session"
            )
            chosen_rules = st.multiselect(
                "Rule ID", options=rule_opts, key="fx_filter_rule", persist_state="session"
            )
            chosen_calls = st.multiselect(
                "Call ID", options=call_opts, key="fx_filter_call", persist_state="session"
            )

        valid_sevs = [x for x in chosen_sevs if x in sev_opts]
        valid_cats = [x for x in chosen_cats if x in cat_opts]
        valid_rules = [x for x in chosen_rules if x in rule_opts]
        valid_calls = [x for x in chosen_calls if x in call_opts]

        with st.container(horizontal=True, vertical_alignment="bottom", gap="small"):
            sort_by = st.selectbox(
                "Sort by",
                options=["severity", "rule_id", "call_id", "category", "finding_id"],
                key="fx_sort_by",
                persist_state="session",
                width=180,
            )
            sort_order = st.segmented_control(
                "Order",
                options=["Ascending", "Descending"],
                default="Ascending",
                required=True,
                key="fx_sort_order",
                persist_state="session",
                width="content",
            )

            filtered = filter_findings(
                batch_audit,
                severities=valid_sevs or None,
                categories=valid_cats or None,
                rule_ids=valid_rules or None,
                call_ids=valid_calls or None,
            )
            ordered = sort_findings(
                filtered,
                sort_by=sort_by,  # type: ignore[arg-type]
                descending=(sort_order == "Descending"),
            )

            st.download_button(
                "Export CSV",
                data=export_findings_csv(ordered),
                file_name=f"{batch_audit.audit_id}_findings.csv",
                mime="text/csv",
                width="content",
                icon=":material/table_view:",
            )
            st.download_button(
                "Export JSON",
                data=export_batch_audit_json(batch_audit),
                file_name=f"{batch_audit.audit_id}.json",
                mime="application/json",
                width="content",
                icon=":material/data_object:",
            )

        st.caption(f"Showing **{len(ordered)}** of **{len(all_findings)}** findings in `{batch_audit.audit_id}`.")
        st.dataframe(
            build_findings_dataframe(ordered),
            hide_index=True,
            column_order=[
                "finding_id",
                "call_id",
                "severity",
                "category",
                "rule_id",
                "rule_version",
                "title",
            ],
            column_config={
                "finding_id": st.column_config.TextColumn("Finding ID", width="small"),
                "call_id": st.column_config.TextColumn("Call ID", width="medium"),
                "severity": st.column_config.TextColumn("Severity", width="small"),
                "category": st.column_config.TextColumn("Category", width="medium"),
                "rule_id": st.column_config.TextColumn("Rule ID", width="small"),
                "rule_version": st.column_config.TextColumn("Version", width="small"),
                "title": st.column_config.TextColumn("Finding Title", width="large"),
            },
            alt="Filtered findings overview; select a finding below for complete evidence details",
        )

        if not ordered:
            st.info("No findings match the current filter selections.")
        else:
            st.space("small")
            with st.container(border=True):
                selected_fid = st.selectbox(
                    "Evidence inspection",
                    options=[f.finding_id for f in ordered],
                    format_func=lambda fid: next(
                        f"{f.finding_id} — {f.call_id} / {f.rule_id} ({f.severity.value})"
                        for f in ordered
                        if f.finding_id == fid
                    ),
                    key="fx_selected_finding",
                )
                chosen = next(f for f in ordered if f.finding_id == selected_fid)
                st.markdown(f"#### {chosen.title}")
                st.caption(
                    f"Severity: `{chosen.severity.value}` · Category: `{chosen.category.value}` · "
                    f"Pack: `{chosen.policy_pack_id}@{chosen.policy_pack_version}` · "
                    f"Rule: `{chosen.rule_id}@{chosen.rule_version}` · "
                    f"Turn indices: `{chosen.turn_indices}` · Event IDs: `{chosen.event_ids}`"
                )
                st.write(chosen.explanation)
                if chosen.excerpts:
                    st.markdown("**Supporting transcript excerpts**")
                    for ex in chosen.excerpts:
                        st.code(ex, language="text")
                with st.expander("Structured evidence references", expanded=False):
                    st.json([ref.model_dump(mode="json") for ref in chosen.evidence_references])
