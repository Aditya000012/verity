"""Policy Explorer — readable declarative policy catalogue and rule inspection."""

from __future__ import annotations

import streamlit as st

from verity.config import Settings
from verity.dashboard.components import render_workspace_header
from verity.dashboard.presenters import build_policy_packs_dataframe, build_policy_rules_dataframe
from verity.dashboard.services import load_available_packs
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult

settings = Settings()
result: ValidationResult | None = st.session_state.get("last_result")
batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")

render_workspace_header(
    "Policy Packs",
    "Inspect declarative JSON policy packs, applicability metadata, and deterministic rule configurations.",
    section="Trust & Compliance",
    result=result,
    batch_audit=batch_audit,
)

all_packs, pack_err = load_available_packs(settings, enabled_only=False)
if pack_err:
    st.error(f"Failed to load policy packs: {pack_err}")
elif not all_packs:
    st.warning("No JSON policy packs found in configured policy directory.")
else:
    st.markdown("**Registered policy packs**")
    st.dataframe(
        build_policy_packs_dataframe(all_packs),
        hide_index=True,
        column_order=[
            "pack_id",
            "version",
            "enabled",
            "domain",
            "jurisdiction",
            "classification",
            "enabled_rules",
            "total_rules",
            "description",
        ],
        alt="Registered declarative policy packs with applicability domains, jurisdictions, and rule counts",
    )

    st.space("small")
    chosen_pack_id = st.selectbox(
        "Inspect pack rules",
        options=[p.pack_id for p in all_packs],
        format_func=lambda pid: next(
            f"{p.pack_id}@{p.version} ({p.domain} / {p.jurisdiction})"
            for p in all_packs
            if p.pack_id == pid
        ),
        key="policy_explorer_pack_id",
    )
    pack = next(p for p in all_packs if p.pack_id == chosen_pack_id)

    with st.container(horizontal=True, gap="large"):
        st.metric("Pack ID", pack.pack_id, width="content")
        st.metric("Domain", pack.domain, width="content")
        st.metric("Jurisdiction", pack.jurisdiction, width="content")
        st.metric("Status", "Enabled" if pack.enabled else "Disabled", width="content")
    st.caption(f"`v{pack.version}` · `{pack.policy_classification}` · {pack.description}")

    rules_df = build_policy_rules_dataframe(pack)
    st.dataframe(
        rules_df,
        hide_index=True,
        column_order=[
            "rule_id",
            "version",
            "enabled",
            "severity",
            "category",
            "rule_type",
            "applicability",
            "description",
        ],
        alt="Rules defined inside the selected policy pack",
    )

    chosen_rule_id = st.selectbox(
        "Inspect rule configuration",
        options=[r.rule_id for r in pack.rules],
        format_func=lambda rid: next(
            f"{r.rule_id} — {r.name} ({r.severity.value})"
            for r in pack.rules
            if r.rule_id == rid
        ),
        key="policy_explorer_rule_id",
    )
    chosen_rule = next(r for r in pack.rules if r.rule_id == chosen_rule_id)
    with st.expander(f"Declarative config: `{chosen_rule.rule_id}` (`{chosen_rule.rule_type.value}`)", expanded=False):
        st.json(chosen_rule.config)
