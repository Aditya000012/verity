"""Evaluation Lab — Phase 5 confusion matrices, applicability exclusions, and SHA-256 provenance."""

from __future__ import annotations

import streamlit as st

from verity.config import Settings
from verity.dashboard.components import render_workspace_header
from verity.dashboard.presenters import (
    build_ambiguous_outcomes_dataframe,
    build_confusion_metrics_dataframe,
)
from verity.dashboard.services import evaluate_split_cached
from verity.detection import BatchAuditResult
from verity.ingestion.models import ValidationResult

settings = Settings()
result: ValidationResult | None = st.session_state.get("last_result")
batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")

render_workspace_header(
    "Evaluation Lab",
    "Read-only Phase 5 metrics over development, validation, and procedural final-test splits.",
    result=result,
    batch_audit=batch_audit,
)

st.info(
    "Synthetic and procedural corpora measure deterministic behavior over explicitly modeled scenarios. "
    "They do **not** constitute proof of production recall, universal safety, or legal compliance certification.",
    title="Synthetic evaluation scope",
    icon=":material/science:",
)

split_labels = {
    "final_test": "final_test (60 procedural, seed=20261206)",
    "validation": "validation (52 cases, former heldout)",
    "dev": "dev (52 cases, diagnosis)",
}
chosen_split = st.segmented_control(
    "Evaluation corpus split",
    options=["final_test", "validation", "dev"],
    format_func=lambda s: split_labels[s],
    default="final_test",
    required=True,
    key="eval_lab_split",
)

try:
    report, meta = evaluate_split_cached(chosen_split, str(settings.policy_dir))
except Exception as exc:  # pragma: no cover - defensive UI boundary
    st.error(f"Failed to evaluate split {chosen_split!r}: {exc}")
else:
    with st.container(horizontal=True, gap="large"):
        st.metric("Total Cases", report.total_cases, width="content")
        st.metric("Unambiguous Positive", report.unambiguous_positive_cases, width="content")
        st.metric("Unambiguous Negative", report.unambiguous_negative_cases, width="content")
        st.metric(
            "Ambiguous (Excluded)",
            report.ambiguous_cases,
            delta=f"{report.ambiguous_flagged_count} flagged",
            delta_color="off",
            width="content",
        )

    case_m = report.overall_case_level
    inst_m = report.overall_rule_instance

    st.space("small")
    matrix_grid = st.grid(2, min_column_width=320, gap="large")
    with matrix_grid.cell():
        st.markdown("**Case-level matrix**")
        st.table(
            {
                "True Positives (TP)": str(case_m.tp),
                "False Positives (FP)": str(case_m.fp),
                "True Negatives (TN)": str(case_m.tn),
                "False Negatives (FN)": str(case_m.fn),
                "Precision / Recall / F1": f"{case_m.precision} / {case_m.recall} / {case_m.f1}",
                "FPR / FNR": f"{case_m.fpr} / {case_m.fnr}",
                "Excluded Ambiguous Cases": str(case_m.excluded_ambiguous_cases),
            },
            border="horizontal",
            alt="Case-level confusion counts and classification rates",
        )
    with matrix_grid.cell():
        st.markdown("**Rule-instance matrix**")
        st.table(
            {
                "True Positives (TP)": str(inst_m.tp),
                "False Positives (FP)": str(inst_m.fp),
                "True Negatives (TN)": str(inst_m.tn),
                "False Negatives (FN)": str(inst_m.fn),
                "Precision / Recall / F1": f"{inst_m.precision} / {inst_m.recall} / {inst_m.f1}",
                "FPR / FNR": f"{inst_m.fpr} / {inst_m.fnr}",
                "Total / Applicable / Scored Cells": (
                    f"{report.total_rule_instance_cells} / "
                    f"{report.applicable_rule_instance_cells} / "
                    f"{report.scored_rule_instance_cells}"
                ),
                "Excluded Inapplicable / Ambiguous Cells": (
                    f"{report.excluded_inapplicable_rule_cells} / {report.excluded_ambiguous_rule_cells}"
                ),
            },
            border="horizontal",
            alt="Rule-instance confusion matrix and pack-applicability excluded cells",
        )

    st.space("small")
    st.markdown("**Per-policy-pack metrics**")
    st.dataframe(
        build_confusion_metrics_dataframe(report.per_pack),
        hide_index=True,
        alt="Per-pack TP/FP/TN/FN, rates, support, and excluded inapplicable cells",
    )

    st.space("small")
    st.markdown("**Per-rule metrics**")
    st.dataframe(
        build_confusion_metrics_dataframe(report.per_rule),
        hide_index=True,
        alt="Per-rule confusion counts, rates, positive/negative support, and exclusions",
    )

    if report.ambiguous_outcomes:
        with st.expander(
            f"Excluded ambiguous boundary cases ({report.ambiguous_cases} total · "
            f"{report.ambiguous_flagged_count} flagged)",
            expanded=False,
        ):
            st.dataframe(
                build_ambiguous_outcomes_dataframe(report.ambiguous_outcomes),
                hide_index=True,
                alt="Ambiguous boundary cases excluded from TP/FP/TN/FN",
            )

    with st.expander("Corpus manifest & SHA-256 provenance", expanded=False):
        st.json(meta)
