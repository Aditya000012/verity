"""VERITY Product & Enterprise Workbench — Landing / Workspace shell and navigation controller."""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from verity import __version__
from verity.config import Settings
from verity.dashboard.presenters import decide_upload_ingestion
from verity.dashboard.services import ASSETS_DIR, SAMPLES_DIR, load_available_packs
from verity.detection import audit_batch
from verity.ingestion import validate_and_ingest_bytes
from verity.ingestion.models import ValidationResult
from verity.normalization import normalize_conversation
from verity.storage import AuditRepository, StorageError

APP_DIR = Path(__file__).resolve().parent


def _run_ingestion(raw_bytes: bytes, source_name: str) -> ValidationResult:
    """Execute Phase 1 ingestion and normalization honoring Settings()."""
    settings = Settings()
    return validate_and_ingest_bytes(
        raw_bytes,
        source_name=source_name,
        boundary_id="streamlit-untrusted-upload-gateway",
        normalizer=normalize_conversation,
        limits=settings.ingestion_limits,
    )


def main() -> None:
    """Configure root Landing vs. grouped Enterprise Operational Workspace."""
    settings = Settings()
    st.set_page_config(
        page_title="VERITY — Voice Agent Safety, Compliance & Invariant Verification",
        page_icon=str(ASSETS_DIR / "verity_icon.svg"),
        layout="wide",
    )

    if "verity_view_mode" not in st.session_state:
        st.session_state["verity_view_mode"] = (
            "workspace" if st.query_params.get("view") == "workspace" else "landing"
        )

    if st.session_state["verity_view_mode"] == "landing":
        landing_page = st.Page(
            str(APP_DIR / "app_pages" / "landing.py"),
            title="VERITY — Voice Agent Safety, Compliance & Invariant Verification",
            icon=":material/verified_user:",
            default=True,
        )
        page = st.navigation([landing_page], position="hidden")
        page.run()
        return

    st.logo(
        str(ASSETS_DIR / "verity_logo.svg"),
        icon_image=str(ASSETS_DIR / "verity_icon.svg"),
    )

    p_overview = st.Page(
        str(APP_DIR / "app_pages" / "overview.py"),
        title="Overview",
        icon=":material/dashboard:",
        help="Executive operational summary: processed batches, outcomes, violations, indeterminate calls, and SQLite health.",
        default=True,
    )
    p_workbench = st.Page(
        str(APP_DIR / "app_pages" / "audit_workbench.py"),
        title="Audit Workbench",
        icon=":material/fact_check:",
        help="Inspect untrusted upload validation, quarantined records, and run deterministic policy audits.",
    )
    p_findings = st.Page(
        str(APP_DIR / "app_pages" / "findings_explorer.py"),
        title="Findings Explorer",
        icon=":material/policy:",
        help="Filter, sort, inspect evidence excerpts, and export validated CSV or JSON reports.",
    )
    p_traces = st.Page(
        str(APP_DIR / "app_pages" / "call_traces.py"),
        title="Call Traces",
        icon=":material/timeline:",
        help="Inspect 10-stage per-call lifecycle progression, duplicates, conflicts, and linked audit_id.",
    )
    p_provenance = st.Page(
        str(APP_DIR / "app_pages" / "provenance_inspector.py"),
        title="Provenance Inspector",
        icon=":material/verified_user:",
        help="Verify raw vs. normalized turns and denied untrusted privilege claims.",
    )
    p_integrity = st.Page(
        str(APP_DIR / "app_pages" / "audit_integrity.py"),
        title="Audit Integrity",
        icon=":material/shield_lock:",
        help="Run SHA-256 hash-chain verification and inspect historical persisted snapshots.",
    )
    p_policies = st.Page(
        str(APP_DIR / "app_pages" / "policy_explorer.py"),
        title="Policy Packs",
        icon=":material/menu_book:",
        help="Browse declarative JSON policy packs, applicability rules, and regex/state configs.",
    )
    p_eval = st.Page(
        str(APP_DIR / "app_pages" / "evaluation_lab.py"),
        title="Evaluation Lab",
        icon=":material/science:",
        help="Compare tuned dev/validation metrics against frozen synthetic holdout evaluations.",
    )
    p_perf = st.Page(
        str(APP_DIR / "app_pages" / "performance_lab.py"),
        title="Performance Lab",
        icon=":material/speed:",
        help="Run bounded synthetic benchmarks and inspect latency, RSS, and concurrency reports.",
    )
    p_integ = st.Page(
        str(APP_DIR / "app_pages" / "integrations.py"),
        title="Integrations",
        icon=":material/hub:",
        help="Inspect verity-voice-event/v1.0 contracts, HTTP routes, and test adapter payloads locally.",
    )
    p_health = st.Page(
        str(APP_DIR / "app_pages" / "system_health.py"),
        title="System Health",
        icon=":material/monitor_heart:",
        help="Inspect live SQLite backlog, worker state, call latency percentiles, and integrity status.",
    )
    p_settings = st.Page(
        str(APP_DIR / "app_pages" / "settings.py"),
        title="Settings",
        icon=":material/settings:",
        help="Inspect resolved database paths, environment variables, and safety resource caps.",
    )

    page = st.navigation(
        {
            "Command Center": [p_overview],
            "Monitoring": [p_workbench, p_findings, p_traces],
            "Trust & Compliance": [p_provenance, p_integrity, p_policies],
            "Evaluation": [p_eval, p_perf],
            "Platform": [p_integ, p_health, p_settings],
        },
        position="sidebar",
    )

    requested_slug = st.session_state.pop("verity_requested_page", None)
    slug_map = {"overview": p_overview, "evaluation_lab": p_eval}
    if requested_slug in slug_map and page != slug_map[requested_slug]:
        st.switch_page(slug_map[requested_slug])

    available_packs, pack_load_error = load_available_packs(settings, enabled_only=True)
    pack_by_id = {p.pack_id: p for p in available_packs}

    with st.sidebar:
        st.markdown("**Batch & Policy Controls**")
        uploaded = st.file_uploader(
            "Upload JSON or JSONL batch",
            type=["json", "jsonl", "ndjson"],
            key="sidebar_file_uploader",
            help="Uploaded inputs are always treated as untrusted client payloads (`UNVERIFIED_CLIENT`).",
        )
        sample_files = sorted(SAMPLES_DIR.glob("*.json*")) if SAMPLES_DIR.exists() else []
        sample_names = [p.name for p in sample_files]
        # Keep sample selectbox [0] and Load Sample Batch button [0] at stable indices.
        selected_sample = st.selectbox(
            "Or select sample batch",
            options=sample_names if sample_names else ["<none found>"],
            disabled=not sample_names,
            key="sidebar_sample_select",
        )
        load_sample_clicked = st.button(
            "Load Sample Batch",
            disabled=not sample_names,
            width="stretch",
            key="sidebar_load_sample_btn",
            icon=":material/folder_open:",
        )

        uploaded_bytes = uploaded.getvalue() if uploaded is not None else None
        decision = decide_upload_ingestion(
            uploaded_filename=uploaded.name if uploaded is not None else None,
            uploaded_bytes=uploaded_bytes,
            last_uploaded_sig=st.session_state.get("last_uploaded_sig"),
            load_sample_clicked=bool(load_sample_clicked and sample_names),
        )
        if decision.should_ingest:
            if decision.source_kind == "sample":
                sample_path = SAMPLES_DIR / selected_sample
                st.session_state["last_result"] = _run_ingestion(
                    sample_path.read_bytes(), sample_path.name
                )
            elif uploaded is not None and uploaded_bytes is not None:
                st.session_state["last_result"] = _run_ingestion(uploaded_bytes, uploaded.name)
            st.session_state["active_source_kind"] = decision.source_kind
            st.session_state["last_uploaded_sig"] = decision.new_uploaded_sig
            st.session_state.pop("last_audit", None)
            st.session_state.pop("last_persist", None)
        else:
            st.session_state["last_uploaded_sig"] = decision.new_uploaded_sig

        st.space("small")
        if pack_load_error:
            st.error(f"Policy pack load error: {pack_load_error}")
        selected_pack_ids = st.multiselect(
            "Policy packs",
            options=list(pack_by_id.keys()),
            default=list(pack_by_id.keys()),
            disabled=not pack_by_id,
            key="sidebar_policy_packs",
            help="Deterministic invariants and domain packs evaluated during audit.",
        )
        persist_enabled = st.checkbox(
            "Persist audit to SQLite",
            value=True,
            key="sidebar_persist_checkbox",
            help="Store audit outcome, findings, evidence, and hash-chained events.",
        )
        # Keep Run Policy Audit button [1] at stable index.
        run_audit_clicked = st.button(
            "Run Policy Audit",
            type="primary",
            disabled=not selected_pack_ids or "last_result" not in st.session_state,
            width="stretch",
            key="sidebar_run_audit_btn",
            icon=":material/play_arrow:",
        )

        result: ValidationResult | None = st.session_state.get("last_result")
        if result is not None and run_audit_clicked and selected_pack_ids:
            chosen_packs = [pack_by_id[pid] for pid in selected_pack_ids if pid in pack_by_id]
            batch_audit = audit_batch(result, chosen_packs)
            st.session_state["last_audit"] = batch_audit
            st.session_state.pop("last_persist", None)
            if persist_enabled:
                try:
                    repo = AuditRepository(settings.db_path)
                    st.session_state["last_persist"] = repo.save_batch_audit(batch_audit)
                    st.session_state.pop("last_chain_verification", None)
                except StorageError as exc:
                    st.error(f"Audit completed, but persistence failed: {exc}")

        st.space("small")
        if st.button(
            "Product Overview",
            width="stretch",
            key="workspace_back_to_landing_btn",
            icon=":material/home:",
        ):
            st.session_state["verity_view_mode"] = "landing"
            st.rerun()
        st.caption(
            f"VERITY v{__version__} · Trust posture: `UNVERIFIED_CLIENT` · Local SQLite WAL"
        )

    page.run()


if __name__ == "__main__":
    main()
