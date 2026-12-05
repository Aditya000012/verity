"""VERITY Enterprise Workbench — Application shell, grouped navigation, and shared sidebar."""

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
    """Configure light enterprise shell, grouped navigation, and shared ingestion/audit sidebar."""
    settings = Settings()
    st.set_page_config(
        page_title="VERITY — Voice Agent Safety & Compliance",
        page_icon=str(ASSETS_DIR / "verity_icon.svg"),
        layout="wide",
    )

    st.logo(
        str(ASSETS_DIR / "verity_logo.svg"),
        icon_image=str(ASSETS_DIR / "verity_icon.svg"),
    )

    page = st.navigation(
        {
            "Audit Operations": [
                st.Page(
                    str(APP_DIR / "app_pages" / "overview.py"),
                    title="Overview",
                    icon=":material/dashboard:",
                    default=True,
                ),
                st.Page(
                    str(APP_DIR / "app_pages" / "audit_workbench.py"),
                    title="Audit Workbench",
                    icon=":material/fact_check:",
                ),
                st.Page(
                    str(APP_DIR / "app_pages" / "findings_explorer.py"),
                    title="Findings Explorer",
                    icon=":material/policy:",
                ),
                st.Page(
                    str(APP_DIR / "app_pages" / "provenance_inspector.py"),
                    title="Provenance Inspector",
                    icon=":material/verified_user:",
                ),
            ],
            "Assurance & Governance": [
                st.Page(
                    str(APP_DIR / "app_pages" / "audit_integrity.py"),
                    title="Audit Integrity",
                    icon=":material/shield_lock:",
                ),
                st.Page(
                    str(APP_DIR / "app_pages" / "evaluation_lab.py"),
                    title="Evaluation Lab",
                    icon=":material/science:",
                ),
                st.Page(
                    str(APP_DIR / "app_pages" / "performance_lab.py"),
                    title="Performance Lab",
                    icon=":material/speed:",
                ),
                st.Page(
                    str(APP_DIR / "app_pages" / "policy_explorer.py"),
                    title="Policy Explorer",
                    icon=":material/menu_book:",
                ),
            ],
        },
        position="sidebar",
    )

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
        st.caption(
            f"VERITY v{__version__} · Trust posture: `UNVERIFIED_CLIENT` · Local SQLite WAL"
        )

    page.run()


if __name__ == "__main__":
    main()
