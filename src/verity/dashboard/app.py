"""VERITY Streamlit Workbench — Ingestion, Quarantine, Policy Audit, and Audit History."""

from __future__ import annotations

from pathlib import Path

import plotly.express as px
import streamlit as st

from verity import __version__
from verity.config import Settings
from verity.dashboard.presenters import (
    build_accepted_dataframe,
    build_audit_conversations_dataframe,
    build_evaluation_errors_dataframe,
    build_findings_dataframe,
    build_history_runs_dataframe,
    build_rejected_dataframe,
    build_severity_counts_dataframe,
    build_stored_conversations_dataframe,
    build_stored_findings_dataframe,
    build_turns_dataframe,
    filter_findings,
    get_accepted_by_call_id,
)
from verity.detection import BatchAuditResult, audit_batch
from verity.ingestion import validate_and_ingest_bytes
from verity.ingestion.models import ValidationResult
from verity.normalization import normalize_conversation
from verity.policies import PolicyLoadError, PolicyPack, PolicyRegistry
from verity.storage import AuditRepository, StorageError

SAMPLES_DIR = Path(__file__).resolve().parents[3] / "data" / "samples"


def _run_ingestion(raw_bytes: bytes, source_name: str) -> ValidationResult:
    settings = Settings()
    return validate_and_ingest_bytes(
        raw_bytes,
        source_name=source_name,
        boundary_id="streamlit-untrusted-upload-gateway",
        normalizer=normalize_conversation,
        limits=settings.ingestion_limits,
    )


def _load_available_packs() -> tuple[list[PolicyPack], str | None]:
    settings = Settings()
    try:
        registry = PolicyRegistry(settings.policy_dir)
        return registry.list_packs(enabled_only=True), None
    except PolicyLoadError as exc:
        return [], str(exc)


def _render_history_and_integrity_tab(settings: Settings) -> None:
    st.subheader("Persisted Audit History & Tamper-Evident Log Verification")
    repo = AuditRepository(settings.db_path)
    st.caption(f"Configured SQLite Database: `{repo.db_path}`")

    col_v1, col_v2 = st.columns([1, 3])
    verify_clicked = col_v1.button("Verify Audit Log Integrity", use_container_width=True)
    if verify_clicked:
        if not repo.db_path.exists():
            st.warning(f"Database file does not exist yet at `{repo.db_path}`.")
        else:
            try:
                ver = repo.verify_audit_log()
                st.session_state["last_chain_verification"] = ver
            except StorageError as exc:
                st.error(f"Verification failed due to storage error: {exc}")

    ver = st.session_state.get("last_chain_verification")
    if ver is not None:
        if ver.valid:
            col_v2.success(
                f"Chain VALID ({ver.events_checked} event(s) verified, tip={ver.tip_hash[:16]}...)"
            )
        else:
            col_v2.error(
                f"CORRUPTION DETECTED [{ver.failure_category}] at seq_id={ver.first_failing_seq_id}: "
                f"{ver.message}"
            )

    st.divider()
    if not repo.db_path.exists():
        st.info("No persisted audit runs yet. Run a policy audit with persistence enabled to populate history.")
        return

    try:
        runs = repo.list_audit_runs(limit=50)
    except StorageError as exc:
        st.error(f"Could not read audit history: {exc}")
        return

    if not runs:
        st.info("Database is initialized but contains no persisted audit runs yet.")
        return

    st.markdown("#### Stored Audit Runs")
    st.dataframe(build_history_runs_dataframe(runs), use_container_width=True, hide_index=True)

    selected_audit_id = st.selectbox(
        "Inspect stored audit run",
        options=[r.audit_id for r in runs],
        format_func=lambda aid: next(
            f"{r.audit_id} — {r.overall_status} ({r.total_findings} findings, {r.evaluated_at_utc.isoformat()})"
            for r in runs
            if r.audit_id == aid
        ),
    )
    try:
        stored_record = repo.get_audit_run(selected_audit_id)
    except StorageError as exc:
        st.error(f"Could not load stored audit {selected_audit_id!r}: {exc}")
        return

    if stored_record is None:
        st.warning(f"Stored audit {selected_audit_id!r} was not found.")
        return

    st.info(
        "Loaded from persistent SQLite storage (historical audit snapshot — not re-evaluated)."
    )
    st.dataframe(
        build_stored_conversations_dataframe(stored_record),
        use_container_width=True,
        hide_index=True,
    )

    stored_findings_df = build_stored_findings_dataframe(stored_record)
    if stored_findings_df.empty:
        st.success("Zero findings stored for this audit run.")
    else:
        st.markdown("#### Stored Findings & Evidence References")
        st.dataframe(stored_findings_df, use_container_width=True, hide_index=True)
        all_stored_findings = [
            f for cr in stored_record.conversation_results for f in cr.findings
        ]
        chosen_fid = st.selectbox(
            "Inspect stored finding evidence",
            options=[f.finding_id for f in all_stored_findings],
            format_func=lambda fid: next(
                f"{f.finding_id} — {f.call_id} / {f.rule_id} ({f.severity.value})"
                for f in all_stored_findings
                if f.finding_id == fid
            ),
            key="stored_finding_selector",
        )
        sf = next(f for f in all_stored_findings if f.finding_id == chosen_fid)
        st.write(sf.explanation)
        if sf.excerpts:
            for ex in sf.excerpts:
                st.code(ex, language="text")
        st.json([ref.model_dump(mode="json") for ref in sf.evidence_references])


def main() -> None:
    settings = Settings()
    st.set_page_config(
        page_title="VERITY — Safety & Compliance Audit Workbench",
        layout="wide",
    )
    st.title("VERITY — Voice Agent Safety, Compliance & Invariant Workbench")
    st.caption(
        f"v{__version__} | Phase 1 provenance-isolated ingestion + Phase 2 deterministic "
        "auditing + Phase 3 SQLite persistence & tamper-evident audit history."
    )

    available_packs, pack_load_error = _load_available_packs()
    pack_by_id = {p.pack_id: p for p in available_packs}

    with st.sidebar:
        st.header("1. Ingestion Source")
        uploaded = st.file_uploader(
            "Upload JSON or JSONL transcript batch",
            type=["json", "jsonl", "ndjson"],
        )
        sample_files = sorted(SAMPLES_DIR.glob("*.json*")) if SAMPLES_DIR.exists() else []
        sample_names = [p.name for p in sample_files]
        selected_sample = st.selectbox(
            "Or select sample batch",
            options=sample_names if sample_names else ["<none found>"],
            disabled=not sample_names,
        )
        load_sample_clicked = st.button(
            "Load Sample Batch", disabled=not sample_names, use_container_width=True
        )

        if uploaded is not None:
            raw_bytes = uploaded.getvalue()
            st.session_state["last_result"] = _run_ingestion(raw_bytes, uploaded.name)
            st.session_state.pop("last_audit", None)
            st.session_state.pop("last_persist", None)
        elif load_sample_clicked and sample_names:
            sample_path = SAMPLES_DIR / selected_sample
            st.session_state["last_result"] = _run_ingestion(
                sample_path.read_bytes(), sample_path.name
            )
            st.session_state.pop("last_audit", None)
            st.session_state.pop("last_persist", None)

        st.divider()
        st.header("2. Policy Evaluation")
        if pack_load_error:
            st.error(f"Failed to load policy packs: {pack_load_error}")
        selected_pack_ids = st.multiselect(
            "Policy packs",
            options=list(pack_by_id.keys()),
            default=list(pack_by_id.keys()),
            disabled=not pack_by_id,
        )
        persist_enabled = st.checkbox("Persist audit to SQLite", value=True)
        run_audit_clicked = st.button(
            "Run Policy Audit",
            type="primary",
            disabled=not selected_pack_ids or "last_result" not in st.session_state,
            use_container_width=True,
        )

        st.divider()
        st.info(
            "Trust Boundary Policy: Ordinary JSON/JSONL uploads are classified as "
            "`UNVERIFIED_CLIENT` (`eligible_for_state_elevation=False`, "
            "`cryptographic_proof_verified=False`). Sample policy packs are illustrative "
            "demonstrations and do not establish legal compliance."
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

    batch_audit: BatchAuditResult | None = st.session_state.get("last_audit")
    persist_outcome = st.session_state.get("last_persist")

    if result is not None:
        c1, c2, c3, c4, c5, c6, c7 = st.columns(7)
        c1.metric("Total Records", result.total_records)
        c2.metric("Accepted", result.accepted_count)
        c3.metric("Quarantined (Rejected)", result.rejected_count)
        if batch_audit is not None:
            c4.metric("Clean Calls", batch_audit.clean_count)
            c5.metric("Violating Calls", batch_audit.violating_count)
            c6.metric("Total Findings", batch_audit.total_findings)
            c7.metric("Eval Errors", batch_audit.total_evaluation_errors)
        else:
            c4.metric("Clean Calls", "-")
            c5.metric("Violating Calls", "-")
            c6.metric("Total Findings", "-")
            c7.metric("Eval Errors", "-")

    tab_overview, tab_quarantine, tab_inspector, tab_history = st.tabs(
        [
            "Overview & Findings",
            "Upload & Quarantine",
            "Transcript & Provenance Inspector",
            "Audit History & Log Integrity",
        ]
    )

    with tab_overview:
        if result is None:
            st.info(
                "Upload a `.json` or `.jsonl` file in the sidebar, or click **Load Sample Batch** "
                "(for example `phase2_eval_suite.jsonl`), then click **Run Policy Audit** — or "
                "open **Audit History & Log Integrity** to inspect previously stored runs."
            )
        elif batch_audit is None:
            st.info(
                "Ingestion complete. Select one or more Policy Packs in the sidebar and click "
                "**Run Policy Audit** to evaluate accepted conversations."
            )
        else:
            st.subheader("Audit Overview")
            persist_note = (
                f" | Persisted: `{persist_outcome.status}` (chain tip `{persist_outcome.latest_chain_hash[:12]}...`)"
                if persist_outcome is not None
                else ""
            )
            st.caption(
                f"Audit ID: `{batch_audit.audit_id}` | Evaluated (UTC): "
                f"`{batch_audit.evaluated_at_utc.isoformat()}` | Packs: "
                + ", ".join(
                    f"`{p['pack_id']}@{p['version']}`" for p in batch_audit.policy_packs_used
                )
                + persist_note
            )

            conv_df = build_audit_conversations_dataframe(batch_audit)
            if not conv_df.empty:
                st.markdown("#### Conversation Audit Status")
                st.dataframe(conv_df, use_container_width=True, hide_index=True)

            if batch_audit.total_evaluation_errors > 0:
                st.error(
                    f"{batch_audit.total_evaluation_errors} rule execution error(s) occurred; "
                    "affected conversations are never marked clean."
                )
                st.dataframe(
                    build_evaluation_errors_dataframe(batch_audit),
                    use_container_width=True,
                    hide_index=True,
                )

            all_findings = filter_findings(batch_audit)
            if not all_findings:
                if batch_audit.total_evaluation_errors == 0:
                    st.success("All audited conversations passed with zero policy/invariant findings.")
            else:
                chart_a, chart_b = st.columns(2)
                sev_df = build_severity_counts_dataframe(all_findings)
                with chart_a:
                    fig_sev = px.bar(sev_df, x="severity", y="count", title="Findings by Severity")
                    st.plotly_chart(fig_sev, use_container_width=True)
                with chart_b:
                    rule_items = [
                        {"rule_id": rid, "count": cnt}
                        for rid, cnt in batch_audit.findings_by_rule.items()
                    ]
                    fig_rule = px.bar(rule_items, x="rule_id", y="count", title="Findings by Rule")
                    st.plotly_chart(fig_rule, use_container_width=True)

                st.subheader("Filter Findings")
                f1, f2, f3, f4 = st.columns(4)
                sev_opts = sorted({f.severity.value for f in all_findings})
                cat_opts = sorted({f.category.value for f in all_findings})
                rule_opts = sorted({f.rule_id for f in all_findings})
                call_opts = sorted({f.call_id for f in all_findings})

                chosen_sevs = f1.multiselect("Severity", options=sev_opts)
                chosen_cats = f2.multiselect("Category", options=cat_opts)
                chosen_rules = f3.multiselect("Rule ID", options=rule_opts)
                chosen_calls = f4.multiselect("Call ID", options=call_opts)

                filtered = filter_findings(
                    batch_audit,
                    severities=chosen_sevs or None,
                    categories=chosen_cats or None,
                    rule_ids=chosen_rules or None,
                    call_ids=chosen_calls or None,
                )
                st.dataframe(
                    build_findings_dataframe(filtered), use_container_width=True, hide_index=True
                )

                if filtered:
                    selected_fid = st.selectbox(
                        "Inspect finding evidence",
                        options=[f.finding_id for f in filtered],
                        format_func=lambda fid: next(
                            f"{f.finding_id} — {f.call_id} / {f.rule_id} ({f.severity.value})"
                            for f in filtered
                            if f.finding_id == fid
                        ),
                    )
                    chosen_finding = next(f for f in filtered if f.finding_id == selected_fid)
                    st.markdown(
                        f"**{chosen_finding.title}** | Severity: `{chosen_finding.severity.value}` | "
                        f"Pack: `{chosen_finding.policy_pack_id}@{chosen_finding.policy_pack_version}` | "
                        f"Rule: `{chosen_finding.rule_id}@{chosen_finding.rule_version}`"
                    )
                    st.write(chosen_finding.explanation)
                    st.markdown(
                        f"**Turn Indices:** `{chosen_finding.turn_indices}` | "
                        f"**Event IDs:** `{chosen_finding.event_ids}`"
                    )
                    if chosen_finding.excerpts:
                        st.markdown("**Supporting Transcript Excerpts:**")
                        for ex in chosen_finding.excerpts:
                            st.code(ex, language="text")
                    st.json([ref.model_dump(mode="json") for ref in chosen_finding.evidence_references])

    with tab_quarantine:
        if result is None:
            st.info("No batch loaded yet. Upload a file or load a sample batch from the sidebar.")
        else:
            st.caption(
                f"Batch ID: `{result.batch_id}` | Source: `{result.source_name}` | "
                f"File SHA-256: `{result.file_sha256}` | Ingested (UTC): `{result.ingested_at_utc.isoformat()}`"
            )
            with st.expander("Original Uploaded File Evidence"):
                utf8_label = (
                    str(result.utf8_valid)
                    if result.utf8_valid is not None
                    else "Not decoded (upload rejected before UTF-8 decode)"
                )
                st.markdown(
                    f"**File SHA-256:** `{result.file_sha256}` | **Valid UTF-8:** `{utf8_label}`"
                )
                if result.raw_file_preserved is not None:
                    st.code(result.raw_file_preserved, language="text")
                elif result.utf8_valid is False:
                    st.warning(
                        "Uploaded bytes are not valid UTF-8. Original raw bytes are identified by File SHA-256 "
                        "above and are not retained in recoverable form; displaying lossy replacement preview only."
                    )
                    st.code(result.lossy_file_preview or "", language="text")
                else:
                    st.warning(
                        "Raw file text was not retained because the upload exceeded configured size limits; "
                        "File SHA-256 above identifies the exact uploaded bytes."
                    )

            st.subheader("Accepted Conversations")
            accepted_df = build_accepted_dataframe(result)
            if accepted_df.empty:
                st.warning("No records passed validation in this batch.")
            else:
                st.dataframe(accepted_df, use_container_width=True, hide_index=True)

            st.subheader("Quarantined / Rejected Records")
            rejected_df = build_rejected_dataframe(result)
            if rejected_df.empty:
                st.success("Zero records quarantined in this batch.")
            else:
                st.dataframe(rejected_df, use_container_width=True, hide_index=True)
                selected_idx = st.selectbox(
                    "Inspect quarantined raw record",
                    options=[r.record_index for r in result.rejected],
                    format_func=lambda idx: (
                        f"Record #{idx}"
                        + (
                            f" (line {next(r.source_line for r in result.rejected if r.record_index == idx)})"
                            if next(r.source_line for r in result.rejected if r.record_index == idx) is not None
                            else ""
                        )
                    ),
                )
                rej = next(r for r in result.rejected if r.record_index == selected_idx)
                ev = rej.record_evidence
                st.markdown(
                    f"**File SHA-256:** `{ev.file_sha256}` | "
                    f"**Record Evidence Kind:** `{ev.evidence_kind}`"
                )
                for err in rej.errors:
                    st.error(f"**{err.code}** (`{err.field}`): {err.message}")
                if ev.exact_record_text is not None:
                    st.markdown(f"**Exact Record Source (SHA-256: `{ev.exact_record_sha256}`):**")
                    st.code(ev.exact_record_text, language="text")
                elif ev.evidence_kind == "invalid_utf8_bytes":
                    st.warning(
                        "Invalid UTF-8 bytes are identified by File SHA-256 above and are not retained in "
                        "recoverable form. Lossy replacement display preview shown below (does not preserve original bytes):"
                    )
                    st.code(ev.lossy_preview_text or "", language="text")
                elif ev.evidence_kind == "oversized_input_rejected":
                    st.warning(
                        "Input exceeded configured size limit and was rejected fail-closed without silent truncation; "
                        "only File SHA-256 is retained."
                    )
                else:
                    st.info(
                        "Original per-record byte slice cannot be recovered individually from a JSON array; "
                        "refer to Original Uploaded File Evidence above. Re-serialized JSON element shown below:"
                    )
                    st.code(ev.re_serialized_json or "", language="json")

    with tab_inspector:
        st.subheader("Transcript Details, Normalization, Provenance & Findings")
        if result is None or not result.accepted:
            st.info("No accepted transcripts available to inspect.")
        else:
            call_ids = [rec.conversation.call_id for rec in result.accepted]
            chosen_call_id = st.selectbox("Select accepted call_id", options=call_ids)
            rec = get_accepted_by_call_id(result, chosen_call_id)
            assert rec is not None
            conv = rec.conversation

            c1_t, c2_t, c3_t = st.columns(3)
            c1_t.metric("Derived Auth State", conv.derived_trust_state.auth_state)
            c2_t.metric("Derived Consent State", conv.derived_trust_state.consent_state)
            c3_t.metric(
                "Ignored Untrusted Claims",
                len(conv.derived_trust_state.ignored_untrusted_claims),
            )
            st.caption(conv.derived_trust_state.trust_boundary_note)

            if batch_audit is not None:
                call_findings = filter_findings(batch_audit, call_ids=[chosen_call_id])
                if call_findings:
                    st.markdown("#### Findings for This Call")
                    st.dataframe(
                        build_findings_dataframe(call_findings),
                        use_container_width=True,
                        hide_index=True,
                    )

            if conv.derived_trust_state.ignored_untrusted_claims:
                st.warning("Untrusted claims detected and denied authority:")
                for claim in conv.derived_trust_state.ignored_untrusted_claims:
                    st.write(
                        f"- **[{claim.source_zone}]** `{claim.field_path}` = `{claim.claimed_value!r}` — {claim.reason}"
                    )

            st.markdown("#### Utterance Turns (`raw_text` preserved alongside `normalized_text`)")
            st.dataframe(build_turns_dataframe(conv), use_container_width=True, hide_index=True)

            zone_a, zone_b = st.columns(2)
            with zone_a:
                st.markdown("#### Trusted Ingestion Metadata (Boundary-Assigned)")
                st.json(conv.trusted_metadata.model_dump(mode="json"))
                st.markdown("#### Structured Events (Claimed vs. Effective Provenance)")
                if conv.structured_events:
                    st.json([e.model_dump(mode="json") for e in conv.structured_events])
                else:
                    st.caption("No structured events supplied.")
            with zone_b:
                st.markdown("#### Record Evidence Provenance")
                st.json(conv.record_evidence.model_dump(mode="json"))
                st.markdown("#### Isolated Untrusted Metadata")
                st.json(conv.untrusted_metadata)

    with tab_history:
        _render_history_and_integrity_tab(settings)


if __name__ == "__main__":
    main()
