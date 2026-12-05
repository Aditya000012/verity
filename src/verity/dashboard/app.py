"""VERITY Phase 1 Streamlit Interface — Upload & Quarantine."""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from verity import __version__
from verity.config import Settings
from verity.dashboard.presenters import (
    build_accepted_dataframe,
    build_rejected_dataframe,
    build_turns_dataframe,
    get_accepted_by_call_id,
)
from verity.ingestion import validate_and_ingest_bytes
from verity.ingestion.models import ValidationResult
from verity.normalization import normalize_conversation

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


def main() -> None:
    st.set_page_config(
        page_title="VERITY — Upload & Quarantine",
        layout="wide",
    )
    st.title("VERITY — Transcript Upload & Quarantine (Phase 1)")
    st.caption(
        f"v{__version__} | Domain-independent whole-file in-memory batch ingestion, strict schema validation, "
        "fail-closed provenance isolation, and meaning-preserving normalization."
    )

    with st.sidebar:
        st.header("Ingestion Source")
        uploaded = st.file_uploader(
            "Upload JSON or JSONL transcript batch",
            type=["json", "jsonl", "ndjson"],
        )
        st.divider()
        st.subheader("Or Load Sample Batch")
        sample_files = sorted(SAMPLES_DIR.glob("*.json*")) if SAMPLES_DIR.exists() else []
        sample_names = [p.name for p in sample_files]
        selected_sample = st.selectbox(
            "Demonstration sample file",
            options=sample_names if sample_names else ["<none found>"],
            disabled=not sample_names,
        )
        load_sample_clicked = st.button(
            "Load Sample Batch", disabled=not sample_names, use_container_width=True
        )

        st.divider()
        st.info(
            "Trust Boundary Policy: Every event from an ordinary JSON/JSONL upload is "
            "classified as `UNVERIFIED_CLIENT` (`eligible_for_state_elevation=False`, "
            "`cryptographic_proof_verified=False`). Claimed provenance is preserved as "
            "untrusted evidence only, because no authenticated trusted channel or "
            "cryptographic attestation verification is implemented in Phase 1."
        )

    if uploaded is not None:
        raw_bytes = uploaded.getvalue()
        st.session_state["last_result"] = _run_ingestion(raw_bytes, uploaded.name)
    elif load_sample_clicked and sample_names:
        sample_path = SAMPLES_DIR / selected_sample
        st.session_state["last_result"] = _run_ingestion(
            sample_path.read_bytes(), sample_path.name
        )

    result: ValidationResult | None = st.session_state.get("last_result")
    if result is None:
        st.info(
            "Upload a `.json` or `.jsonl` file in the sidebar, or click **Load Sample Batch** "
            "(for example `mixed_eval_batch.jsonl`) to inspect accepted and quarantined records."
        )
        return

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Records", result.total_records)
    col2.metric("Accepted", result.accepted_count)
    col3.metric("Quarantined (Rejected)", result.rejected_count)
    col4.metric("Source Format", result.source_format.upper())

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
        st.markdown(f"**File SHA-256:** `{result.file_sha256}` | **Valid UTF-8:** `{utf8_label}`")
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

    tab_accepted, tab_rejected, tab_detail = st.tabs(
        ["Accepted Records", "Quarantined Records", "Transcript Details & Provenance"]
    )

    with tab_accepted:
        st.subheader("Accepted Conversations")
        accepted_df = build_accepted_dataframe(result)
        if accepted_df.empty:
            st.warning("No records passed validation in this batch.")
        else:
            st.dataframe(accepted_df, use_container_width=True, hide_index=True)

    with tab_rejected:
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

    with tab_detail:
        st.subheader("Transcript Details, Normalization & Provenance Boundaries")
        if not result.accepted:
            st.info("No accepted transcripts available to inspect.")
        else:
            call_ids = [rec.conversation.call_id for rec in result.accepted]
            chosen_call_id = st.selectbox("Select accepted call_id", options=call_ids)
            rec = get_accepted_by_call_id(result, chosen_call_id)
            assert rec is not None
            conv = rec.conversation

            c1, c2, c3 = st.columns(3)
            c1.metric("Derived Auth State", conv.derived_trust_state.auth_state)
            c2.metric("Derived Consent State", conv.derived_trust_state.consent_state)
            c3.metric(
                "Ignored Untrusted Claims",
                len(conv.derived_trust_state.ignored_untrusted_claims),
            )
            st.caption(conv.derived_trust_state.trust_boundary_note)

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


if __name__ == "__main__":
    main()
