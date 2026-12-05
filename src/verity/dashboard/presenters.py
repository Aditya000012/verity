"""Pure presentation helpers mapping ValidationResult into tabular views for Streamlit."""

from __future__ import annotations

import pandas as pd

from verity.ingestion.models import AcceptedRecord, Conversation, ValidationResult


def build_accepted_dataframe(result: ValidationResult) -> pd.DataFrame:
    """Summarize accepted conversations for tabular display."""
    rows = []
    for rec in result.accepted:
        conv = rec.conversation
        rows.append(
            {
                "record_index": rec.record_index,
                "source_line": rec.source_line,
                "call_id": conv.call_id,
                "schema_version": conv.schema_version,
                "domain": conv.domain,
                "jurisdiction": conv.jurisdiction,
                "agent_id": conv.agent_id,
                "started_at_utc": conv.started_at_utc.isoformat(),
                "turns": len(conv.turns),
                "events": len(conv.structured_events),
                "auth_state": conv.derived_trust_state.auth_state,
                "consent_state": conv.derived_trust_state.consent_state,
                "ignored_claims": len(conv.derived_trust_state.ignored_untrusted_claims),
                "evidence_kind": conv.record_evidence.evidence_kind,
                "file_sha256_short": conv.trusted_metadata.file_sha256[:12],
            }
        )
    return pd.DataFrame(rows)


def build_rejected_dataframe(result: ValidationResult) -> pd.DataFrame:
    """Summarize quarantined/rejected records and structured validation reasons."""
    rows = []
    for rec in result.rejected:
        error_codes = ", ".join(sorted({err.code for err in rec.errors}))
        error_details = "; ".join(f"[{err.code}] {err.field}: {err.message}" for err in rec.errors)
        ev = rec.record_evidence
        rows.append(
            {
                "record_index": rec.record_index,
                "source_line": rec.source_line,
                "call_id_hint": rec.call_id_hint or "<unknown>",
                "error_codes": error_codes,
                "validation_reasons": error_details,
                "evidence_kind": ev.evidence_kind,
                "record_sha256_short": (
                    ev.exact_record_sha256[:12]
                    if ev.exact_record_sha256
                    else f"N/A ({ev.evidence_kind})"
                ),
            }
        )
    return pd.DataFrame(rows)


def build_turns_dataframe(conversation: Conversation) -> pd.DataFrame:
    """Tabular view of turns showing raw_text, normalized_text, and untrusted text label."""
    rows = []
    for turn in conversation.turns:
        rows.append(
            {
                "turn_index": turn.turn_index,
                "speaker": turn.speaker.value,
                "content_trust": turn.content_trust,
                "raw_text": turn.raw_text,
                "normalized_text": turn.normalized_text or "",
                "normalizations": ", ".join(turn.normalizations_applied) or "none",
                "asr_confidence": turn.asr_confidence,
            }
        )
    return pd.DataFrame(rows)


def get_accepted_by_call_id(result: ValidationResult, call_id: str) -> AcceptedRecord | None:
    """Find an accepted record by call_id."""
    for rec in result.accepted:
        if rec.conversation.call_id == call_id:
            return rec
    return None
