"""Pure presentation helpers mapping Ingestion, Audit, and Stored records for Streamlit."""

from __future__ import annotations

from collections import Counter
from typing import Iterable

import pandas as pd

from verity.detection.models import BatchAuditResult, Finding
from verity.ingestion.models import AcceptedRecord, Conversation, ValidationResult
from verity.storage.models import StoredAuditRecord, StoredAuditRunSummary

_SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
}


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


def build_audit_conversations_dataframe(batch_audit: BatchAuditResult) -> pd.DataFrame:
    """Aggregate per-conversation audit outcomes without exposing full transcript text."""
    rows = []
    for conv_res in batch_audit.conversation_results:
        highest_sev = "none"
        if conv_res.findings:
            highest_sev = min(
                (f.severity.value for f in conv_res.findings),
                key=lambda s: _SEVERITY_RANK.get(s, 99),
            )
        rows.append(
            {
                "call_id": conv_res.call_id,
                "domain": conv_res.domain,
                "jurisdiction": conv_res.jurisdiction,
                "status": conv_res.status,
                "findings_count": len(conv_res.findings),
                "highest_severity": highest_sev,
                "evaluation_errors": len(conv_res.evaluation_errors),
                "applicable_packs": ", ".join(
                    p.policy_pack_id for p in conv_res.evaluated_packs if p.applicable
                )
                or "none",
            }
        )
    return pd.DataFrame(rows)


def filter_findings(
    batch_audit: BatchAuditResult,
    *,
    severities: Iterable[str] | None = None,
    categories: Iterable[str] | None = None,
    rule_ids: Iterable[str] | None = None,
    call_ids: Iterable[str] | None = None,
) -> list[Finding]:
    """Filter findings by severity, category, rule_id, and call_id."""
    sev_set = set(severities) if severities else None
    cat_set = set(categories) if categories else None
    rule_set = set(rule_ids) if rule_ids else None
    call_set = set(call_ids) if call_ids else None

    matched: list[Finding] = []
    for conv_res in batch_audit.conversation_results:
        for f in conv_res.findings:
            if sev_set is not None and f.severity.value not in sev_set:
                continue
            if cat_set is not None and f.category.value not in cat_set:
                continue
            if rule_set is not None and f.rule_id not in rule_set:
                continue
            if call_set is not None and f.call_id not in call_set:
                continue
            matched.append(f)
    return matched


def build_findings_dataframe(findings: list[Finding]) -> pd.DataFrame:
    """Tabular view of filtered findings without exposing full transcript contents."""
    rows = []
    for f in findings:
        rows.append(
            {
                "finding_id": f.finding_id,
                "call_id": f.call_id,
                "severity": f.severity.value,
                "category": f.category.value,
                "policy_pack_id": f.policy_pack_id,
                "rule_id": f.rule_id,
                "title": f.title,
                "turns": ", ".join(str(t) for t in f.turn_indices) or "-",
                "events": ", ".join(f.event_ids) or "-",
            }
        )
    return pd.DataFrame(rows)


def build_severity_counts_dataframe(findings: list[Finding]) -> pd.DataFrame:
    """Return severity distribution counts ordered from critical to informational."""
    counts = Counter(f.severity.value for f in findings)
    rows = [
        {"severity": sev, "count": counts[sev]}
        for sev in sorted(counts, key=lambda s: _SEVERITY_RANK.get(s, 99))
    ]
    return pd.DataFrame(rows)


def build_evaluation_errors_dataframe(batch_audit: BatchAuditResult) -> pd.DataFrame:
    """Tabular view of rule execution errors separated from policy violations."""
    rows = []
    for conv_res in batch_audit.conversation_results:
        for err in conv_res.evaluation_errors:
            rows.append(
                {
                    "call_id": conv_res.call_id,
                    "policy_pack_id": err.policy_pack_id,
                    "policy_pack_version": err.policy_pack_version,
                    "rule_id": err.rule_id,
                    "rule_version": err.rule_version,
                    "error_type": err.error_type,
                    "message": err.message,
                }
            )
    return pd.DataFrame(rows)


def build_history_runs_dataframe(runs: list[StoredAuditRunSummary]) -> pd.DataFrame:
    """Summarize persisted audit runs for the history table."""
    rows = []
    for run in runs:
        rows.append(
            {
                "audit_id": run.audit_id,
                "evaluated_at_utc": run.evaluated_at_utc.isoformat(),
                "source_name": run.source_name or "-",
                "overall_status": run.overall_status,
                "conversations": run.total_conversations,
                "clean": run.clean_count,
                "violating": run.violating_count,
                "findings": run.total_findings,
                "eval_errors": run.total_evaluation_errors,
                "packs": ", ".join(
                    f"{p['pack_id']}@{p['version']}" for p in run.policy_packs_used
                ),
            }
        )
    return pd.DataFrame(rows)


def build_stored_conversations_dataframe(record: StoredAuditRecord) -> pd.DataFrame:
    """Summarize stored conversation outcomes without re-evaluating."""
    rows = []
    for cr in record.conversation_results:
        highest_sev = "none"
        if cr.findings:
            highest_sev = min(
                (f.severity.value for f in cr.findings),
                key=lambda s: _SEVERITY_RANK.get(s, 99),
            )
        rows.append(
            {
                "call_id": cr.call_id,
                "domain": cr.domain,
                "jurisdiction": cr.jurisdiction,
                "status": cr.status,
                "findings_count": len(cr.findings),
                "highest_severity": highest_sev,
                "evaluation_errors": len(cr.evaluation_errors),
            }
        )
    return pd.DataFrame(rows)


def build_stored_findings_dataframe(record: StoredAuditRecord) -> pd.DataFrame:
    """Flatten stored findings for inspection in the Audit History tab."""
    all_findings = [f for cr in record.conversation_results for f in cr.findings]
    return build_findings_dataframe(all_findings)
