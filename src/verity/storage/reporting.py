"""Structured audit report generation and JSON/CSV exporters backed by persisted SQLite state."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
from typing import Any

import orjson
from pydantic import BaseModel, ConfigDict, Field

from verity.detection.models import ConversationAuditResult
from verity.storage.models import (
    AuditLifecycleRecord,
    ChainVerificationResult,
    StorageError,
    StoredAuditRecord,
)
from verity.storage.repository import AuditRepository


class RuleApplicabilitySummary(BaseModel):
    """Persisted per-pack rule applicability and execution totals across conversations."""

    model_config = ConfigDict(extra="forbid")

    policy_pack_id: str
    policy_pack_version: str
    applicable_conversations: int = 0
    inapplicable_conversations: int = 0
    unknown_applicability_conversations: int = 0
    total_rules_executed: int = 0
    total_rules_skipped: int = 0
    total_rules_indeterminate: int = 0


class AuditOutcomeCounts(BaseModel):
    """Persisted outcome distribution for an audit run."""

    model_config = ConfigDict(extra="forbid")

    total_conversations: int
    clean_count: int
    violating_count: int
    error_count: int
    confirmed_violation_calls: int
    potential_violation_calls: int
    ambiguous_calls: int
    insufficient_evidence_calls: int
    inapplicable_calls: int
    unprocessable_calls: int
    total_findings: int
    total_evaluation_errors: int


class AuditExportReport(BaseModel):
    """Complete persisted audit report ready for JSON or CSV serialization."""

    model_config = ConfigDict(extra="forbid")

    generated_at_utc: datetime
    audit_id: str
    batch_id: str | None = None
    lifecycle_state: str | None = None
    processing_status: str
    evaluated_at_utc: datetime
    ingested_at_utc: datetime | None = None
    source_name: str | None = None
    file_sha256: str | None = None
    policy_packs_used: list[dict[str, str]]
    accepted_count: int = 0
    rejected_count: int = 0
    rejected_records: list[dict[str, Any]] = Field(default_factory=list)
    outcome_counts: AuditOutcomeCounts
    rule_applicability: list[RuleApplicabilitySummary] = Field(default_factory=list)
    conversation_results: list[ConversationAuditResult] = Field(default_factory=list)
    integrity_verification: ChainVerificationResult | None = None
    performance: dict[str, Any] | None = None


def build_audit_report(
    repo: AuditRepository,
    audit_id: str,
    *,
    include_integrity: bool = True,
    severity_filter: str | None = None,
    rule_id_filter: str | None = None,
    policy_pack_filter: str | None = None,
    performance_metrics: dict[str, Any] | None = None,
) -> AuditExportReport:
    """Build a complete AuditExportReport strictly from persisted SQLite records."""
    record: StoredAuditRecord | None = repo.get_audit_run(audit_id)
    if record is None:
        raise StorageError(f"Audit run {audit_id!r} not found.")

    lifecycle: AuditLifecycleRecord | None = repo.get_audit_lifecycle_by_audit_id(audit_id)
    verification = repo.verify_audit_log() if include_integrity else None

    s = record.summary
    b = record.batch

    # Compute outcome counts strictly from persisted conversations
    class_counts = {
        "confirmed_violation": 0,
        "potential_violation": 0,
        "ambiguous": 0,
        "insufficient_evidence": 0,
        "inapplicable": 0,
        "unprocessable": 0,
    }
    pack_acc: dict[tuple[str, str], RuleApplicabilitySummary] = {}

    filtered_conversations: list[ConversationAuditResult] = []
    for cr in record.conversation_results:
        oc = cr.outcome_classification
        if oc in class_counts:
            class_counts[oc] += 1

        for ps in cr.evaluated_packs:
            key = (ps.policy_pack_id, ps.policy_pack_version)
            entry = pack_acc.get(key)
            if entry is None:
                entry = RuleApplicabilitySummary(
                    policy_pack_id=ps.policy_pack_id,
                    policy_pack_version=ps.policy_pack_version,
                )
                pack_acc[key] = entry
            if ps.applicability_status == "unknown_applicability":
                entry.unknown_applicability_conversations += 1
            elif ps.applicable:
                entry.applicable_conversations += 1
            else:
                entry.inapplicable_conversations += 1
            entry.total_rules_executed += ps.rules_executed
            entry.total_rules_skipped += ps.rules_skipped
            entry.total_rules_indeterminate += ps.rules_indeterminate

        if severity_filter or rule_id_filter or policy_pack_filter:
            kept_findings = [
                f
                for f in cr.findings
                if (severity_filter is None or f.severity.value == severity_filter)
                and (rule_id_filter is None or f.rule_id == rule_id_filter)
                and (policy_pack_filter is None or f.policy_pack_id == policy_pack_filter)
            ]
            filtered_conversations.append(cr.model_copy(update={"findings": kept_findings}))
        else:
            filtered_conversations.append(cr)

    return AuditExportReport(
        generated_at_utc=datetime.now(timezone.utc),
        audit_id=s.audit_id,
        batch_id=s.batch_id,
        lifecycle_state=lifecycle.state.value if lifecycle is not None else "persisted_legacy",
        processing_status=s.overall_status,
        evaluated_at_utc=s.evaluated_at_utc,
        ingested_at_utc=b.ingested_at_utc if b is not None else None,
        source_name=b.source_name if b is not None else s.source_name,
        file_sha256=b.file_sha256 if b is not None else None,
        policy_packs_used=s.policy_packs_used,
        accepted_count=b.accepted_count if b is not None else (s.accepted_count or 0),
        rejected_count=b.rejected_count if b is not None else (s.rejected_count or 0),
        rejected_records=b.rejected_records if b is not None else [],
        outcome_counts=AuditOutcomeCounts(
            total_conversations=s.total_conversations,
            clean_count=s.clean_count,
            violating_count=s.violating_count,
            error_count=s.error_count,
            confirmed_violation_calls=class_counts["confirmed_violation"],
            potential_violation_calls=class_counts["potential_violation"],
            ambiguous_calls=class_counts["ambiguous"],
            insufficient_evidence_calls=class_counts["insufficient_evidence"],
            inapplicable_calls=class_counts["inapplicable"],
            unprocessable_calls=class_counts["unprocessable"],
            total_findings=s.total_findings,
            total_evaluation_errors=s.total_evaluation_errors,
        ),
        rule_applicability=[pack_acc[k] for k in sorted(pack_acc)],
        conversation_results=filtered_conversations,
        integrity_verification=verification,
        performance=performance_metrics,
    )


def export_audit_report_json(report: AuditExportReport) -> str:
    """Serialize AuditExportReport deterministically as indented UTF-8 JSON."""
    return orjson.dumps(report.model_dump(mode="json"), option=orjson.OPT_INDENT_2).decode("utf-8")


def export_findings_csv(report: AuditExportReport) -> str:
    """Serialize persisted findings and evidence references from AuditExportReport as CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "audit_id",
            "batch_id",
            "processing_status",
            "lifecycle_state",
            "call_id",
            "domain",
            "jurisdiction",
            "finding_id",
            "policy_pack_id",
            "policy_pack_version",
            "rule_id",
            "rule_version",
            "category",
            "severity",
            "finding_status",
            "title",
            "explanation",
            "turn_indices",
            "event_ids",
            "excerpts",
            "evidence_ref_count",
            "evaluated_at_utc",
            "integrity_valid",
        ]
    )
    integrity_val = (
        str(report.integrity_verification.valid).lower()
        if report.integrity_verification is not None
        else "unchecked"
    )
    for cr in report.conversation_results:
        for f in cr.findings:
            writer.writerow(
                [
                    report.audit_id,
                    report.batch_id or "",
                    report.processing_status,
                    report.lifecycle_state or "",
                    cr.call_id,
                    cr.domain,
                    cr.jurisdiction,
                    f.finding_id,
                    f.policy_pack_id,
                    f.policy_pack_version,
                    f.rule_id,
                    f.rule_version,
                    f.category.value,
                    f.severity.value,
                    f.status.value,
                    f.title,
                    f.explanation,
                    "|".join(str(i) for i in f.turn_indices),
                    "|".join(f.event_ids),
                    " || ".join(f.excerpts),
                    len(f.evidence_references),
                    f.evaluated_at_utc.isoformat(),
                    integrity_val,
                ]
            )
    return buf.getvalue()
