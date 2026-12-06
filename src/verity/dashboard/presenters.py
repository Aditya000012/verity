"""Pure presentation, filtering, export, and state helpers for the VERITY Streamlit workbench."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import tempfile
from typing import Literal

import orjson
import pandas as pd

from verity.benchmark.models import BenchmarkReport, ConcurrencyExperimentResult
from verity.detection.models import BatchAuditResult, Finding, FindingStatus
from verity.evaluation.metrics import AmbiguousOutcome, ConfusionMetrics
from verity.ingestion.models import AcceptedRecord, Conversation, ValidationResult
from verity.policies.models import PolicyPack
from verity.storage.models import (
    AuditEventRecord,
    CallTraceRecord,
    StoredAuditRecord,
    StoredAuditRunSummary,
)

_SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
}


@dataclass(frozen=True, slots=True)
class UploadStateDecision:
    """Explicit state-transition decision for upload vs. rerun handling."""

    should_ingest: bool
    source_kind: Literal["upload", "sample", "keep"]
    new_uploaded_sig: tuple[str, str, int] | None


def compute_upload_signature(filename: str, raw_bytes: bytes) -> tuple[str, str, int]:
    """Build deterministic identity tuple for an uploaded batch file."""
    return (filename, hashlib.sha256(raw_bytes).hexdigest(), len(raw_bytes))


def decide_upload_ingestion(
    *,
    uploaded_filename: str | None,
    uploaded_bytes: bytes | None,
    last_uploaded_sig: tuple[str, str, int] | None,
    load_sample_clicked: bool,
) -> UploadStateDecision:
    """Determine whether Streamlit should run ingestion on this rerun.

    Prevents `st.file_uploader` from re-ingesting and clearing audit results on filter,
    tab, or verification reruns while ensuring genuine new uploads or explicit sample loads
    ingest once and invalidate stale audit state.
    """
    if load_sample_clicked:
        current_sig = (
            compute_upload_signature(uploaded_filename, uploaded_bytes)
            if uploaded_filename is not None and uploaded_bytes is not None
            else None
        )
        return UploadStateDecision(
            should_ingest=True,
            source_kind="sample",
            new_uploaded_sig=current_sig,
        )

    if uploaded_filename is not None and uploaded_bytes is not None:
        current_sig = compute_upload_signature(uploaded_filename, uploaded_bytes)
        if current_sig != last_uploaded_sig:
            return UploadStateDecision(
                should_ingest=True,
                source_kind="upload",
                new_uploaded_sig=current_sig,
            )
        return UploadStateDecision(
            should_ingest=False,
            source_kind="keep",
            new_uploaded_sig=current_sig,
        )

    return UploadStateDecision(
        should_ingest=False,
        source_kind="keep",
        new_uploaded_sig=None,
    )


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


def _classify_conversation_outcome_bucket(conv_res) -> tuple[str, int]:
    """Return human-readable outcome bucket and count of ambiguous/indeterminate findings."""
    indet_count = sum(
        1
        for f in conv_res.findings
        if f.status in {FindingStatus.AMBIGUOUS, FindingStatus.INSUFFICIENT_EVIDENCE}
    )
    if conv_res.evaluation_errors:
        return "Evaluation Error", indet_count
    if conv_res.findings and any(
        f.status in {FindingStatus.DETECTED, FindingStatus.POTENTIAL_VIOLATION}
        for f in conv_res.findings
    ):
        return "Violation", indet_count
    if conv_res.outcome_classification == "insufficient_evidence" or indet_count > 0:
        return "Indeterminate / Ambiguous", indet_count
    return "Clean", indet_count


def count_indeterminate_calls(batch_audit: BatchAuditResult) -> int:
    """Count audited conversations whose outcome is indeterminate/ambiguous without confirmed violation."""
    return sum(
        1
        for cr in batch_audit.conversation_results
        if _classify_conversation_outcome_bucket(cr)[0] == "Indeterminate / Ambiguous"
    )


def build_batch_outcome_counts_dataframe(
    result: ValidationResult,
    batch_audit: BatchAuditResult,
) -> pd.DataFrame:
    """Build mutually informative 4-way call/record outcome breakdown for chart display."""
    indet = count_indeterminate_calls(batch_audit)
    clean_only = max(0, batch_audit.clean_count - indet)
    rows = [
        {"outcome": "Clean", "count": clean_only},
        {"outcome": "Violating", "count": batch_audit.violating_count},
        {"outcome": "Indeterminate", "count": indet},
        {"outcome": "Quarantined", "count": result.rejected_count},
    ]
    return pd.DataFrame(rows)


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
        bucket, indet_cnt = _classify_conversation_outcome_bucket(conv_res)
        rows.append(
            {
                "call_id": conv_res.call_id,
                "domain": conv_res.domain,
                "jurisdiction": conv_res.jurisdiction,
                "outcome": bucket,
                "status": conv_res.status,
                "findings_count": len(conv_res.findings),
                "indeterminate_findings": indet_cnt,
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


def sort_findings(
    findings: list[Finding],
    *,
    sort_by: Literal["severity", "rule_id", "call_id", "category", "finding_id"] = "severity",
    descending: bool = False,
) -> list[Finding]:
    """Deterministically sort findings by severity rank or metadata attribute."""
    if sort_by == "severity":
        # Ascending by severity means highest severity ("critical" rank 0) first.
        def _key(f: Finding) -> tuple[int, str, str, str]:
            return (_SEVERITY_RANK.get(f.severity.value, 99), f.call_id, f.rule_id, f.finding_id)
    elif sort_by == "rule_id":
        def _key(f: Finding) -> tuple[int, str, str, str]:
            return (0, f.rule_id, f.call_id, f.finding_id)
    elif sort_by == "call_id":
        def _key(f: Finding) -> tuple[int, str, str, str]:
            return (0, f.call_id, f.rule_id, f.finding_id)
    elif sort_by == "category":
        def _key(f: Finding) -> tuple[int, str, str, str]:
            return (0, f.category.value, f.rule_id, f.finding_id)
    else:
        def _key(f: Finding) -> tuple[int, str, str, str]:
            return (0, f.finding_id, f.call_id, f.rule_id)

    return sorted(findings, key=_key, reverse=descending)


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
                "policy_pack_version": f.policy_pack_version,
                "rule_id": f.rule_id,
                "rule_version": f.rule_version,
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


def build_rule_counts_dataframe(findings: list[Finding]) -> pd.DataFrame:
    """Return triggered rule counts sorted descending by count then rule_id."""
    counts = Counter(f.rule_id for f in findings)
    rows = [
        {"rule_id": rid, "count": cnt}
        for rid, cnt in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return pd.DataFrame(rows)


def export_batch_audit_json(batch_audit: BatchAuditResult) -> str:
    """Serialize validated BatchAuditResult into deterministic formatted JSON."""
    payload = batch_audit.model_dump(mode="json")
    return orjson.dumps(payload, option=orjson.OPT_INDENT_2).decode("utf-8")


def export_findings_csv(findings: list[Finding]) -> str:
    """Serialize validated Finding objects into CSV text."""
    rows = []
    for f in findings:
        rows.append(
            {
                "finding_id": f.finding_id,
                "call_id": f.call_id,
                "severity": f.severity.value,
                "category": f.category.value,
                "policy_pack_id": f.policy_pack_id,
                "policy_pack_version": f.policy_pack_version,
                "rule_id": f.rule_id,
                "rule_version": f.rule_version,
                "title": f.title,
                "explanation": f.explanation,
                "turn_indices": ";".join(str(t) for t in f.turn_indices),
                "event_ids": ";".join(f.event_ids),
                "excerpts": " | ".join(f.excerpts),
                "evaluated_at_utc": f.evaluated_at_utc.isoformat(),
            }
        )
    df = pd.DataFrame(
        rows,
        columns=[
            "finding_id",
            "call_id",
            "severity",
            "category",
            "policy_pack_id",
            "policy_pack_version",
            "rule_id",
            "rule_version",
            "title",
            "explanation",
            "turn_indices",
            "event_ids",
            "excerpts",
            "evaluated_at_utc",
        ],
    )
    buf = io.StringIO()
    df.to_csv(buf, index=False)
    return buf.getvalue()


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
    """Summarize persisted audit runs for history and overview activity tables."""
    rows = []
    for run in runs:
        rows.append(
            {
                "audit_id": run.audit_id,
                "batch_id": run.batch_id or "-",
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


def build_audit_events_dataframe(events: list[AuditEventRecord]) -> pd.DataFrame:
    """Summarize persisted hash-chained audit events."""
    rows = []
    for ev in events:
        rows.append(
            {
                "seq_id": ev.seq_id,
                "event_type": ev.event_type,
                "occurred_at_utc": ev.occurred_at_utc.isoformat(),
                "audit_id": ev.audit_id or "-",
                "batch_id": ev.batch_id or "-",
                "hash_version": ev.hash_version,
                "event_hash_short": ev.event_hash[:16],
                "prev_hash_short": ev.prev_hash[:16],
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
    """Flatten stored findings for inspection in Audit Integrity."""
    all_findings = [f for cr in record.conversation_results for f in cr.findings]
    return build_findings_dataframe(all_findings)


def build_confusion_metrics_dataframe(metrics_list: Sequence[ConfusionMetrics]) -> pd.DataFrame:
    """Convert ConfusionMetrics slices into a clean tabular matrix."""
    rows = []
    for m in metrics_list:
        rows.append(
            {
                "scope": m.scope_id,
                "tp": m.tp,
                "fp": m.fp,
                "tn": m.tn,
                "fn": m.fn,
                "support_pos": m.support_positive,
                "support_neg": m.support_negative,
                "precision": m.precision,
                "recall": m.recall,
                "f1": m.f1,
                "fpr": m.fpr,
                "fnr": m.fnr,
                "excluded_inapplicable": m.excluded_inapplicable_cells,
                "excluded_ambiguous": m.excluded_ambiguous_cases,
            }
        )
    return pd.DataFrame(rows)


def build_ambiguous_outcomes_dataframe(outcomes: Sequence[AmbiguousOutcome]) -> pd.DataFrame:
    """Format excluded ambiguous boundary cases transparently."""
    rows = []
    for item in outcomes:
        rows.append(
            {
                "call_id": item.call_id,
                "split": item.split,
                "threat_area": item.threat_area,
                "case_kind": item.case_kind,
                "flagged": item.flagged,
                "predicted_rules": ", ".join(item.predicted_rule_ids) or "none",
                "rationale": item.rationale,
            }
        )
    return pd.DataFrame(rows)


def build_benchmark_stages_dataframe(report: BenchmarkReport) -> pd.DataFrame:
    """Format measured Phase 4 benchmark stages cleanly."""
    rows = []
    for name in ("ingestion", "evaluation", "persistence", "verification", "end_to_end"):
        sm = report.stages.get(name)
        if sm is None:
            continue
        heap_mb = (
            round(sm.memory.tracemalloc_peak_bytes / (1024 * 1024), 2)
            if sm.memory.tracemalloc_peak_bytes is not None
            else None
        )
        rss_mb = (
            round(sm.memory.process_peak_rss_bytes / (1024 * 1024), 2)
            if sm.memory.process_peak_rss_bytes is not None
            else None
        )
        rows.append(
            {
                "stage": sm.stage_name,
                "conversations": sm.conversations_processed,
                "batches": sm.batches_processed,
                "elapsed_s": round(sm.elapsed_seconds, 4),
                "throughput_conv_s": sm.throughput_conv_per_sec,
                "avg_ms": sm.avg_ms_per_conversation,
                "p50_ms": sm.latency.p50_ms,
                "p95_ms": sm.latency.p95_ms,
                "p99_ms": sm.latency.p99_ms,
                "latency_scope": sm.latency.granularity,
                "heap_peak_mb": heap_mb,
                "process_peak_rss_mb": rss_mb,
                "db_size_bytes": sm.db_size_bytes,
                "integrity_verified": sm.integrity_verified,
            }
        )
    return pd.DataFrame(rows)


def build_concurrency_dataframe(items: Sequence[ConcurrencyExperimentResult]) -> pd.DataFrame:
    """Format measured SQLite WAL concurrency experiment results."""
    rows = []
    for item in items:
        rows.append(
            {
                "experiment": item.experiment_name,
                "writers": item.writers,
                "readers": item.readers,
                "targeted_convs": item.conversations_targeted,
                "batches": item.batches_submitted,
                "succeeded_writes": item.succeeded_writes,
                "write_errors": item.lock_or_storage_errors,
                "elapsed_s": round(item.elapsed_seconds, 4),
                "write_tps": item.throughput_conv_per_sec,
                "reads_completed": item.reads_completed,
                "read_qps": item.read_throughput_qps,
                "read_errors": item.read_errors,
                "chain_valid_after": item.chain_valid_after,
                "notes": item.notes,
            }
        )
    return pd.DataFrame(rows)


def discover_saved_benchmark_reports(report_dir: Path | None = None) -> list[Path]:
    """Locate saved Phase 4 JSON benchmark reports in system TEMP."""
    target = report_dir or (Path(tempfile.gettempdir()) / "verity_benchmarks")
    if not target.exists():
        return []
    return sorted(
        target.glob("benchmark_report_*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )


def load_saved_benchmark_report(path: Path) -> BenchmarkReport:
    """Load and validate an archived BenchmarkReport JSON file."""
    return BenchmarkReport.model_validate(orjson.loads(path.read_bytes()))


def build_policy_packs_dataframe(packs: Sequence[PolicyPack]) -> pd.DataFrame:
    """Format policy pack registry metadata without exposing local filesystem paths."""
    rows = []
    for p in packs:
        enabled_rules = sum(1 for r in p.rules if r.enabled)
        rows.append(
            {
                "pack_id": p.pack_id,
                "name": p.name,
                "version": p.version,
                "enabled": p.enabled,
                "domain": p.domain,
                "jurisdiction": p.jurisdiction,
                "classification": p.policy_classification,
                "total_rules": len(p.rules),
                "enabled_rules": enabled_rules,
                "description": p.description,
            }
        )
    return pd.DataFrame(rows)


def build_policy_rules_dataframe(pack: PolicyPack) -> pd.DataFrame:
    """Format rules belonging to a PolicyPack with safe non-sensitive config summary."""
    rows = []
    for r in pack.rules:
        app_text = "pack default"
        if r.applicability is not None:
            parts = []
            if r.applicability.domains is not None:
                parts.append(f"domains={','.join(r.applicability.domains)}")
            if r.applicability.jurisdictions is not None:
                parts.append(f"jurisdictions={','.join(r.applicability.jurisdictions)}")
            if r.applicability.min_turns is not None:
                parts.append(f"min_turns>={r.applicability.min_turns}")
            app_text = "; ".join(parts) or "pack default"
        rows.append(
            {
                "rule_id": r.rule_id,
                "version": r.version,
                "enabled": r.enabled,
                "severity": r.severity.value,
                "category": r.category.value,
                "rule_type": r.rule_type.value,
                "name": r.name,
                "applicability": app_text,
                "description": r.description,
                "config_summary": json.dumps(r.config, sort_keys=True),
            }
        )
    return pd.DataFrame(rows)


def build_structured_events_dataframe(conversation: Conversation) -> pd.DataFrame:
    """Summarize structured events highlighting claimed vs. boundary-enforced effective provenance."""
    rows = []
    for ev in conversation.structured_events:
        claimed = ev.claimed_provenance
        eff = ev.effective_provenance
        payload_preview = json.dumps(ev.payload, sort_keys=True) if ev.payload else "{}"
        if len(payload_preview) > 96:
            payload_preview = payload_preview[:93] + "..."
        rows.append(
            {
                "event_id": ev.event_id,
                "event_type": ev.event_type,
                "turn_index": ev.turn_index if ev.turn_index is not None else "-",
                "claimed_trust": claimed.trust_tier.value,
                "effective_trust": eff.effective_trust_tier.value,
                "state_eligible": eff.eligible_for_state_elevation,
                "crypto_verified": eff.cryptographic_proof_verified,
                "payload_preview": payload_preview,
            }
        )
    return pd.DataFrame(rows)


def build_trusted_metadata_summary(conversation: Conversation) -> dict[str, str]:
    """Build compact key-value mapping of boundary-assigned trusted metadata."""
    tm = conversation.trusted_metadata
    ev = conversation.record_evidence
    return {
        "Batch ID": f"`{tm.batch_id}`",
        "Boundary ID": f"`{tm.boundary_id}`",
        "Ingestion Channel": f"`{tm.ingestion_channel}`",
        "Source": f"`{tm.ingestion_source}` (`{tm.source_format}`)",
        "File SHA-256": f"`{tm.file_sha256[:16]}...`",
        "Ingested (UTC)": tm.ingested_at_utc.isoformat(),
        "Record Evidence": f"`{ev.evidence_kind}`",
    }


def build_call_traces_dataframe(traces: Sequence[CallTraceRecord]) -> pd.DataFrame:
    """Summarize persisted 10-stage call traceability lifecycle rows from SQLite."""
    rows = []
    for tr in traces:
        rows.append(
            {
                "call_id": tr.call_id,
                "stage": tr.current_stage.value,
                "terminal_status": tr.terminal_status or "-",
                "provenance_tier": tr.provenance_tier,
                "findings": len(tr.finding_ids),
                "retries": tr.retry_count,
                "duplicates": tr.duplicate_count,
                "conflicts": tr.conflicting_duplicate_count,
                "audit_id": tr.audit_id or "-",
                "updated_at_utc": tr.updated_at_utc.isoformat(),
            }
        )
    return pd.DataFrame(rows)


def build_call_trace_steps_dataframe(trace: CallTraceRecord) -> pd.DataFrame:
    """Format chronological lifecycle stage transitions for one call_id."""
    rows = []
    for step in trace.stage_history:
        rows.append(
            {
                "at_utc": step.at_utc.isoformat(),
                "stage": step.stage.value,
                "event_id": step.event_id or "-",
                "note": step.note or "-",
            }
        )
    return pd.DataFrame(rows)
