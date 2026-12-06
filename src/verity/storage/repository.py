"""Transactional SQLite repository for ingestion batches, audit runs, findings, and evidence."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from verity.streaming.models import (
        ConversationAssemblyState,
        StreamCheckpoint,
        StreamProcessingStats,
    )
    from verity.streaming.reconstructor import PendingSeenEvent

from verity.detection.models import (
    BatchAuditResult,
    ConversationAuditResult,
    EvidenceReference,
    Finding,
    FindingStatus,
    PackEvaluationSummary,
    RuleExecutionError,
)
from verity.policies.models import RuleCategory, Severity
from verity.storage.audit_log import (
    GENESIS_HASH,
    append_audit_event_in_tx,
    canonical_conversation_result_dict,
    canonical_evidence_ref_dict,
    canonical_finding_dict,
    canonicalize_json,
    canonicalize_utc_timestamp,
    compute_audit_digest,
    compute_batch_digest,
    compute_finding_digest,
    list_audit_events,
)
from verity.storage.database import open_connection, run_with_write_retry, write_transaction
from verity.storage.models import (
    AuditEventRecord,
    AuditLifecycleRecord,
    AuditLifecycleState,
    CallTraceRecord,
    CallTraceStage,
    CallTraceStep,
    ChainVerificationResult,
    EnqueueIngressOutcome,
    IngressEventStatus,
    IngressQueueItem,
    InvalidLifecycleTransitionError,
    LifecycleTransitionEntry,
    OperationalMetricsSnapshot,
    PersistAuditOutcome,
    StorageConflictError,
    StorageError,
    StoredAuditRecord,
    StoredAuditRunSummary,
    StoredBatchSummary,
    WorkerStateRecord,
    WorkerStatus,
    validate_lifecycle_transition,
)
from verity.storage.schema import initialize_database
from verity.storage.verification import verify_audit_chain, verify_audit_chain_conn


def _overall_audit_status(
    batch_audit: BatchAuditResult,
) -> Literal["clean", "violations_detected", "evaluation_error", "violations_and_errors"]:
    has_findings = batch_audit.total_findings > 0
    has_errors = batch_audit.total_evaluation_errors > 0
    if has_findings and has_errors:
        return "violations_and_errors"
    if has_errors:
        return "evaluation_error"
    if has_findings:
        return "violations_detected"
    return "clean"


def _rejected_summary_payload(batch_audit: BatchAuditResult) -> list[dict[str, Any]]:
    """Extract structured rejection metadata without storing sensitive raw payloads."""
    vr = batch_audit.validation_result
    items: list[dict[str, Any]] = []
    for rej in vr.rejected:
        ev = rej.record_evidence
        items.append(
            {
                "record_index": rej.record_index,
                "source_line": rej.source_line,
                "call_id_hint": rej.call_id_hint,
                "evidence_kind": ev.evidence_kind,
                "file_sha256": ev.file_sha256,
                "exact_record_sha256": ev.exact_record_sha256,
                "re_serialized_sha256": ev.re_serialized_sha256,
                "errors": [e.model_dump(mode="json") for e in rej.errors],
            }
        )
    return items


def _prepare_batch_audit_digests(batch_audit: BatchAuditResult) -> dict[str, Any]:
    """Compute canonical digests and serialized JSON payloads outside the SQLite write lock."""
    vr = batch_audit.validation_result
    ingested_ts = canonicalize_utc_timestamp(vr.ingested_at_utc)
    evaluated_ts = canonicalize_utc_timestamp(batch_audit.evaluated_at_utc)

    rejected_items = _rejected_summary_payload(batch_audit)
    rejected_json = canonicalize_json(rejected_items)
    packs_json = canonicalize_json(batch_audit.policy_packs_used)
    overall_status = _overall_audit_status(batch_audit)

    batch_digest = compute_batch_digest(
        batch_id=vr.batch_id,
        source_name=vr.source_name,
        source_format=vr.source_format,
        file_sha256=vr.file_sha256,
        utf8_valid=vr.utf8_valid,
        ingested_at_utc=ingested_ts,
        total_records=vr.total_records,
        accepted_count=vr.accepted_count,
        rejected_count=vr.rejected_count,
        rejected_records=rejected_items,
    )

    canonical_conversations: list[dict[str, Any]] = []
    finding_digests_by_id: dict[str, str] = {}
    for conv_res in batch_audit.conversation_results:
        canonical_findings: list[dict[str, Any]] = []
        for f in conv_res.findings:
            ref_dicts = [
                canonical_evidence_ref_dict(
                    source_type=ref.source_type,
                    turn_index=ref.turn_index,
                    event_id=ref.event_id,
                    field_path=ref.field_path,
                    excerpt=ref.excerpt,
                )
                for ref in f.evidence_references
            ]
            f_dict = canonical_finding_dict(
                finding_id=f.finding_id,
                call_id=f.call_id,
                policy_pack_id=f.policy_pack_id,
                policy_pack_version=f.policy_pack_version,
                rule_id=f.rule_id,
                rule_version=f.rule_version,
                category=f.category.value,
                severity=f.severity.value,
                status=f.status.value,
                title=f.title,
                explanation=f.explanation,
                evidence_references=ref_dicts,
                turn_indices=list(f.turn_indices),
                event_ids=list(f.event_ids),
                excerpts=list(f.excerpts),
                evaluated_at_utc=canonicalize_utc_timestamp(f.evaluated_at_utc),
                evaluation_metadata=f.evaluation_metadata,
            )
            finding_digests_by_id[f.finding_id] = compute_finding_digest(f_dict)
            canonical_findings.append(f_dict)

        canonical_conversations.append(
            canonical_conversation_result_dict(
                call_id=conv_res.call_id,
                domain=conv_res.domain,
                jurisdiction=conv_res.jurisdiction,
                status=conv_res.status,
                evaluated_packs=[p.model_dump(mode="json") for p in conv_res.evaluated_packs],
                findings=canonical_findings,
                evaluation_errors=[e.model_dump(mode="json") for e in conv_res.evaluation_errors],
            )
        )

    audit_digest = compute_audit_digest(
        audit_id=batch_audit.audit_id,
        batch_id=vr.batch_id,
        evaluated_at_utc=evaluated_ts,
        policy_packs_used=batch_audit.policy_packs_used,
        total_conversations=len(batch_audit.conversation_results),
        clean_count=batch_audit.clean_count,
        violating_count=batch_audit.violating_count,
        error_count=batch_audit.error_count,
        total_findings=batch_audit.total_findings,
        total_evaluation_errors=batch_audit.total_evaluation_errors,
        overall_status=overall_status,
        conversations=canonical_conversations,
    )
    return {
        "ingested_ts": ingested_ts,
        "evaluated_ts": evaluated_ts,
        "rejected_json": rejected_json,
        "packs_json": packs_json,
        "overall_status": overall_status,
        "batch_digest": batch_digest,
        "finding_digests_by_id": finding_digests_by_id,
        "audit_digest": audit_digest,
    }


def _persist_batch_audit_in_tx(
    conn: sqlite3.Connection,
    batch_audit: BatchAuditResult,
    prepared: dict[str, Any],
) -> PersistAuditOutcome:
    """Persist batch, audit run, results, findings, evidence, and chain events in an active TX."""
    vr = batch_audit.validation_result
    ingested_ts: str = prepared["ingested_ts"]
    evaluated_ts: str = prepared["evaluated_ts"]
    rejected_json: str = prepared["rejected_json"]
    packs_json: str = prepared["packs_json"]
    overall_status: str = prepared["overall_status"]
    batch_digest: str = prepared["batch_digest"]
    finding_digests_by_id: dict[str, str] = prepared["finding_digests_by_id"]
    audit_digest: str = prepared["audit_digest"]

    events_appended = 0

    existing_batch = conn.execute(
        "SELECT content_digest FROM ingestion_batches WHERE batch_id = ?;",
        (vr.batch_id,),
    ).fetchone()
    if existing_batch is not None:
        if str(existing_batch["content_digest"]) != batch_digest:
            raise StorageConflictError(
                f"Conflicting content for existing batch_id {vr.batch_id!r}."
            )
        ingest_ev = conn.execute(
            """
            SELECT event_type, batch_id, payload_json
            FROM audit_events
            WHERE event_id = ?;
            """,
            (f"evt_ingest_{vr.batch_id}",),
        ).fetchone()
        if (
            ingest_ev is None
            or ingest_ev["event_type"] != "INGESTION_BATCH_RECORDED"
            or ingest_ev["batch_id"] != vr.batch_id
            or json.loads(str(ingest_ev["payload_json"])).get("content_digest") != batch_digest
        ):
            raise StorageConflictError(
                f"Inconsistent audit_events state for existing batch_id {vr.batch_id!r}."
            )
    else:
        utf8_int = None if vr.utf8_valid is None else (1 if vr.utf8_valid else 0)
        conn.execute(
            """
            INSERT INTO ingestion_batches (
                batch_id, source_name, source_format, file_sha256, utf8_valid,
                ingested_at_utc, total_records, accepted_count, rejected_count,
                rejected_summary_json, content_digest
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                vr.batch_id,
                vr.source_name,
                vr.source_format,
                vr.file_sha256,
                utf8_int,
                ingested_ts,
                vr.total_records,
                vr.accepted_count,
                vr.rejected_count,
                rejected_json,
                batch_digest,
            ),
        )
        _, created_ingest_ev = append_audit_event_in_tx(
            conn,
            event_id=f"evt_ingest_{vr.batch_id}",
            event_type="INGESTION_BATCH_RECORDED",
            occurred_at_utc=vr.ingested_at_utc,
            batch_id=vr.batch_id,
            audit_id=None,
            payload={
                "batch_id": vr.batch_id,
                "source_name": vr.source_name,
                "source_format": vr.source_format,
                "file_sha256": vr.file_sha256,
                "total_records": vr.total_records,
                "accepted_count": vr.accepted_count,
                "rejected_count": vr.rejected_count,
                "content_digest": batch_digest,
            },
        )
        if created_ingest_ev:
            events_appended += 1

    existing_audit = conn.execute(
        "SELECT content_digest FROM audit_runs WHERE audit_id = ?;",
        (batch_audit.audit_id,),
    ).fetchone()
    if existing_audit is not None:
        if str(existing_audit["content_digest"]) != audit_digest:
            raise StorageConflictError(
                f"Conflicting content for existing audit_id {batch_audit.audit_id!r}."
            )
        audit_ev = conn.execute(
            """
            SELECT event_type, batch_id, audit_id, payload_json
            FROM audit_events
            WHERE event_id = ?;
            """,
            (f"evt_audit_{batch_audit.audit_id}",),
        ).fetchone()
        if (
            audit_ev is None
            or audit_ev["event_type"] != "AUDIT_RUN_COMPLETED"
            or audit_ev["audit_id"] != batch_audit.audit_id
            or audit_ev["batch_id"] != vr.batch_id
            or json.loads(str(audit_ev["payload_json"])).get("content_digest") != audit_digest
        ):
            raise StorageConflictError(
                f"Inconsistent audit_events state for existing audit_id {batch_audit.audit_id!r}."
            )
        tip = conn.execute(
            "SELECT event_hash FROM audit_events ORDER BY seq_id DESC LIMIT 1;"
        ).fetchone()
        latest_hash = str(tip["event_hash"]) if tip is not None else GENESIS_HASH
        return PersistAuditOutcome(
            status="already_exists",
            audit_id=batch_audit.audit_id,
            batch_id=vr.batch_id,
            events_appended=events_appended,
            latest_chain_hash=latest_hash,
        )

    conn.execute(
        """
        INSERT INTO audit_runs (
            audit_id, batch_id, evaluated_at_utc, policy_packs_json,
            total_conversations, clean_count, violating_count, error_count,
            total_findings, total_evaluation_errors, overall_status, content_digest
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            batch_audit.audit_id,
            vr.batch_id,
            evaluated_ts,
            packs_json,
            len(batch_audit.conversation_results),
            batch_audit.clean_count,
            batch_audit.violating_count,
            batch_audit.error_count,
            batch_audit.total_findings,
            batch_audit.total_evaluation_errors,
            overall_status,
            audit_digest,
        ),
    )

    conv_rows: list[tuple[Any, ...]] = []
    finding_rows: list[tuple[Any, ...]] = []
    evidence_rows: list[tuple[Any, ...]] = []

    for conv_res in batch_audit.conversation_results:
        conv_rows.append(
            (
                batch_audit.audit_id,
                conv_res.call_id,
                conv_res.domain,
                conv_res.jurisdiction,
                conv_res.status,
                canonicalize_json([p.model_dump(mode="json") for p in conv_res.evaluated_packs]),
                canonicalize_json([e.model_dump(mode="json") for e in conv_res.evaluation_errors]),
            )
        )
        for f in conv_res.findings:
            f_digest = finding_digests_by_id[f.finding_id]
            finding_rows.append(
                (
                    batch_audit.audit_id,
                    f.finding_id,
                    f.call_id,
                    f.policy_pack_id,
                    f.policy_pack_version,
                    f.rule_id,
                    f.rule_version,
                    f.category.value,
                    f.severity.value,
                    f.status.value,
                    f.title,
                    f.explanation,
                    canonicalize_json(f.turn_indices),
                    canonicalize_json(f.event_ids),
                    canonicalize_json(f.excerpts),
                    canonicalize_utc_timestamp(f.evaluated_at_utc),
                    canonicalize_json(f.evaluation_metadata),
                    f_digest,
                )
            )
            for ref_idx, ref in enumerate(f.evidence_references):
                evidence_rows.append(
                    (
                        batch_audit.audit_id,
                        f.finding_id,
                        ref_idx,
                        ref.source_type,
                        ref.turn_index,
                        ref.event_id,
                        ref.field_path,
                        ref.excerpt,
                    )
                )

    if conv_rows:
        conn.executemany(
            """
            INSERT INTO conversation_audit_results (
                audit_id, call_id, domain, jurisdiction, status,
                evaluated_packs_json, evaluation_errors_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            conv_rows,
        )

    if finding_rows:
        conn.executemany(
            """
            INSERT INTO findings (
                audit_id, finding_id, call_id, policy_pack_id, policy_pack_version,
                rule_id, rule_version, category, severity, status, title, explanation,
                turn_indices_json, event_ids_json, excerpts_json,
                evaluated_at_utc, evaluation_metadata_json, content_digest
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            finding_rows,
        )

    if evidence_rows:
        conn.executemany(
            """
            INSERT INTO evidence_references (
                audit_id, finding_id, ref_index, source_type,
                turn_index, event_id, field_path, excerpt
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            evidence_rows,
        )

    audit_event, created_audit_ev = append_audit_event_in_tx(
        conn,
        event_id=f"evt_audit_{batch_audit.audit_id}",
        event_type="AUDIT_RUN_COMPLETED",
        occurred_at_utc=batch_audit.evaluated_at_utc,
        batch_id=vr.batch_id,
        audit_id=batch_audit.audit_id,
        payload={
            "audit_id": batch_audit.audit_id,
            "batch_id": vr.batch_id,
            "policy_packs_used": batch_audit.policy_packs_used,
            "total_conversations": len(batch_audit.conversation_results),
            "clean_count": batch_audit.clean_count,
            "violating_count": batch_audit.violating_count,
            "error_count": batch_audit.error_count,
            "total_findings": batch_audit.total_findings,
            "total_evaluation_errors": batch_audit.total_evaluation_errors,
            "overall_status": overall_status,
            "content_digest": audit_digest,
        },
    )
    if created_audit_ev:
        events_appended += 1

    return PersistAuditOutcome(
        status="persisted",
        audit_id=batch_audit.audit_id,
        batch_id=vr.batch_id,
        events_appended=events_appended,
        latest_chain_hash=audit_event.event_hash,
    )


class AuditRepository:
    """Repository boundary isolating SQLite persistence from detection and UI."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path.expanduser().resolve()
        self._initialized = False

    def ensure_initialized(self) -> int:
        """Idempotently initialize or migrate the SQLite database."""
        ver = initialize_database(self.db_path)
        self._initialized = True
        return ver

    def save_batch_audit(self, batch_audit: BatchAuditResult) -> PersistAuditOutcome:
        """Persist batch, audit run, conversations, findings, evidence, and audit events atomically."""
        if not self._initialized or not self.db_path.exists():
            self.ensure_initialized()

        def _tx() -> PersistAuditOutcome:
            prepared = _prepare_batch_audit_digests(batch_audit)
            with write_transaction(self.db_path) as conn:
                return _persist_batch_audit_in_tx(conn, batch_audit, prepared)

        return run_with_write_retry(_tx)

    def list_audit_runs(self, *, limit: int = 50, offset: int = 0) -> list[StoredAuditRunSummary]:
        """List persisted audit runs ordered most-recent first using a single indexed query."""
        if not self.db_path.exists():
            return []
        conn = open_connection(self.db_path, read_only=True)
        try:
            rows = conn.execute(
                """
                SELECT a.audit_id, a.batch_id, a.evaluated_at_utc, a.policy_packs_json,
                       a.total_conversations, a.clean_count, a.violating_count, a.error_count,
                       a.total_findings, a.total_evaluation_errors, a.overall_status,
                       b.source_name, b.accepted_count, b.rejected_count
                FROM audit_runs AS a
                LEFT JOIN ingestion_batches AS b ON a.batch_id = b.batch_id
                ORDER BY a.evaluated_at_utc DESC, a.audit_id DESC
                LIMIT ? OFFSET ?;
                """,
                (int(limit), int(offset)),
            ).fetchall()
            return [self._row_to_run_summary(r) for r in rows]
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise StorageError(f"Failed to query audit runs: {exc}") from exc
        finally:
            conn.close()

    def get_audit_run(self, audit_id: str) -> StoredAuditRecord | None:
        """Reconstruct a stored audit run, batch summary, findings, and evidence without N+1 queries."""
        if not self.db_path.exists():
            return None
        conn = open_connection(self.db_path, read_only=True)
        try:
            run_row = conn.execute(
                """
                SELECT a.audit_id, a.batch_id, a.evaluated_at_utc, a.policy_packs_json,
                       a.total_conversations, a.clean_count, a.violating_count, a.error_count,
                       a.total_findings, a.total_evaluation_errors, a.overall_status,
                       b.source_name, b.source_format, b.file_sha256, b.utf8_valid,
                       b.ingested_at_utc, b.total_records, b.accepted_count, b.rejected_count,
                       b.rejected_summary_json
                FROM audit_runs AS a
                LEFT JOIN ingestion_batches AS b ON a.batch_id = b.batch_id
                WHERE a.audit_id = ?;
                """,
                (audit_id,),
            ).fetchone()
            if run_row is None:
                return None

            summary = self._row_to_run_summary(run_row)
            batch: StoredBatchSummary | None = None
            if run_row["batch_id"] is not None and run_row["source_format"] is not None:
                utf8_raw = run_row["utf8_valid"]
                utf8_val = None if utf8_raw is None else bool(int(utf8_raw))
                batch = StoredBatchSummary(
                    batch_id=str(run_row["batch_id"]),
                    source_name=str(run_row["source_name"]),
                    source_format=str(run_row["source_format"]),  # type: ignore[arg-type]
                    file_sha256=str(run_row["file_sha256"]),
                    utf8_valid=utf8_val,
                    ingested_at_utc=datetime.fromisoformat(str(run_row["ingested_at_utc"])),
                    total_records=int(run_row["total_records"]),
                    accepted_count=int(run_row["accepted_count"]),
                    rejected_count=int(run_row["rejected_count"]),
                    rejected_records=json.loads(str(run_row["rejected_summary_json"])),
                )

            conv_rows = conn.execute(
                """
                SELECT call_id, domain, jurisdiction, status,
                       evaluated_packs_json, evaluation_errors_json
                FROM conversation_audit_results
                WHERE audit_id = ?
                ORDER BY rowid ASC;
                """,
                (audit_id,),
            ).fetchall()

            ev_rows = conn.execute(
                """
                SELECT finding_id, ref_index, source_type, turn_index, event_id, field_path, excerpt
                FROM evidence_references
                WHERE audit_id = ?
                ORDER BY finding_id ASC, ref_index ASC;
                """,
                (audit_id,),
            ).fetchall()
            evidence_by_finding: dict[str, list[EvidenceReference]] = defaultdict(list)
            for er in ev_rows:
                evidence_by_finding[str(er["finding_id"])].append(
                    EvidenceReference(
                        source_type=str(er["source_type"]),  # type: ignore[arg-type]
                        turn_index=er["turn_index"],
                        event_id=er["event_id"],
                        field_path=er["field_path"],
                        excerpt=er["excerpt"],
                    )
                )

            finding_rows = conn.execute(
                """
                SELECT finding_id, call_id, policy_pack_id, policy_pack_version,
                       rule_id, rule_version, category, severity, status, title, explanation,
                       turn_indices_json, event_ids_json, excerpts_json,
                       evaluated_at_utc, evaluation_metadata_json
                FROM findings
                WHERE audit_id = ?
                ORDER BY rowid ASC;
                """,
                (audit_id,),
            ).fetchall()
            findings_by_call: dict[str, list[Finding]] = defaultdict(list)
            for fr in finding_rows:
                fid = str(fr["finding_id"])
                findings_by_call[str(fr["call_id"])].append(
                    Finding(
                        finding_id=fid,
                        call_id=str(fr["call_id"]),
                        policy_pack_id=str(fr["policy_pack_id"]),
                        policy_pack_version=str(fr["policy_pack_version"]),
                        rule_id=str(fr["rule_id"]),
                        rule_version=str(fr["rule_version"]),
                        category=RuleCategory(str(fr["category"])),
                        severity=Severity(str(fr["severity"])),
                        status=FindingStatus(str(fr["status"])),
                        title=str(fr["title"]),
                        explanation=str(fr["explanation"]),
                        evidence_references=evidence_by_finding.get(fid, []),
                        turn_indices=json.loads(str(fr["turn_indices_json"])),
                        event_ids=json.loads(str(fr["event_ids_json"])),
                        excerpts=json.loads(str(fr["excerpts_json"])),
                        evaluated_at_utc=datetime.fromisoformat(str(fr["evaluated_at_utc"])),
                        evaluation_metadata=json.loads(str(fr["evaluation_metadata_json"])),
                    )
                )

            conversation_results: list[ConversationAuditResult] = []
            for cr in conv_rows:
                cid = str(cr["call_id"])
                conversation_results.append(
                    ConversationAuditResult(
                        call_id=cid,
                        domain=str(cr["domain"]),
                        jurisdiction=str(cr["jurisdiction"]),
                        status=str(cr["status"]),  # type: ignore[arg-type]
                        evaluated_packs=[
                            PackEvaluationSummary.model_validate(item)
                            for item in json.loads(str(cr["evaluated_packs_json"]))
                        ],
                        findings=findings_by_call.get(cid, []),
                        evaluation_errors=[
                            RuleExecutionError.model_validate(item)
                            for item in json.loads(str(cr["evaluation_errors_json"]))
                        ],
                    )
                )

            return StoredAuditRecord(
                summary=summary,
                batch=batch,
                conversation_results=conversation_results,
            )
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise StorageError(f"Failed to load audit run {audit_id!r}: {exc}") from exc
        finally:
            conn.close()

    def verify_audit_log(
        self,
        *,
        chunk_size: int = 500,
        expected_tip_hash: str | None = None,
    ) -> ChainVerificationResult:
        """Independently verify the stored audit_events SHA-256 hash chain."""
        return verify_audit_chain(
            self.db_path,
            chunk_size=chunk_size,
            expected_tip_hash=expected_tip_hash,
        )

    def list_events(self, *, limit: int = 100, offset: int = 0) -> list[AuditEventRecord]:
        """List stored audit events ordered by seq_id."""
        if not self.db_path.exists():
            return []
        return list_audit_events(self.db_path, limit=limit, offset=offset)

    # ------------------------------------------------------------------
    # Streaming checkpoint, deduplication, and atomic chunk commits
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_stream_checkpoint(row: sqlite3.Row) -> "StreamCheckpoint":
        from verity.streaming.models import StreamCheckpoint, StreamProcessingStats

        lease_raw = row["lease_expires_at_utc"]
        return StreamCheckpoint(
            stream_id=str(row["stream_id"]),
            source_name=str(row["source_name"]),
            source_path=row["source_path"],
            input_mode=str(row["input_mode"]),  # type: ignore[arg-type]
            status=str(row["status"]),  # type: ignore[arg-type]
            last_committed_byte_offset=int(row["last_committed_byte_offset"]),
            last_committed_line_number=int(row["last_committed_line_number"]),
            committed_prefix_sha256=str(row["committed_prefix_sha256"]),
            file_size_at_commit=int(row["file_size_at_commit"]),
            chunks_committed=int(row["chunks_committed"]),
            fence_epoch=int(row["fence_epoch"]),
            owner_token=row["owner_token"],
            lease_expires_at_utc=datetime.fromisoformat(str(lease_raw)) if lease_raw else None,
            last_batch_id=row["last_batch_id"],
            last_audit_id=row["last_audit_id"],
            stats=StreamProcessingStats.model_validate_json(str(row["stats_json"])),
            updated_at_utc=datetime.fromisoformat(str(row["updated_at_utc"])),
        )

    @staticmethod
    def _verify_stream_checkpoint_in_conn(conn: sqlite3.Connection, row: sqlite3.Row) -> None:
        from verity.streaming.models import (
            ConversationAssemblyState,
            StreamCheckpointError,
            StreamErrorCategory,
        )

        sid = str(row["stream_id"])
        last_batch_id = row["last_batch_id"]
        last_audit_id = row["last_audit_id"]
        chunks = int(row["chunks_committed"])

        if last_batch_id is not None:
            b_exists = conn.execute(
                "SELECT 1 FROM ingestion_batches WHERE batch_id = ?;",
                (last_batch_id,),
            ).fetchone()
            if b_exists is None:
                raise StreamCheckpointError(
                    StreamErrorCategory.CHECKPOINT_INCONSISTENCY.value,
                    f"Checkpoint {sid!r} references missing batch_id={last_batch_id!r}.",
                )

        if last_audit_id is not None:
            a_exists = conn.execute(
                "SELECT 1 FROM audit_runs WHERE audit_id = ?;",
                (last_audit_id,),
            ).fetchone()
            if a_exists is None:
                raise StreamCheckpointError(
                    StreamErrorCategory.CHECKPOINT_INCONSISTENCY.value,
                    f"Checkpoint {sid!r} references missing audit_id={last_audit_id!r}.",
                )

        if chunks > 0:
            ev_id = f"evt_stream_{sid}_c{chunks}"
            ev = conn.execute(
                """
                SELECT event_type, batch_id, audit_id, payload_json
                FROM audit_events
                WHERE event_id = ?;
                """,
                (ev_id,),
            ).fetchone()
            if ev is None or ev["event_type"] != "STREAM_CHECKPOINT_COMMITTED":
                raise StreamCheckpointError(
                    StreamErrorCategory.CHECKPOINT_INCONSISTENCY.value,
                    f"Checkpoint {sid!r} (chunk {chunks}) lacks linked STREAM_CHECKPOINT_COMMITTED event {ev_id!r}.",
                )
            try:
                payload = json.loads(str(ev["payload_json"]))
            except Exception as exc:
                raise StreamCheckpointError(
                    StreamErrorCategory.CHECKPOINT_INCONSISTENCY.value,
                    f"Corrupted checkpoint audit event JSON for {sid!r}: {exc}",
                ) from exc
            if (
                payload.get("stream_id") != sid
                or payload.get("chunk_index") != chunks
                or payload.get("byte_offset") != int(row["last_committed_byte_offset"])
                or payload.get("line_number") != int(row["last_committed_line_number"])
                or payload.get("committed_prefix_sha256") != str(row["committed_prefix_sha256"])
                or payload.get("last_batch_id") != last_batch_id
                or payload.get("last_audit_id") != last_audit_id
            ):
                raise StreamCheckpointError(
                    StreamErrorCategory.CHECKPOINT_INCONSISTENCY.value,
                    f"Checkpoint {sid!r} state mismatches committed audit_events entry {ev_id!r}.",
                )

        active_rows = conn.execute(
            "SELECT call_id, state_json FROM stream_active_conversations WHERE stream_id = ?;",
            (sid,),
        ).fetchall()
        for arow in active_rows:
            try:
                parsed = ConversationAssemblyState.model_validate_json(str(arow["state_json"]))
                if parsed.call_id != str(arow["call_id"]):
                    raise ValueError("mismatched call_id")
            except Exception as exc:
                raise StreamCheckpointError(
                    StreamErrorCategory.CHECKPOINT_INCONSISTENCY.value,
                    f"Corrupted active conversation state in checkpoint {sid!r} for call_id={arow['call_id']!r}: {exc}",
                ) from exc

    def get_stream_checkpoint(self, stream_id: str) -> "StreamCheckpoint | None":
        if not self.db_path.exists():
            return None
        self.ensure_initialized()
        conn = open_connection(self.db_path, read_only=True)
        try:
            row = conn.execute(
                "SELECT * FROM stream_checkpoints WHERE stream_id = ?;",
                (stream_id,),
            ).fetchone()
            return self._row_to_stream_checkpoint(row) if row is not None else None
        except sqlite3.Error as exc:
            raise StorageError(f"Failed to read stream checkpoint {stream_id!r}: {exc}") from exc
        finally:
            conn.close()

    def find_latest_stream_checkpoint_for_source(self, source_path: str) -> "StreamCheckpoint | None":
        if not self.db_path.exists():
            return None
        self.ensure_initialized()
        conn = open_connection(self.db_path, read_only=True)
        try:
            row = conn.execute(
                """
                SELECT * FROM stream_checkpoints
                WHERE source_path = ?
                ORDER BY updated_at_utc DESC, stream_id DESC
                LIMIT 1;
                """,
                (source_path,),
            ).fetchone()
            return self._row_to_stream_checkpoint(row) if row is not None else None
        except sqlite3.Error as exc:
            raise StorageError(f"Failed to query checkpoint for source {source_path!r}: {exc}") from exc
        finally:
            conn.close()

    def list_stream_checkpoints(self, *, limit: int = 50, offset: int = 0) -> "list[StreamCheckpoint]":
        if not self.db_path.exists():
            return []
        self.ensure_initialized()
        conn = open_connection(self.db_path, read_only=True)
        try:
            rows = conn.execute(
                """
                SELECT * FROM stream_checkpoints
                ORDER BY updated_at_utc DESC, stream_id DESC
                LIMIT ? OFFSET ?;
                """,
                (int(limit), int(offset)),
            ).fetchall()
            return [self._row_to_stream_checkpoint(r) for r in rows]
        except sqlite3.Error as exc:
            raise StorageError(f"Failed to list stream checkpoints: {exc}") from exc
        finally:
            conn.close()

    def verify_stream_checkpoint(self, stream_id: str) -> "StreamCheckpoint":
        """Independently verify stream checkpoint row consistency against ledger tables."""
        from verity.streaming.models import StreamCheckpointError, StreamErrorCategory

        if not self.db_path.exists():
            raise StreamCheckpointError(
                StreamErrorCategory.CHECKPOINT_INCONSISTENCY.value,
                f"SQLite database {self.db_path} does not exist.",
            )
        self.ensure_initialized()
        conn = open_connection(self.db_path, read_only=True)
        try:
            row = conn.execute(
                "SELECT * FROM stream_checkpoints WHERE stream_id = ?;",
                (stream_id,),
            ).fetchone()
            if row is None:
                raise StreamCheckpointError(
                    StreamErrorCategory.CHECKPOINT_INCONSISTENCY.value,
                    f"Stream checkpoint {stream_id!r} not found.",
                )
            self._verify_stream_checkpoint_in_conn(conn, row)
            return self._row_to_stream_checkpoint(row)
        finally:
            conn.close()

    def claim_stream_checkpoint(
        self,
        *,
        stream_id: str,
        source_name: str,
        source_path: str | None,
        input_mode: Literal["file", "programmatic"],
        owner_token: str,
        lease_ttl_seconds: float,
        resume_only: bool = False,
        new_run: bool = False,
    ) -> "StreamCheckpoint":
        """Acquire or fenced-reclaim an exclusive SQLite lease on a stream checkpoint."""
        from verity.streaming.models import (
            StreamCheckpointError,
            StreamConcurrencyError,
            StreamErrorCategory,
            StreamProcessingStats,
        )

        if not self._initialized or not self.db_path.exists():
            self.ensure_initialized()

        empty_sha = hashlib.sha256(b"").hexdigest()

        def _tx() -> "StreamCheckpoint":
            now_dt = datetime.now(timezone.utc)
            now_iso = canonicalize_utc_timestamp(now_dt)
            lease_exp_iso = canonicalize_utc_timestamp(now_dt + timedelta(seconds=lease_ttl_seconds))

            with write_transaction(self.db_path) as conn:
                existing = conn.execute(
                    "SELECT * FROM stream_checkpoints WHERE stream_id = ?;",
                    (stream_id,),
                ).fetchone()

                if existing is not None:
                    if new_run:
                        raise StreamCheckpointError(
                            StreamErrorCategory.CHECKPOINT_INCONSISTENCY.value,
                            f"Checkpoint for stream_id={stream_id!r} already exists under --new-run.",
                        )
                    existing_owner = existing["owner_token"]
                    existing_exp_raw = existing["lease_expires_at_utc"]
                    if existing_owner is not None and existing_exp_raw is not None:
                        existing_exp = datetime.fromisoformat(str(existing_exp_raw))
                        if existing_exp > now_dt:
                            raise StreamConcurrencyError(
                                StreamErrorCategory.CONCURRENT_STREAM_ACTIVE.value,
                                (
                                    f"Stream {stream_id!r} is currently locked by another active worker "
                                    f"until {existing_exp.isoformat()}."
                                ),
                            )

                    self._verify_stream_checkpoint_in_conn(conn, existing)
                    new_epoch = int(existing["fence_epoch"]) + 1
                    conn.execute(
                        """
                        UPDATE stream_checkpoints
                        SET fence_epoch = ?, owner_token = ?, lease_expires_at_utc = ?,
                            updated_at_utc = ?
                        WHERE stream_id = ?;
                        """,
                        (new_epoch, owner_token, lease_exp_iso, now_iso, stream_id),
                    )
                    updated = conn.execute(
                        "SELECT * FROM stream_checkpoints WHERE stream_id = ?;",
                        (stream_id,),
                    ).fetchone()
                    assert updated is not None
                    return self._row_to_stream_checkpoint(updated)

                if resume_only:
                    raise StreamCheckpointError(
                        StreamErrorCategory.CHECKPOINT_INCONSISTENCY.value,
                        f"Cannot resume stream_id={stream_id!r}: no existing checkpoint found.",
                    )

                stats_json = StreamProcessingStats().model_dump_json()
                conn.execute(
                    """
                    INSERT INTO stream_checkpoints (
                        stream_id, source_name, source_path, input_mode, status,
                        last_committed_byte_offset, last_committed_line_number,
                        committed_prefix_sha256, file_size_at_commit, chunks_committed,
                        fence_epoch, owner_token, lease_expires_at_utc,
                        last_batch_id, last_audit_id, stats_json, updated_at_utc
                    ) VALUES (?, ?, ?, ?, 'in_progress', 0, 0, ?, 0, 0, 1, ?, ?, NULL, NULL, ?, ?);
                    """,
                    (
                        stream_id,
                        source_name,
                        source_path,
                        input_mode,
                        empty_sha,
                        owner_token,
                        lease_exp_iso,
                        stats_json,
                        now_iso,
                    ),
                )
                created = conn.execute(
                    "SELECT * FROM stream_checkpoints WHERE stream_id = ?;",
                    (stream_id,),
                ).fetchone()
                assert created is not None
                return self._row_to_stream_checkpoint(created)

        return run_with_write_retry(_tx)

    def load_stream_recovery_state(self, stream_id: str) -> "dict[str, ConversationAssemblyState]":
        """Load persisted open partial conversations for resuming an interrupted stream."""
        from verity.streaming.models import ConversationAssemblyState

        if not self.db_path.exists():
            return {}
        conn = open_connection(self.db_path, read_only=True)
        try:
            rows = conn.execute(
                "SELECT call_id, state_json FROM stream_active_conversations WHERE stream_id = ?;",
                (stream_id,),
            ).fetchall()
            return {
                str(r["call_id"]): ConversationAssemblyState.model_validate_json(str(r["state_json"]))
                for r in rows
            }
        finally:
            conn.close()

    def open_read_connection(self) -> sqlite3.Connection | None:
        """Open a reusable read-only SQLite connection when the database exists."""
        if not self.db_path.exists():
            return None
        return open_connection(self.db_path, read_only=True)

    def lookup_stream_seen_event(
        self,
        stream_id: str,
        call_id: str,
        event_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> str | None:
        """O(1) SQLite primary-key lookup for deduplicating previously committed events."""
        if not self.db_path.exists():
            return None
        local_conn = conn or open_connection(self.db_path, read_only=True)
        try:
            row = local_conn.execute(
                """
                SELECT payload_sha256 FROM stream_seen_events
                WHERE stream_id = ? AND call_id = ? AND event_id = ?;
                """,
                (stream_id, call_id, event_id),
            ).fetchone()
            return str(row["payload_sha256"]) if row is not None else None
        finally:
            if conn is None:
                local_conn.close()

    def is_stream_call_closed(
        self,
        stream_id: str,
        call_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> bool:
        """O(1) SQLite primary-key lookup determining whether call_id was finalized in a prior chunk."""
        if not self.db_path.exists():
            return False
        local_conn = conn or open_connection(self.db_path, read_only=True)
        try:
            row = local_conn.execute(
                """
                SELECT 1 FROM stream_closed_calls
                WHERE stream_id = ? AND call_id = ?;
                """,
                (stream_id, call_id),
            ).fetchone()
            return row is not None
        finally:
            if conn is None:
                local_conn.close()

    def commit_stream_chunk(
        self,
        *,
        stream_id: str,
        owner_token: str,
        expected_fence_epoch: int,
        expected_chunks_committed: int,
        new_byte_offset: int,
        new_line_number: int,
        committed_prefix_sha256: str,
        file_size_at_commit: int,
        status: Literal["in_progress", "completed", "interrupted", "failed"],
        stats: "StreamProcessingStats",
        lease_ttl_seconds: float,
        release_lease: bool,
        batch_audit: BatchAuditResult | None = None,
        pending_seen_events: "list[PendingSeenEvent]" = (),  # type: ignore[assignment]
        newly_closed_call_ids: set[str] | frozenset[str] = (),  # type: ignore[assignment]
        dirty_active_states: "dict[str, ConversationAssemblyState]" = {},  # noqa: B006
        removed_call_ids: set[str] | frozenset[str] = (),  # type: ignore[assignment]
    ) -> tuple["StreamCheckpoint", PersistAuditOutcome | None]:
        """Atomically persist audit batch, seen events, active states, hash-chain event, and checkpoint."""
        from verity.streaming.models import StreamConcurrencyError, StreamErrorCategory

        if not self._initialized or not self.db_path.exists():
            self.ensure_initialized()

        prepared = _prepare_batch_audit_digests(batch_audit) if batch_audit is not None else None
        serialized_active = {
            cid: state.model_dump_json() for cid, state in dirty_active_states.items()
        }
        stats_json = stats.model_dump_json()
        next_chunk = expected_chunks_committed + 1

        def _tx() -> tuple["StreamCheckpoint", PersistAuditOutcome | None]:
            with write_transaction(self.db_path) as conn:
                return self._commit_stream_chunk_in_tx(
                    conn,
                    stream_id=stream_id,
                    owner_token=owner_token,
                    expected_fence_epoch=expected_fence_epoch,
                    expected_chunks_committed=expected_chunks_committed,
                    new_byte_offset=new_byte_offset,
                    new_line_number=new_line_number,
                    committed_prefix_sha256=committed_prefix_sha256,
                    file_size_at_commit=file_size_at_commit,
                    status=status,
                    stats=stats,
                    lease_ttl_seconds=lease_ttl_seconds,
                    release_lease=release_lease,
                    batch_audit=batch_audit,
                    prepared=prepared,
                    pending_seen_events=pending_seen_events,
                    newly_closed_call_ids=newly_closed_call_ids,
                    serialized_active=serialized_active,
                    removed_call_ids=removed_call_ids,
                    stats_json=stats_json,
                )

        return run_with_write_retry(_tx)

    def _commit_stream_chunk_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        stream_id: str,
        owner_token: str,
        expected_fence_epoch: int,
        expected_chunks_committed: int,
        new_byte_offset: int,
        new_line_number: int,
        committed_prefix_sha256: str,
        file_size_at_commit: int,
        status: Literal["in_progress", "completed", "interrupted", "failed"],
        stats: "StreamProcessingStats",
        lease_ttl_seconds: float,
        release_lease: bool,
        batch_audit: BatchAuditResult | None,
        prepared: _PreparedAuditDigests | None,
        pending_seen_events: "list[PendingSeenEvent]",
        newly_closed_call_ids: set[str] | frozenset[str],
        serialized_active: dict[str, str],
        removed_call_ids: set[str] | frozenset[str],
        stats_json: str,
    ) -> tuple["StreamCheckpoint", PersistAuditOutcome | None]:
        from verity.streaming.models import StreamConcurrencyError, StreamErrorCategory

        next_chunk = expected_chunks_committed + 1
        now_dt = datetime.now(timezone.utc)
        now_iso = canonicalize_utc_timestamp(now_dt)
        lease_exp_iso = (
            None
            if release_lease
            else canonicalize_utc_timestamp(now_dt + timedelta(seconds=lease_ttl_seconds))
        )
        next_owner = None if release_lease else owner_token

        cp_row = conn.execute(
            """
            SELECT owner_token, fence_epoch, chunks_committed,
                   last_batch_id, last_audit_id
            FROM stream_checkpoints
            WHERE stream_id = ?;
            """,
            (stream_id,),
        ).fetchone()
        if (
            cp_row is None
            or cp_row["owner_token"] != owner_token
            or int(cp_row["fence_epoch"]) != expected_fence_epoch
            or int(cp_row["chunks_committed"]) != expected_chunks_committed
        ):
            raise StreamConcurrencyError(
                StreamErrorCategory.CONCURRENT_STREAM_ACTIVE.value,
                (
                    f"Lost or stale stream ownership for stream_id={stream_id!r} at "
                    f"chunk={expected_chunks_committed}; rolling back uncommitted work."
                ),
            )

        persist_outcome: PersistAuditOutcome | None = None
        next_batch_id = cp_row["last_batch_id"]
        next_audit_id = cp_row["last_audit_id"]
        if batch_audit is not None:
            assert prepared is not None
            persist_outcome = _persist_batch_audit_in_tx(conn, batch_audit, prepared)
            next_batch_id = batch_audit.validation_result.batch_id
            next_audit_id = batch_audit.audit_id

        for seen in pending_seen_events:
            existing_ev = conn.execute(
                """
                SELECT payload_sha256 FROM stream_seen_events
                WHERE stream_id = ? AND call_id = ? AND event_id = ?;
                """,
                (stream_id, seen.call_id, seen.event_id),
            ).fetchone()
            if existing_ev is not None:
                if str(existing_ev["payload_sha256"]) != seen.payload_sha256:
                    raise StorageConflictError(
                        f"Conflicting seen event ({seen.call_id!r}, {seen.event_id!r}) in checkpoint TX."
                    )
            else:
                conn.execute(
                    """
                    INSERT INTO stream_seen_events (
                        stream_id, call_id, event_id, event_kind,
                        payload_sha256, first_line_number, committed_chunk
                    ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        stream_id,
                        seen.call_id,
                        seen.event_id,
                        seen.event_kind,
                        seen.payload_sha256,
                        seen.line_number,
                        next_chunk,
                    ),
                )

        if newly_closed_call_ids:
            conn.executemany(
                """
                INSERT OR IGNORE INTO stream_closed_calls (stream_id, call_id, closed_chunk)
                VALUES (?, ?, ?);
                """,
                [(stream_id, cid, next_chunk) for cid in sorted(newly_closed_call_ids)],
            )

        for cid in sorted(removed_call_ids):
            conn.execute(
                "DELETE FROM stream_active_conversations WHERE stream_id = ? AND call_id = ?;",
                (stream_id, cid),
            )

        for cid, s_json in serialized_active.items():
            conn.execute(
                """
                INSERT INTO stream_active_conversations (stream_id, call_id, state_json, updated_at_utc)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(stream_id, call_id) DO UPDATE SET
                    state_json = excluded.state_json,
                    updated_at_utc = excluded.updated_at_utc;
                """,
                (stream_id, cid, s_json, now_iso),
            )

        append_audit_event_in_tx(
            conn,
            event_id=f"evt_stream_{stream_id}_c{next_chunk}",
            event_type="STREAM_CHECKPOINT_COMMITTED",
            occurred_at_utc=now_dt,
            batch_id=next_batch_id if batch_audit is not None else None,
            audit_id=next_audit_id if batch_audit is not None else None,
            payload={
                "stream_id": stream_id,
                "chunk_index": next_chunk,
                "byte_offset": new_byte_offset,
                "line_number": new_line_number,
                "committed_prefix_sha256": committed_prefix_sha256,
                "last_batch_id": next_batch_id,
                "last_audit_id": next_audit_id,
                "status": status,
            },
        )

        cur = conn.execute(
            """
            UPDATE stream_checkpoints
            SET status = ?,
                last_committed_byte_offset = ?,
                last_committed_line_number = ?,
                committed_prefix_sha256 = ?,
                file_size_at_commit = ?,
                chunks_committed = ?,
                owner_token = ?,
                lease_expires_at_utc = ?,
                last_batch_id = ?,
                last_audit_id = ?,
                stats_json = ?,
                updated_at_utc = ?
            WHERE stream_id = ? AND owner_token = ? AND fence_epoch = ? AND chunks_committed = ?;
            """,
            (
                status,
                new_byte_offset,
                new_line_number,
                committed_prefix_sha256,
                file_size_at_commit,
                next_chunk,
                next_owner,
                lease_exp_iso,
                next_batch_id,
                next_audit_id,
                stats_json,
                now_iso,
                stream_id,
                owner_token,
                expected_fence_epoch,
                expected_chunks_committed,
            ),
        )
        if cur.rowcount != 1:
            raise StreamConcurrencyError(
                StreamErrorCategory.CONCURRENT_STREAM_ACTIVE.value,
                f"Stream checkpoint update fenced out for {stream_id!r}.",
            )

        updated = conn.execute(
            "SELECT * FROM stream_checkpoints WHERE stream_id = ?;",
            (stream_id,),
        ).fetchone()
        assert updated is not None
        return self._row_to_stream_checkpoint(updated), persist_outcome

    def release_stream_lease(
        self,
        *,
        stream_id: str,
        owner_token: str,
        expected_fence_epoch: int,
        status: Literal["in_progress", "completed", "interrupted", "failed"],
        stats: "StreamProcessingStats | None" = None,
    ) -> None:
        """Release stream lease without advancing checkpoint byte offset."""
        if not self.db_path.exists():
            return

        def _tx() -> None:
            now_iso = canonicalize_utc_timestamp(datetime.now(timezone.utc))
            with write_transaction(self.db_path) as conn:
                if stats is not None:
                    conn.execute(
                        """
                        UPDATE stream_checkpoints
                        SET owner_token = NULL, lease_expires_at_utc = NULL,
                            status = ?, stats_json = ?, updated_at_utc = ?
                        WHERE stream_id = ? AND owner_token = ? AND fence_epoch = ?;
                        """,
                        (
                            status,
                            stats.model_dump_json(),
                            now_iso,
                            stream_id,
                            owner_token,
                            expected_fence_epoch,
                        ),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE stream_checkpoints
                        SET owner_token = NULL, lease_expires_at_utc = NULL,
                            status = ?, updated_at_utc = ?
                        WHERE stream_id = ? AND owner_token = ? AND fence_epoch = ?;
                        """,
                        (status, now_iso, stream_id, owner_token, expected_fence_epoch),
                    )

        run_with_write_retry(_tx)

    # ------------------------------------------------------------------
    # Audit lifecycle management, idempotent submissions & recovery
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_lifecycle(row: sqlite3.Row) -> AuditLifecycleRecord:
        lease_raw = row["lease_expires_at_utc"]
        history_raw = json.loads(str(row["history_json"]))
        return AuditLifecycleRecord(
            submission_id=str(row["submission_id"]),
            request_fingerprint=str(row["request_fingerprint"]),
            source_name=str(row["source_name"]),
            state=AuditLifecycleState(str(row["state"])),
            batch_id=row["batch_id"],
            audit_id=row["audit_id"],
            stream_id=row["stream_id"],
            attempt_count=int(row["attempt_count"]),
            fence_epoch=int(row["fence_epoch"]),
            owner_token=row["owner_token"],
            lease_expires_at_utc=datetime.fromisoformat(str(lease_raw)) if lease_raw else None,
            error_category=row["error_category"],
            error_message=row["error_message"],
            history=[LifecycleTransitionEntry.model_validate(item) for item in history_raw],
            created_at_utc=datetime.fromisoformat(str(row["created_at_utc"])),
            updated_at_utc=datetime.fromisoformat(str(row["updated_at_utc"])),
        )

    def claim_audit_lifecycle(
        self,
        *,
        submission_id: str,
        request_fingerprint: str,
        source_name: str,
        owner_token: str,
        lease_ttl_seconds: float = 30.0,
        stream_id: str | None = None,
    ) -> tuple[AuditLifecycleRecord, bool]:
        """Atomically claim a new, idempotently replayed, or recoverable audit submission."""
        if not self._initialized or not self.db_path.exists():
            self.ensure_initialized()

        def _tx() -> tuple[AuditLifecycleRecord, bool]:
            now_dt = datetime.now(timezone.utc)
            now_iso = canonicalize_utc_timestamp(now_dt)
            lease_exp_iso = canonicalize_utc_timestamp(
                now_dt + timedelta(seconds=lease_ttl_seconds)
            )
            with write_transaction(self.db_path) as conn:
                existing = conn.execute(
                    "SELECT * FROM audit_lifecycle_runs WHERE submission_id = ?;",
                    (submission_id,),
                ).fetchone()

                if existing is not None:
                    if str(existing["request_fingerprint"]) != request_fingerprint:
                        raise StorageConflictError(
                            f"Conflicting replay for submission_id {submission_id!r}: "
                            "request fingerprint differs from original submission."
                        )
                    cur_state = AuditLifecycleState(str(existing["state"]))
                    if cur_state in {
                        AuditLifecycleState.COMPLETED,
                        AuditLifecycleState.COMPLETED_WITH_ERRORS,
                    }:
                        aid = existing["audit_id"]
                        bid = existing["batch_id"]
                        if (
                            aid is None
                            or bid is None
                            or conn.execute(
                                "SELECT 1 FROM audit_runs WHERE audit_id = ?;", (aid,)
                            ).fetchone()
                            is None
                        ):
                            raise StorageConflictError(
                                f"Inconsistent completed lifecycle record {submission_id!r}: missing audit_run {aid!r}."
                            )
                        return self._row_to_lifecycle(existing), True

                    exp_raw = existing["lease_expires_at_utc"]
                    if existing["owner_token"] is not None and exp_raw is not None:
                        if datetime.fromisoformat(str(exp_raw)) > now_dt:
                            raise StorageConflictError(
                                f"Audit submission {submission_id!r} is currently in progress."
                            )

                    if cur_state == AuditLifecycleState.FAILED:
                        raise InvalidLifecycleTransitionError(
                            f"Terminal failed submission {submission_id!r} cannot be silently re-claimed; use a new submission_id."
                        )

                    validate_lifecycle_transition(cur_state, AuditLifecycleState.RECOVERABLE)
                    history = json.loads(str(existing["history_json"]))
                    history.append(
                        LifecycleTransitionEntry(
                            from_state=cur_state,
                            to_state=AuditLifecycleState.RECOVERABLE,
                            at_utc=now_dt,
                            note="Fenced lease reclaimed for recovery",
                        ).model_dump(mode="json")
                    )
                    new_epoch = int(existing["fence_epoch"]) + 1
                    new_attempt = int(existing["attempt_count"]) + 1
                    conn.execute(
                        """
                        UPDATE audit_lifecycle_runs
                        SET state = ?, attempt_count = ?, fence_epoch = ?,
                            owner_token = ?, lease_expires_at_utc = ?,
                            error_category = NULL, error_message = NULL,
                            history_json = ?, updated_at_utc = ?
                        WHERE submission_id = ?;
                        """,
                        (
                            AuditLifecycleState.RECOVERABLE.value,
                            new_attempt,
                            new_epoch,
                            owner_token,
                            lease_exp_iso,
                            canonicalize_json(history),
                            now_iso,
                            submission_id,
                        ),
                    )
                    updated = conn.execute(
                        "SELECT * FROM audit_lifecycle_runs WHERE submission_id = ?;",
                        (submission_id,),
                    ).fetchone()
                    assert updated is not None
                    return self._row_to_lifecycle(updated), False

                init_history = [
                    LifecycleTransitionEntry(
                        from_state=None,
                        to_state=AuditLifecycleState.RECEIVED,
                        at_utc=now_dt,
                        note="Submission received",
                    ).model_dump(mode="json")
                ]
                conn.execute(
                    """
                    INSERT INTO audit_lifecycle_runs (
                        submission_id, request_fingerprint, source_name, state,
                        batch_id, audit_id, stream_id, attempt_count, fence_epoch,
                        owner_token, lease_expires_at_utc, error_category, error_message,
                        history_json, created_at_utc, updated_at_utc
                    ) VALUES (?, ?, ?, ?, NULL, NULL, ?, 1, 1, ?, ?, NULL, NULL, ?, ?, ?);
                    """,
                    (
                        submission_id,
                        request_fingerprint,
                        source_name,
                        AuditLifecycleState.RECEIVED.value,
                        stream_id,
                        owner_token,
                        lease_exp_iso,
                        canonicalize_json(init_history),
                        now_iso,
                        now_iso,
                    ),
                )
                created = conn.execute(
                    "SELECT * FROM audit_lifecycle_runs WHERE submission_id = ?;",
                    (submission_id,),
                ).fetchone()
                assert created is not None
                return self._row_to_lifecycle(created), False

        return run_with_write_retry(_tx)

    def transition_audit_lifecycle(
        self,
        submission_id: str,
        target_state: AuditLifecycleState,
        *,
        owner_token: str,
        expected_fence_epoch: int,
        error_category: str | None = None,
        error_message: str | None = None,
        note: str | None = None,
        release_lease: bool = False,
    ) -> AuditLifecycleRecord:
        """Enforce legal state transitions and ownership fencing inside BEGIN IMMEDIATE."""
        if not self._initialized or not self.db_path.exists():
            self.ensure_initialized()

        def _tx() -> AuditLifecycleRecord:
            now_dt = datetime.now(timezone.utc)
            now_iso = canonicalize_utc_timestamp(now_dt)
            with write_transaction(self.db_path) as conn:
                row = conn.execute(
                    "SELECT * FROM audit_lifecycle_runs WHERE submission_id = ?;",
                    (submission_id,),
                ).fetchone()
                if row is None:
                    raise StorageConflictError(f"Unknown submission_id {submission_id!r}.")
                if (
                    row["owner_token"] != owner_token
                    or int(row["fence_epoch"]) != expected_fence_epoch
                ):
                    raise StorageConflictError(
                        f"Lost ownership/fencing for submission_id {submission_id!r}."
                    )
                current = AuditLifecycleState(str(row["state"]))
                validate_lifecycle_transition(current, target_state)

                history = json.loads(str(row["history_json"]))
                history.append(
                    LifecycleTransitionEntry(
                        from_state=current,
                        to_state=target_state,
                        at_utc=now_dt,
                        note=note,
                    ).model_dump(mode="json")
                )
                next_owner = None if release_lease else owner_token
                next_lease = None if release_lease else row["lease_expires_at_utc"]

                conn.execute(
                    """
                    UPDATE audit_lifecycle_runs
                    SET state = ?, owner_token = ?, lease_expires_at_utc = ?,
                        error_category = ?, error_message = ?,
                        history_json = ?, updated_at_utc = ?
                    WHERE submission_id = ? AND owner_token = ? AND fence_epoch = ?;
                    """,
                    (
                        target_state.value,
                        next_owner,
                        next_lease,
                        error_category,
                        error_message,
                        canonicalize_json(history),
                        now_iso,
                        submission_id,
                        owner_token,
                        expected_fence_epoch,
                    ),
                )
                updated = conn.execute(
                    "SELECT * FROM audit_lifecycle_runs WHERE submission_id = ?;",
                    (submission_id,),
                ).fetchone()
                assert updated is not None
                return self._row_to_lifecycle(updated)

        return run_with_write_retry(_tx)

    def finalize_audit_lifecycle_with_batch(
        self,
        *,
        submission_id: str,
        owner_token: str,
        expected_fence_epoch: int,
        batch_audit: BatchAuditResult,
        stream_id: str | None = None,
    ) -> tuple[AuditLifecycleRecord, PersistAuditOutcome]:
        """Atomically persist full audit results and finalize lifecycle terminal state in one TX."""
        if not self._initialized or not self.db_path.exists():
            self.ensure_initialized()

        prepared = _prepare_batch_audit_digests(batch_audit)
        terminal_state = (
            AuditLifecycleState.COMPLETED_WITH_ERRORS
            if batch_audit.total_evaluation_errors > 0
            else AuditLifecycleState.COMPLETED
        )

        def _tx() -> tuple[AuditLifecycleRecord, PersistAuditOutcome]:
            now_dt = datetime.now(timezone.utc)
            now_iso = canonicalize_utc_timestamp(now_dt)
            with write_transaction(self.db_path) as conn:
                row = conn.execute(
                    "SELECT * FROM audit_lifecycle_runs WHERE submission_id = ?;",
                    (submission_id,),
                ).fetchone()
                if row is None:
                    raise StorageConflictError(f"Unknown submission_id {submission_id!r}.")
                if (
                    row["owner_token"] != owner_token
                    or int(row["fence_epoch"]) != expected_fence_epoch
                ):
                    raise StorageConflictError(
                        f"Lost ownership/fencing finalizing submission_id {submission_id!r}; rolled back."
                    )
                current = AuditLifecycleState(str(row["state"]))
                validate_lifecycle_transition(current, AuditLifecycleState.PERSISTING)
                validate_lifecycle_transition(AuditLifecycleState.PERSISTING, terminal_state)

                outcome = _persist_batch_audit_in_tx(conn, batch_audit, prepared)

                history = json.loads(str(row["history_json"]))
                history.append(
                    LifecycleTransitionEntry(
                        from_state=current,
                        to_state=AuditLifecycleState.PERSISTING,
                        at_utc=now_dt,
                        note="Persisting audit batch in transaction",
                    ).model_dump(mode="json")
                )
                history.append(
                    LifecycleTransitionEntry(
                        from_state=AuditLifecycleState.PERSISTING,
                        to_state=terminal_state,
                        at_utc=now_dt,
                        note=f"Committed audit_id={batch_audit.audit_id}",
                    ).model_dump(mode="json")
                )

                append_audit_event_in_tx(
                    conn,
                    event_id=f"evt_lifecycle_{submission_id}_a{int(row['attempt_count'])}",
                    event_type="AUDIT_LIFECYCLE_COMPLETED",
                    occurred_at_utc=now_dt,
                    batch_id=batch_audit.validation_result.batch_id,
                    audit_id=batch_audit.audit_id,
                    payload={
                        "submission_id": submission_id,
                        "attempt_count": int(row["attempt_count"]),
                        "terminal_state": terminal_state.value,
                        "batch_id": batch_audit.validation_result.batch_id,
                        "audit_id": batch_audit.audit_id,
                        "stream_id": stream_id,
                    },
                )

                cur = conn.execute(
                    """
                    UPDATE audit_lifecycle_runs
                    SET state = ?, batch_id = ?, audit_id = ?, stream_id = ?,
                        owner_token = NULL, lease_expires_at_utc = NULL,
                        error_category = NULL, error_message = NULL,
                        history_json = ?, updated_at_utc = ?
                    WHERE submission_id = ? AND owner_token = ? AND fence_epoch = ?;
                    """,
                    (
                        terminal_state.value,
                        batch_audit.validation_result.batch_id,
                        batch_audit.audit_id,
                        stream_id,
                        canonicalize_json(history),
                        now_iso,
                        submission_id,
                        owner_token,
                        expected_fence_epoch,
                    ),
                )
                if cur.rowcount != 1:
                    raise StorageConflictError(
                        f"Concurrent lifecycle modification detected for {submission_id!r}; rolled back."
                    )

                updated = conn.execute(
                    "SELECT * FROM audit_lifecycle_runs WHERE submission_id = ?;",
                    (submission_id,),
                ).fetchone()
                assert updated is not None
                return self._row_to_lifecycle(updated), outcome

        return run_with_write_retry(_tx)

    def get_audit_lifecycle_record(self, submission_id: str) -> AuditLifecycleRecord | None:
        if not self.db_path.exists():
            return None
        self.ensure_initialized()
        conn = open_connection(self.db_path, read_only=True)
        try:
            row = conn.execute(
                "SELECT * FROM audit_lifecycle_runs WHERE submission_id = ?;",
                (submission_id,),
            ).fetchone()
            return self._row_to_lifecycle(row) if row is not None else None
        finally:
            conn.close()

    def get_audit_lifecycle_by_audit_id(self, audit_id: str) -> AuditLifecycleRecord | None:
        if not self.db_path.exists():
            return None
        self.ensure_initialized()
        conn = open_connection(self.db_path, read_only=True)
        try:
            row = conn.execute(
                "SELECT * FROM audit_lifecycle_runs WHERE audit_id = ? ORDER BY updated_at_utc DESC LIMIT 1;",
                (audit_id,),
            ).fetchone()
            return self._row_to_lifecycle(row) if row is not None else None
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Filtered retrieval, paginated history, and drilldown queries
    # ------------------------------------------------------------------

    def query_audit_runs(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: str | None = None,
        policy_pack_id: str | None = None,
        since_utc: datetime | None = None,
        until_utc: datetime | None = None,
    ) -> tuple[list[StoredAuditRunSummary], int]:
        """Query persisted audit runs with filtering, pagination, and exact total count."""
        if not self.db_path.exists():
            return [], 0
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("a.overall_status = ?")
            params.append(status)
        if policy_pack_id is not None:
            clauses.append("EXISTS (SELECT 1 FROM json_each(a.policy_packs_json) WHERE json_extract(value, '$.pack_id') = ?)")
            params.append(policy_pack_id)
        if since_utc is not None:
            clauses.append("a.evaluated_at_utc >= ?")
            params.append(canonicalize_utc_timestamp(since_utc))
        if until_utc is not None:
            clauses.append("a.evaluated_at_utc <= ?")
            params.append(canonicalize_utc_timestamp(until_utc))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        conn = open_connection(self.db_path, read_only=True)
        try:
            total = int(
                conn.execute(f"SELECT COUNT(*) FROM audit_runs AS a {where_sql};", params).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT a.audit_id, a.batch_id, a.evaluated_at_utc, a.policy_packs_json,
                       a.total_conversations, a.clean_count, a.violating_count, a.error_count,
                       a.total_findings, a.total_evaluation_errors, a.overall_status,
                       b.source_name, b.accepted_count, b.rejected_count
                FROM audit_runs AS a
                LEFT JOIN ingestion_batches AS b ON a.batch_id = b.batch_id
                {where_sql}
                ORDER BY a.evaluated_at_utc DESC, a.audit_id DESC
                LIMIT ? OFFSET ?;
                """,
                [*params, int(limit), int(offset)],
            ).fetchall()
            return [self._row_to_run_summary(r) for r in rows], total
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise StorageError(f"Failed to query audit runs: {exc}") from exc
        finally:
            conn.close()

    def query_findings(
        self,
        *,
        audit_id: str | None = None,
        call_id: str | None = None,
        severity: str | None = None,
        policy_pack_id: str | None = None,
        rule_id: str | None = None,
        status: str | None = None,
        since_utc: datetime | None = None,
        until_utc: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[Finding], int]:
        """Filter persisted findings by audit, call, severity, pack, rule, status, or timestamp."""
        if not self.db_path.exists():
            return [], 0
        clauses: list[str] = []
        params: list[Any] = []
        if audit_id is not None:
            clauses.append("f.audit_id = ?")
            params.append(audit_id)
        if call_id is not None:
            clauses.append("f.call_id = ?")
            params.append(call_id)
        if severity is not None:
            clauses.append("f.severity = ?")
            params.append(severity)
        if policy_pack_id is not None:
            clauses.append("f.policy_pack_id = ?")
            params.append(policy_pack_id)
        if rule_id is not None:
            clauses.append("f.rule_id = ?")
            params.append(rule_id)
        if status is not None:
            clauses.append("f.status = ?")
            params.append(status)
        if since_utc is not None:
            clauses.append("f.evaluated_at_utc >= ?")
            params.append(canonicalize_utc_timestamp(since_utc))
        if until_utc is not None:
            clauses.append("f.evaluated_at_utc <= ?")
            params.append(canonicalize_utc_timestamp(until_utc))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        conn = open_connection(self.db_path, read_only=True)
        try:
            total = int(
                conn.execute(f"SELECT COUNT(*) FROM findings AS f {where_sql};", params).fetchone()[0]
            )
            frows = conn.execute(
                f"""
                SELECT f.audit_id, f.finding_id, f.call_id, f.policy_pack_id, f.policy_pack_version,
                       f.rule_id, f.rule_version, f.category, f.severity, f.status, f.title, f.explanation,
                       f.turn_indices_json, f.event_ids_json, f.excerpts_json,
                       f.evaluated_at_utc, f.evaluation_metadata_json
                FROM findings AS f
                {where_sql}
                ORDER BY f.evaluated_at_utc DESC, f.rowid ASC
                LIMIT ? OFFSET ?;
                """,
                [*params, int(limit), int(offset)],
            ).fetchall()

            ev_by_key: dict[tuple[str, str], list[EvidenceReference]] = defaultdict(list)
            if frows:
                target_pairs = {(str(r["audit_id"]), str(r["finding_id"])) for r in frows}
                for a_id in sorted({a for a, _ in target_pairs}):
                    erows = conn.execute(
                        """
                        SELECT finding_id, source_type, turn_index, event_id, field_path, excerpt
                        FROM evidence_references
                        WHERE audit_id = ?
                        ORDER BY finding_id ASC, ref_index ASC;
                        """,
                        (a_id,),
                    ).fetchall()
                    for er in erows:
                        fid = str(er["finding_id"])
                        if (a_id, fid) in target_pairs:
                            ev_by_key[(a_id, fid)].append(
                                EvidenceReference(
                                    source_type=str(er["source_type"]),  # type: ignore[arg-type]
                                    turn_index=er["turn_index"],
                                    event_id=er["event_id"],
                                    field_path=er["field_path"],
                                    excerpt=er["excerpt"],
                                )
                            )

            items = [
                Finding(
                    finding_id=str(fr["finding_id"]),
                    call_id=str(fr["call_id"]),
                    policy_pack_id=str(fr["policy_pack_id"]),
                    policy_pack_version=str(fr["policy_pack_version"]),
                    rule_id=str(fr["rule_id"]),
                    rule_version=str(fr["rule_version"]),
                    category=RuleCategory(str(fr["category"])),
                    severity=Severity(str(fr["severity"])),
                    status=FindingStatus(str(fr["status"])),
                    title=str(fr["title"]),
                    explanation=str(fr["explanation"]),
                    evidence_references=ev_by_key.get((str(fr["audit_id"]), str(fr["finding_id"])), []),
                    turn_indices=json.loads(str(fr["turn_indices_json"])),
                    event_ids=json.loads(str(fr["event_ids_json"])),
                    excerpts=json.loads(str(fr["excerpts_json"])),
                    evaluated_at_utc=datetime.fromisoformat(str(fr["evaluated_at_utc"])),
                    evaluation_metadata=json.loads(str(fr["evaluation_metadata_json"])),
                )
                for fr in frows
            ]
            return items, total
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise StorageError(f"Failed to query findings: {exc}") from exc
        finally:
            conn.close()

    def get_conversation_audit_result(
        self, audit_id: str, call_id: str
    ) -> ConversationAuditResult | None:
        """Load one persisted conversation audit outcome with its findings and evidence."""
        stored = self.get_audit_run(audit_id)
        if stored is None:
            return None
        return next((cr for cr in stored.conversation_results if cr.call_id == call_id), None)

    def get_evidence_references(
        self, audit_id: str, *, finding_id: str | None = None
    ) -> dict[str, list[EvidenceReference]]:
        """Load persisted evidence references grouped by finding_id for an audit."""
        if not self.db_path.exists():
            return {}
        conn = open_connection(self.db_path, read_only=True)
        try:
            if finding_id is not None:
                rows = conn.execute(
                    """
                    SELECT finding_id, source_type, turn_index, event_id, field_path, excerpt
                    FROM evidence_references
                    WHERE audit_id = ? AND finding_id = ?
                    ORDER BY ref_index ASC;
                    """,
                    (audit_id, finding_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT finding_id, source_type, turn_index, event_id, field_path, excerpt
                    FROM evidence_references
                    WHERE audit_id = ?
                    ORDER BY finding_id ASC, ref_index ASC;
                    """,
                    (audit_id,),
                ).fetchall()
            grouped: dict[str, list[EvidenceReference]] = defaultdict(list)
            for er in rows:
                grouped[str(er["finding_id"])].append(
                    EvidenceReference(
                        source_type=str(er["source_type"]),  # type: ignore[arg-type]
                        turn_index=er["turn_index"],
                        event_id=er["event_id"],
                        field_path=er["field_path"],
                        excerpt=er["excerpt"],
                    )
                )
            return dict(grouped)
        finally:
            conn.close()

    @staticmethod
    def _row_to_run_summary(row: sqlite3.Row) -> StoredAuditRunSummary:
        return StoredAuditRunSummary(
            audit_id=str(row["audit_id"]),
            batch_id=row["batch_id"],
            evaluated_at_utc=datetime.fromisoformat(str(row["evaluated_at_utc"])),
            policy_packs_used=json.loads(str(row["policy_packs_json"])),
            total_conversations=int(row["total_conversations"]),
            clean_count=int(row["clean_count"]),
            violating_count=int(row["violating_count"]),
            error_count=int(row["error_count"]),
            total_findings=int(row["total_findings"]),
            total_evaluation_errors=int(row["total_evaluation_errors"]),
            overall_status=str(row["overall_status"]),  # type: ignore[arg-type]
            source_name=row["source_name"],
            accepted_count=row["accepted_count"],
            rejected_count=row["rejected_count"],
        )

    # ------------------------------------------------------------------
    # Phase 5: Durable Ingress Queue, Call Traceability & Worker State
    # ------------------------------------------------------------------

    @staticmethod
    def _upsert_call_trace_in_tx(
        conn: sqlite3.Connection,
        *,
        call_id: str,
        stream_id: str,
        source_channel: str,
        provenance_tier: str,
        now_dt: datetime,
        now_iso: str,
        steps: list[CallTraceStep],
        target_stage: CallTraceStage,
        terminal_status: str | None = None,
        event_id: str | None = None,
        retry_delta: int = 0,
        dup_delta: int = 0,
        conflict_delta: int = 0,
        applicable_packs: list[str] | None = None,
        inapplicable_packs: list[str] | None = None,
        batch_id: str | None = None,
        audit_id: str | None = None,
        finding_ids: list[str] | None = None,
        failure_category: str | None = None,
        failure_reason: str | None = None,
        mark_completed: bool = False,
    ) -> None:
        row = conn.execute(
            "SELECT * FROM call_trace_lifecycle WHERE call_id = ?;",
            (call_id,),
        ).fetchone()
        if row is None:
            hist = [s.model_dump(mode="json") for s in steps]
            ev_ids = [event_id] if event_id else []
            comp_iso = now_iso if mark_completed else None
            conn.execute(
                """
                INSERT INTO call_trace_lifecycle (
                    call_id, stream_id, source_channel, current_stage, terminal_status,
                    received_at_utc, completed_at_utc, first_event_id, last_event_id,
                    event_ids_json, retry_count, duplicate_count, conflicting_duplicate_count,
                    provenance_tier, applicable_packs_json, inapplicable_packs_json,
                    batch_id, audit_id, finding_ids_json, failure_category, failure_reason,
                    stage_history_json, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    call_id,
                    stream_id,
                    source_channel,
                    target_stage.value,
                    terminal_status,
                    now_iso,
                    comp_iso,
                    event_id,
                    event_id,
                    canonicalize_json(ev_ids),
                    retry_delta,
                    dup_delta,
                    conflict_delta,
                    provenance_tier,
                    canonicalize_json(applicable_packs or []),
                    canonicalize_json(inapplicable_packs or []),
                    batch_id,
                    audit_id,
                    canonicalize_json(finding_ids or []),
                    failure_category,
                    failure_reason,
                    canonicalize_json(hist),
                    now_iso,
                ),
            )
            return

        cur_hist: list[dict[str, Any]] = json.loads(str(row["stage_history_json"]))
        cur_hist.extend(s.model_dump(mode="json") for s in steps)
        ev_ids_cur: list[str] = json.loads(str(row["event_ids_json"]))
        if event_id and event_id not in ev_ids_cur:
            ev_ids_cur.append(event_id)

        cur_stage_val = str(row["current_stage"])
        cur_is_terminal = cur_stage_val in {"completed", "completed_with_errors", "rejected", "failed"}
        # Never regress a committed terminal call trace back to a non-terminal state.
        next_stage = (
            cur_stage_val
            if (cur_is_terminal and target_stage.value not in {"completed", "completed_with_errors", "rejected", "failed"})
            else target_stage.value
        )
        next_terminal = terminal_status if terminal_status is not None else row["terminal_status"]
        comp_at = row["completed_at_utc"] or (now_iso if mark_completed else None)
        next_app = (
            canonicalize_json(applicable_packs)
            if applicable_packs is not None
            else str(row["applicable_packs_json"])
        )
        next_inapp = (
            canonicalize_json(inapplicable_packs)
            if inapplicable_packs is not None
            else str(row["inapplicable_packs_json"])
        )
        next_findings = (
            canonicalize_json(finding_ids)
            if finding_ids is not None
            else str(row["finding_ids_json"])
        )
        conn.execute(
            """
            UPDATE call_trace_lifecycle
            SET current_stage = ?,
                terminal_status = ?,
                completed_at_utc = ?,
                first_event_id = COALESCE(first_event_id, ?),
                last_event_id = COALESCE(?, last_event_id),
                event_ids_json = ?,
                retry_count = retry_count + ?,
                duplicate_count = duplicate_count + ?,
                conflicting_duplicate_count = conflicting_duplicate_count + ?,
                applicable_packs_json = ?,
                inapplicable_packs_json = ?,
                batch_id = COALESCE(?, batch_id),
                audit_id = COALESCE(?, audit_id),
                finding_ids_json = ?,
                failure_category = COALESCE(?, failure_category),
                failure_reason = COALESCE(?, failure_reason),
                stage_history_json = ?,
                updated_at_utc = ?
            WHERE call_id = ?;
            """,
            (
                next_stage,
                next_terminal,
                comp_at,
                event_id,
                event_id,
                canonicalize_json(ev_ids_cur),
                retry_delta,
                dup_delta,
                conflict_delta,
                next_app,
                next_inapp,
                batch_id,
                audit_id,
                next_findings,
                failure_category,
                failure_reason,
                canonicalize_json(cur_hist),
                now_iso,
                call_id,
            ),
        )

    def enqueue_ingress_event(
        self,
        *,
        stream_id: str,
        call_id: str,
        event_id: str,
        source_channel: str,
        contract_version: str,
        payload_sha256: str,
        raw_event_json: str,
        provenance_tier: str,
        max_attempts: int = 3,
        max_pending_queue: int = 5000,
    ) -> EnqueueIngressOutcome:
        """Durably persist an accepted voice event into SQLite WAL BEFORE returning ACK."""
        from verity.streaming.models import StreamBackpressureError, StreamErrorCategory

        if not self._initialized or not self.db_path.exists():
            self.ensure_initialized()

        def _tx() -> EnqueueIngressOutcome:
            now_dt = datetime.now(timezone.utc)
            now_iso = canonicalize_utc_timestamp(now_dt)
            with write_transaction(self.db_path) as conn:
                existing = conn.execute(
                    """
                    SELECT queue_id, payload_sha256
                    FROM ingress_queue
                    WHERE stream_id = ? AND call_id = ? AND event_id = ?;
                    """,
                    (stream_id, call_id, event_id),
                ).fetchone()
                pending_count = int(
                    conn.execute(
                        "SELECT COUNT(*) AS cnt FROM ingress_queue WHERE status IN ('pending', 'processing', 'retry_wait');"
                    ).fetchone()["cnt"]
                )
                if existing is not None:
                    if str(existing["payload_sha256"]) == payload_sha256:
                        self._upsert_call_trace_in_tx(
                            conn,
                            call_id=call_id,
                            stream_id=stream_id,
                            source_channel=source_channel,
                            provenance_tier=provenance_tier,
                            now_dt=now_dt,
                            now_iso=now_iso,
                            steps=[],
                            target_stage=CallTraceStage.EVENT_PERSISTED,
                            event_id=event_id,
                            dup_delta=1,
                        )
                        return EnqueueIngressOutcome(
                            disposition="duplicate_idempotent",
                            queue_id=int(existing["queue_id"]),
                            stream_id=stream_id,
                            call_id=call_id,
                            event_id=event_id,
                            provenance_tier=provenance_tier,
                            payload_sha256=payload_sha256,
                            pending_backlog=pending_count,
                            message="Idempotent duplicate event already durably persisted.",
                        )

                    self._upsert_call_trace_in_tx(
                        conn,
                        call_id=call_id,
                        stream_id=stream_id,
                        source_channel=source_channel,
                        provenance_tier=provenance_tier,
                        now_dt=now_dt,
                        now_iso=now_iso,
                        steps=[],
                        target_stage=CallTraceStage.EVENT_PERSISTED,
                        event_id=event_id,
                        conflict_delta=1,
                        failure_category="CONFLICTING_DUPLICATE_EVENT",
                        failure_reason=f"Conflicting retry payload for event_id={event_id!r}.",
                    )
                    return EnqueueIngressOutcome(
                        disposition="conflicting_duplicate",
                        queue_id=int(existing["queue_id"]),
                        stream_id=stream_id,
                        call_id=call_id,
                        event_id=event_id,
                        provenance_tier=provenance_tier,
                        payload_sha256=payload_sha256,
                        pending_backlog=pending_count,
                        message=f"Conflicting duplicate payload rejected for event_id={event_id!r}.",
                    )

                if pending_count >= max_pending_queue:
                    raise StreamBackpressureError(
                        StreamErrorCategory.BACKPRESSURE_LIMIT_EXCEEDED.value,
                        f"Ingress queue saturated ({pending_count} >= {max_pending_queue} pending events).",
                    )

                cur = conn.execute(
                    """
                    INSERT INTO ingress_queue (
                        stream_id, call_id, event_id, source_channel, contract_version,
                        payload_sha256, raw_event_json, provenance_tier, status,
                        attempts, max_attempts, next_attempt_at_utc,
                        lease_owner_token, lease_expires_at_utc,
                        last_error_category, last_error_message,
                        received_at_utc, updated_at_utc, audit_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, NULL, NULL, NULL, NULL, ?, ?, NULL);
                    """,
                    (
                        stream_id,
                        call_id,
                        event_id,
                        source_channel,
                        contract_version,
                        payload_sha256,
                        raw_event_json,
                        provenance_tier,
                        max_attempts,
                        now_iso,
                        now_iso,
                        now_iso,
                    ),
                )
                qid = int(cur.lastrowid)
                self._upsert_call_trace_in_tx(
                    conn,
                    call_id=call_id,
                    stream_id=stream_id,
                    source_channel=source_channel,
                    provenance_tier=provenance_tier,
                    now_dt=now_dt,
                    now_iso=now_iso,
                    steps=[
                        CallTraceStep(
                            stage=CallTraceStage.RECEIVED,
                            at_utc=now_dt,
                            event_id=event_id,
                            note=f"channel={source_channel}",
                        ),
                        CallTraceStep(
                            stage=CallTraceStage.PROVENANCE_VALIDATED,
                            at_utc=now_dt,
                            event_id=event_id,
                            note=f"effective_tier={provenance_tier}",
                        ),
                        CallTraceStep(
                            stage=CallTraceStage.EVENT_PERSISTED,
                            at_utc=now_dt,
                            event_id=event_id,
                            note=f"queue_id={qid}",
                        ),
                    ],
                    target_stage=CallTraceStage.EVENT_PERSISTED,
                    event_id=event_id,
                )
                return EnqueueIngressOutcome(
                    disposition="accepted_new",
                    queue_id=qid,
                    stream_id=stream_id,
                    call_id=call_id,
                    event_id=event_id,
                    provenance_tier=provenance_tier,
                    payload_sha256=payload_sha256,
                    pending_backlog=pending_count + 1,
                    message="Event validated and durably persisted prior to acknowledgment.",
                )

        return run_with_write_retry(_tx)

    def claim_ingress_batch(
        self,
        *,
        stream_id: str,
        owner_token: str,
        batch_size: int = 100,
        lease_ttl_seconds: float = 30.0,
    ) -> list[IngressQueueItem]:
        """Atomically lease due queued events or reclaim expired worker leases."""
        if not self._initialized or not self.db_path.exists():
            self.ensure_initialized()

        def _tx() -> list[IngressQueueItem]:
            now_dt = datetime.now(timezone.utc)
            now_iso = canonicalize_utc_timestamp(now_dt)
            lease_exp_iso = canonicalize_utc_timestamp(now_dt + timedelta(seconds=lease_ttl_seconds))
            with write_transaction(self.db_path) as conn:
                rows = conn.execute(
                    """
                    SELECT *
                    FROM ingress_queue
                    WHERE stream_id = ?
                      AND (
                          status = 'pending'
                          OR (status = 'retry_wait' AND next_attempt_at_utc <= ?)
                          OR (status = 'processing' AND lease_expires_at_utc <= ?)
                      )
                    ORDER BY queue_id ASC
                    LIMIT ?;
                    """,
                    (stream_id, now_iso, now_iso, batch_size),
                ).fetchall()
                if not rows:
                    return []

                claimed_items: list[IngressQueueItem] = []
                for row in rows:
                    qid = int(row["queue_id"])
                    prev_status = str(row["status"])
                    attempts = int(row["attempts"]) + 1
                    conn.execute(
                        """
                        UPDATE ingress_queue
                        SET status = 'processing',
                            attempts = ?,
                            lease_owner_token = ?,
                            lease_expires_at_utc = ?,
                            updated_at_utc = ?
                        WHERE queue_id = ?;
                        """,
                        (attempts, owner_token, lease_exp_iso, now_iso, qid),
                    )
                    if prev_status in {"processing", "retry_wait"}:
                        self._upsert_call_trace_in_tx(
                            conn,
                            call_id=str(row["call_id"]),
                            stream_id=stream_id,
                            source_channel=str(row["source_channel"]),
                            provenance_tier=str(row["provenance_tier"]),
                            now_dt=now_dt,
                            now_iso=now_iso,
                            steps=[
                                CallTraceStep(
                                    stage=CallTraceStage.RECOVERED,
                                    at_utc=now_dt,
                                    event_id=str(row["event_id"]),
                                    note=f"reclaimed_from={prev_status} attempt={attempts}",
                                )
                            ],
                            target_stage=CallTraceStage.RECOVERED,
                            event_id=str(row["event_id"]),
                            retry_delta=1,
                        )
                    claimed_items.append(
                        IngressQueueItem(
                            queue_id=qid,
                            stream_id=str(row["stream_id"]),
                            call_id=str(row["call_id"]),
                            event_id=str(row["event_id"]),
                            source_channel=str(row["source_channel"]),
                            contract_version=str(row["contract_version"]),
                            payload_sha256=str(row["payload_sha256"]),
                            raw_event_json=str(row["raw_event_json"]),
                            provenance_tier=str(row["provenance_tier"]),
                            status="processing",
                            attempts=attempts,
                            max_attempts=int(row["max_attempts"]),
                            next_attempt_at_utc=datetime.fromisoformat(str(row["next_attempt_at_utc"])),
                            received_at_utc=datetime.fromisoformat(str(row["received_at_utc"])),
                            updated_at_utc=now_dt,
                        )
                    )
                return claimed_items

        return run_with_write_retry(_tx)

    def commit_worker_chunk(
        self,
        *,
        stream_id: str,
        owner_token: str,
        expected_fence_epoch: int,
        expected_chunks_committed: int,
        new_byte_offset: int,
        new_line_number: int,
        committed_prefix_sha256: str,
        file_size_at_commit: int,
        status: Literal["in_progress", "completed", "interrupted", "failed"],
        stats: "StreamProcessingStats",
        lease_ttl_seconds: float,
        release_lease: bool,
        batch_audit: BatchAuditResult | None,
        pending_seen_events: "list[PendingSeenEvent]",
        newly_closed_call_ids: set[str] | frozenset[str],
        dirty_active_states: "dict[str, ConversationAssemblyState]",
        removed_call_ids: set[str] | frozenset[str],
        processed_queue_ids: list[int],
        quarantined_queue_ids: list[int],
        trace_updates: list[dict[str, Any]],
        worker_id: str | None = None,
        worker_status: WorkerStatus | None = None,
        worker_batches_delta: int = 0,
        worker_events_delta: int = 0,
        worker_calls_delta: int = 0,
    ) -> tuple["StreamCheckpoint", PersistAuditOutcome | None]:
        """Atomically commit checkpoint, batch audit, queue acks, call traces, and worker state."""
        if not self._initialized or not self.db_path.exists():
            self.ensure_initialized()

        prepared = _prepare_batch_audit_digests(batch_audit) if batch_audit is not None else None
        serialized_active = {
            cid: state.model_dump_json() for cid, state in dirty_active_states.items()
        }
        stats_json = stats.model_dump_json()

        def _tx() -> tuple["StreamCheckpoint", PersistAuditOutcome | None]:
            now_dt = datetime.now(timezone.utc)
            now_iso = canonicalize_utc_timestamp(now_dt)
            with write_transaction(self.db_path) as conn:
                cp, outcome = self._commit_stream_chunk_in_tx(
                    conn,
                    stream_id=stream_id,
                    owner_token=owner_token,
                    expected_fence_epoch=expected_fence_epoch,
                    expected_chunks_committed=expected_chunks_committed,
                    new_byte_offset=new_byte_offset,
                    new_line_number=new_line_number,
                    committed_prefix_sha256=committed_prefix_sha256,
                    file_size_at_commit=file_size_at_commit,
                    status=status,
                    stats=stats,
                    lease_ttl_seconds=lease_ttl_seconds,
                    release_lease=release_lease,
                    batch_audit=batch_audit,
                    prepared=prepared,
                    pending_seen_events=pending_seen_events,
                    newly_closed_call_ids=newly_closed_call_ids,
                    serialized_active=serialized_active,
                    removed_call_ids=removed_call_ids,
                    stats_json=stats_json,
                )
                aid = batch_audit.audit_id if batch_audit is not None else None
                for qid in processed_queue_ids:
                    conn.execute(
                        """
                        UPDATE ingress_queue
                        SET status = 'processed',
                            lease_owner_token = NULL,
                            lease_expires_at_utc = NULL,
                            audit_id = COALESCE(?, audit_id),
                            updated_at_utc = ?
                        WHERE queue_id = ?;
                        """,
                        (aid, now_iso, qid),
                    )
                for qid in quarantined_queue_ids:
                    conn.execute(
                        """
                        UPDATE ingress_queue
                        SET status = 'quarantined',
                            lease_owner_token = NULL,
                            lease_expires_at_utc = NULL,
                            audit_id = COALESCE(?, audit_id),
                            updated_at_utc = ?
                        WHERE queue_id = ?;
                        """,
                        (aid, now_iso, qid),
                    )

                for upd in trace_updates:
                    self._upsert_call_trace_in_tx(
                        conn,
                        call_id=upd["call_id"],
                        stream_id=stream_id,
                        source_channel=upd.get("source_channel", "stream"),
                        provenance_tier=upd.get("provenance_tier", "UNVERIFIED_CLIENT"),
                        now_dt=now_dt,
                        now_iso=now_iso,
                        steps=upd.get("steps", []),
                        target_stage=upd["target_stage"],
                        terminal_status=upd.get("terminal_status"),
                        applicable_packs=upd.get("applicable_packs"),
                        inapplicable_packs=upd.get("inapplicable_packs"),
                        batch_id=upd.get("batch_id"),
                        audit_id=upd.get("audit_id"),
                        finding_ids=upd.get("finding_ids"),
                        failure_category=upd.get("failure_category"),
                        failure_reason=upd.get("failure_reason"),
                        conflict_delta=int(upd.get("conflict_delta", 0)),
                        mark_completed=bool(upd.get("mark_completed", False)),
                    )

                if worker_id is not None:
                    self._upsert_worker_state_in_tx(
                        conn,
                        worker_id=worker_id,
                        stream_id=stream_id,
                        status=worker_status or "running",
                        owner_token=None if release_lease else owner_token,
                        now_iso=now_iso,
                        checkpoint_at_iso=now_iso,
                        batches_delta=worker_batches_delta,
                        events_delta=worker_events_delta,
                        calls_delta=worker_calls_delta,
                    )
                return cp, outcome

        return run_with_write_retry(_tx)

    def fail_ingress_batch(
        self,
        *,
        stream_id: str,
        items: list[IngressQueueItem],
        error_category: str,
        error_message: str,
        retry_backoff_seconds: float = 0.5,
        worker_id: str | None = None,
    ) -> int:
        """Schedule retry_wait or dead_letter on claimed items without marking any call completed."""
        if not self._initialized or not self.db_path.exists():
            return 0

        def _tx() -> int:
            now_dt = datetime.now(timezone.utc)
            now_iso = canonicalize_utc_timestamp(now_dt)
            retry_at_iso = canonicalize_utc_timestamp(
                now_dt + timedelta(seconds=retry_backoff_seconds)
            )
            dead_count = 0
            with write_transaction(self.db_path) as conn:
                for item in items:
                    exhausted = item.attempts >= item.max_attempts
                    next_status = "dead_letter" if exhausted else "retry_wait"
                    if exhausted:
                        dead_count += 1
                    conn.execute(
                        """
                        UPDATE ingress_queue
                        SET status = ?,
                            next_attempt_at_utc = ?,
                            lease_owner_token = NULL,
                            lease_expires_at_utc = NULL,
                            last_error_category = ?,
                            last_error_message = ?,
                            updated_at_utc = ?
                        WHERE queue_id = ?;
                        """,
                        (
                            next_status,
                            now_iso if exhausted else retry_at_iso,
                            error_category,
                            error_message,
                            now_iso,
                            item.queue_id,
                        ),
                    )
                    self._upsert_call_trace_in_tx(
                        conn,
                        call_id=item.call_id,
                        stream_id=stream_id,
                        source_channel=item.source_channel,
                        provenance_tier=item.provenance_tier,
                        now_dt=now_dt,
                        now_iso=now_iso,
                        steps=[
                            CallTraceStep(
                                stage=CallTraceStage.FAILED if exhausted else CallTraceStage.RECOVERED,
                                at_utc=now_dt,
                                event_id=item.event_id,
                                note=f"{next_status}: {error_category}",
                            )
                        ],
                        target_stage=CallTraceStage.FAILED if exhausted else CallTraceStage.RECOVERED,
                        terminal_status="failed" if exhausted else None,
                        retry_delta=0 if exhausted else 1,
                        failure_category=error_category if exhausted else None,
                        failure_reason=error_message if exhausted else None,
                        mark_completed=exhausted,
                    )
                if worker_id is not None:
                    self._upsert_worker_state_in_tx(
                        conn,
                        worker_id=worker_id,
                        stream_id=stream_id,
                        status="degraded",
                        owner_token=None,
                        now_iso=now_iso,
                        retries_delta=len(items) - dead_count,
                        failures_delta=1,
                        last_error=f"[{error_category}] {error_message}",
                    )
            return dead_count

        return run_with_write_retry(_tx)

    @staticmethod
    def _upsert_worker_state_in_tx(
        conn: sqlite3.Connection,
        *,
        worker_id: str,
        stream_id: str,
        status: WorkerStatus,
        owner_token: str | None,
        now_iso: str,
        checkpoint_at_iso: str | None = None,
        batches_delta: int = 0,
        events_delta: int = 0,
        calls_delta: int = 0,
        retries_delta: int = 0,
        failures_delta: int = 0,
        last_error: str | None = None,
    ) -> None:
        if status == "not_started":
            return
        conn.execute(
            """
            INSERT INTO worker_state (
                worker_id, stream_id, status, owner_token, heartbeat_at_utc,
                last_checkpoint_at_utc, batches_committed, events_processed,
                calls_completed, retries_total, failures_total, last_error,
                started_at_utc, updated_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(worker_id) DO UPDATE SET
                status = excluded.status,
                owner_token = excluded.owner_token,
                heartbeat_at_utc = excluded.heartbeat_at_utc,
                last_checkpoint_at_utc = COALESCE(excluded.last_checkpoint_at_utc, worker_state.last_checkpoint_at_utc),
                batches_committed = worker_state.batches_committed + excluded.batches_committed,
                events_processed = worker_state.events_processed + excluded.events_processed,
                calls_completed = worker_state.calls_completed + excluded.calls_completed,
                retries_total = worker_state.retries_total + excluded.retries_total,
                failures_total = worker_state.failures_total + excluded.failures_total,
                last_error = COALESCE(excluded.last_error, worker_state.last_error),
                updated_at_utc = excluded.updated_at_utc;
            """,
            (
                worker_id,
                stream_id,
                status,
                owner_token,
                now_iso,
                checkpoint_at_iso,
                batches_delta,
                events_delta,
                calls_delta,
                retries_delta,
                failures_delta,
                last_error,
                now_iso,
                now_iso,
            ),
        )

    def upsert_worker_state(
        self,
        *,
        worker_id: str,
        stream_id: str,
        status: WorkerStatus,
        owner_token: str | None = None,
        last_error: str | None = None,
    ) -> None:
        """Persist worker lifecycle state transitions and heartbeats safely."""
        if not self._initialized or not self.db_path.exists():
            self.ensure_initialized()

        def _tx() -> None:
            now_iso = canonicalize_utc_timestamp(datetime.now(timezone.utc))
            with write_transaction(self.db_path) as conn:
                self._upsert_worker_state_in_tx(
                    conn,
                    worker_id=worker_id,
                    stream_id=stream_id,
                    status=status,
                    owner_token=owner_token,
                    now_iso=now_iso,
                    last_error=last_error,
                )

        run_with_write_retry(_tx)

    def get_worker_state(self, worker_id: str) -> WorkerStateRecord | None:
        if not self.db_path.exists():
            return None
        conn = open_connection(self.db_path, read_only=True)
        try:
            row = conn.execute(
                "SELECT * FROM worker_state WHERE worker_id = ?;",
                (worker_id,),
            ).fetchone()
            if row is None:
                return None
            return WorkerStateRecord(
                worker_id=str(row["worker_id"]),
                stream_id=str(row["stream_id"]),
                status=str(row["status"]),  # type: ignore[arg-type]
                owner_token=row["owner_token"],
                heartbeat_at_utc=datetime.fromisoformat(str(row["heartbeat_at_utc"])),
                last_checkpoint_at_utc=(
                    datetime.fromisoformat(str(row["last_checkpoint_at_utc"]))
                    if row["last_checkpoint_at_utc"]
                    else None
                ),
                batches_committed=int(row["batches_committed"]),
                events_processed=int(row["events_processed"]),
                calls_completed=int(row["calls_completed"]),
                retries_total=int(row["retries_total"]),
                failures_total=int(row["failures_total"]),
                last_error=row["last_error"],
                started_at_utc=datetime.fromisoformat(str(row["started_at_utc"])),
                updated_at_utc=datetime.fromisoformat(str(row["updated_at_utc"])),
            )
        finally:
            conn.close()

    def get_call_trace(self, call_id: str) -> CallTraceRecord | None:
        """Retrieve complete persisted call-to-audit traceability record for call_id."""
        if not self.db_path.exists():
            return None
        conn = open_connection(self.db_path, read_only=True)
        try:
            row = conn.execute(
                "SELECT * FROM call_trace_lifecycle WHERE call_id = ?;",
                (call_id,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_call_trace(row)
        finally:
            conn.close()

    def list_call_traces(
        self, *, stage: str | None = None, limit: int = 100
    ) -> list[CallTraceRecord]:
        if not self.db_path.exists():
            return []
        conn = open_connection(self.db_path, read_only=True)
        try:
            if stage is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM call_trace_lifecycle
                    WHERE current_stage = ?
                    ORDER BY updated_at_utc DESC, call_id ASC
                    LIMIT ?;
                    """,
                    (stage, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM call_trace_lifecycle
                    ORDER BY updated_at_utc DESC, call_id ASC
                    LIMIT ?;
                    """,
                    (limit,),
                ).fetchall()
            return [self._row_to_call_trace(r) for r in rows]
        finally:
            conn.close()

    @staticmethod
    def _row_to_call_trace(row: sqlite3.Row) -> CallTraceRecord:
        return CallTraceRecord(
            call_id=str(row["call_id"]),
            stream_id=str(row["stream_id"]),
            source_channel=str(row["source_channel"]),
            current_stage=CallTraceStage(str(row["current_stage"])),
            terminal_status=row["terminal_status"],
            received_at_utc=datetime.fromisoformat(str(row["received_at_utc"])),
            completed_at_utc=(
                datetime.fromisoformat(str(row["completed_at_utc"]))
                if row["completed_at_utc"]
                else None
            ),
            first_event_id=row["first_event_id"],
            last_event_id=row["last_event_id"],
            event_ids=json.loads(str(row["event_ids_json"])),
            retry_count=int(row["retry_count"]),
            duplicate_count=int(row["duplicate_count"]),
            conflicting_duplicate_count=int(row["conflicting_duplicate_count"]),
            provenance_tier=str(row["provenance_tier"]),
            applicable_packs=json.loads(str(row["applicable_packs_json"])),
            inapplicable_packs=json.loads(str(row["inapplicable_packs_json"])),
            batch_id=row["batch_id"],
            audit_id=row["audit_id"],
            finding_ids=json.loads(str(row["finding_ids_json"])),
            failure_category=row["failure_category"],
            failure_reason=row["failure_reason"],
            stage_history=[
                CallTraceStep.model_validate(item)
                for item in json.loads(str(row["stage_history_json"]))
            ],
            updated_at_utc=datetime.fromisoformat(str(row["updated_at_utc"])),
        )

    def get_operational_metrics(
        self,
        *,
        worker_id: str | None = None,
        verify_integrity: bool = True,
    ) -> OperationalMetricsSnapshot:
        """Compute live system observability snapshot strictly from persisted SQLite tables."""
        now_dt = datetime.now(timezone.utc)
        if not self.db_path.exists():
            return OperationalMetricsSnapshot(
                measured_at_utc=now_dt,
                db_path=str(self.db_path),
                db_size_bytes=0,
                accepted_calls=0,
                rejected_calls=0,
                completed_calls=0,
                failed_calls=0,
                processing_failures=0,
                pending_backlog=0,
                retry_wait_events=0,
                dead_letter_events=0,
                retry_counts=0,
                duplicate_events=0,
                conflicting_duplicates=0,
                incomplete_calls=0,
                total_findings=0,
                total_audit_runs=0,
                evaluation_throughput_cps=0.0,
                end_to_end_latency_ms={
                    "sample_count": 0,
                    "mean_ms": 0.0,
                    "p50_ms": None,
                    "p95_ms": None,
                    "p99_ms": None,
                },
                worker_status="not_started",
                worker_id=worker_id,
                worker_heartbeat_at_utc=None,
                last_successful_checkpoint=None,
                audit_integrity_status={
                    "checked": False,
                    "valid": None,
                    "events_checked": 0,
                    "message": "Database not initialized yet.",
                },
            )

        db_bytes = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.db_path}{suffix}")
            try:
                db_bytes += p.stat().st_size
            except FileNotFoundError:
                pass

        conn = open_connection(self.db_path, read_only=True)
        try:
            q_counts = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN status IN ('pending', 'processing', 'retry_wait') THEN 1 ELSE 0 END) AS backlog,
                    SUM(CASE WHEN status = 'retry_wait' THEN 1 ELSE 0 END) AS retry_wait,
                    SUM(CASE WHEN status = 'dead_letter' THEN 1 ELSE 0 END) AS dead_letter,
                    COALESCE(SUM(CASE WHEN attempts > 1 THEN attempts - 1 ELSE 0 END), 0) AS q_retries
                FROM ingress_queue;
                """
            ).fetchone()
            pending_backlog = int(q_counts["backlog"] or 0)
            retry_wait = int(q_counts["retry_wait"] or 0)
            dead_letter = int(q_counts["dead_letter"] or 0)
            q_retries = int(q_counts["q_retries"] or 0)

            ct_summary = conn.execute(
                """
                SELECT
                    COUNT(*) AS tracked_calls,
                    SUM(CASE WHEN current_stage IN ('completed', 'completed_with_errors') THEN 1 ELSE 0 END) AS completed,
                    SUM(CASE WHEN current_stage = 'rejected' THEN 1 ELSE 0 END) AS rejected,
                    SUM(CASE WHEN current_stage = 'failed' THEN 1 ELSE 0 END) AS failed,
                    COALESCE(SUM(duplicate_count), 0) AS dups,
                    COALESCE(SUM(conflicting_duplicate_count), 0) AS conflicts,
                    COALESCE(SUM(retry_count), 0) AS trace_retries
                FROM call_trace_lifecycle;
                """
            ).fetchone()
            batch_totals = conn.execute(
                """
                SELECT
                    COALESCE(SUM(accepted_count), 0) AS accepted_batches,
                    COALESCE(SUM(rejected_count), 0) AS rejected_batches
                FROM ingestion_batches;
                """
            ).fetchone()
            run_totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS audit_runs,
                    COALESCE(SUM(total_conversations), 0) AS audited_convs,
                    COALESCE(SUM(total_findings), 0) AS total_findings,
                    COALESCE(SUM(total_evaluation_errors), 0) AS eval_errors
                FROM audit_runs;
                """
            ).fetchone()

            active_incomplete = int(
                conn.execute("SELECT COUNT(*) AS cnt FROM stream_active_conversations;").fetchone()["cnt"]
            )

            tracked_completed = int(ct_summary["completed"] or 0)
            tracked_rejected = int(ct_summary["rejected"] or 0)
            tracked_failed = int(ct_summary["failed"] or 0)
            accepted_calls = max(int(batch_totals["accepted_batches"] or 0), tracked_completed)
            rejected_calls = max(int(batch_totals["rejected_batches"] or 0), tracked_rejected)
            completed_calls = max(tracked_completed, int(run_totals["audited_convs"] or 0))
            processing_failures = tracked_failed + dead_letter + int(run_totals["eval_errors"] or 0)

            lat_rows = conn.execute(
                """
                SELECT received_at_utc, completed_at_utc
                FROM call_trace_lifecycle
                WHERE completed_at_utc IS NOT NULL
                  AND current_stage IN ('completed', 'completed_with_errors');
                """
            ).fetchall()
            lat_ms: list[float] = []
            min_rx: datetime | None = None
            max_tx: datetime | None = None
            for lr in lat_rows:
                rx = datetime.fromisoformat(str(lr["received_at_utc"]))
                tx = datetime.fromisoformat(str(lr["completed_at_utc"]))
                delta_ms = max(0.0, (tx - rx).total_seconds() * 1000.0)
                lat_ms.append(delta_ms)
                min_rx = rx if min_rx is None or rx < min_rx else min_rx
                max_tx = tx if max_tx is None or tx > max_tx else max_tx
            lat_ms.sort()

            def _pct(vals: list[float], p: float) -> float | None:
                if not vals:
                    return None
                idx = (len(vals) - 1) * (p / 100.0)
                lo = int(idx)
                hi = min(lo + 1, len(vals) - 1)
                frac = idx - lo
                return round(vals[lo] + (vals[hi] - vals[lo]) * frac, 4)

            latency_summary: dict[str, float | int | None] = {
                "sample_count": len(lat_ms),
                "mean_ms": round(sum(lat_ms) / len(lat_ms), 4) if lat_ms else 0.0,
                "p50_ms": _pct(lat_ms, 50.0),
                "p95_ms": _pct(lat_ms, 95.0),
                "p99_ms": _pct(lat_ms, 99.0),
            }
            throughput_cps = 0.0
            if min_rx is not None and max_tx is not None and max_tx > min_rx and lat_ms:
                throughput_cps = round(len(lat_ms) / (max_tx - min_rx).total_seconds(), 2)

            if worker_id is not None:
                wrow = conn.execute(
                    "SELECT * FROM worker_state WHERE worker_id = ?;",
                    (worker_id,),
                ).fetchone()
            else:
                wrow = conn.execute(
                    "SELECT * FROM worker_state ORDER BY updated_at_utc DESC LIMIT 1;"
                ).fetchone()
            w_status: WorkerStatus = str(wrow["status"]) if wrow is not None else "not_started"  # type: ignore[assignment]
            w_id = str(wrow["worker_id"]) if wrow is not None else worker_id
            w_hb = datetime.fromisoformat(str(wrow["heartbeat_at_utc"])) if wrow is not None else None
            w_retries = int(wrow["retries_total"]) if wrow is not None else 0

            cp_row = conn.execute(
                """
                SELECT stream_id, status, chunks_committed, committed_prefix_sha256,
                       last_batch_id, last_audit_id, updated_at_utc
                FROM stream_checkpoints
                WHERE chunks_committed > 0
                ORDER BY updated_at_utc DESC
                LIMIT 1;
                """
            ).fetchone()
            last_cp = (
                {
                    "stream_id": str(cp_row["stream_id"]),
                    "status": str(cp_row["status"]),
                    "chunks_committed": int(cp_row["chunks_committed"]),
                    "committed_prefix_sha256": str(cp_row["committed_prefix_sha256"]),
                    "last_batch_id": cp_row["last_batch_id"],
                    "last_audit_id": cp_row["last_audit_id"],
                    "updated_at_utc": str(cp_row["updated_at_utc"]),
                }
                if cp_row is not None
                else None
            )

            if verify_integrity:
                ver = verify_audit_chain_conn(conn)
                integrity_dict = {
                    "checked": True,
                    "valid": ver.valid,
                    "events_checked": ver.events_checked,
                    "tip_hash": ver.tip_hash,
                    "failure_category": ver.failure_category,
                    "message": ver.message,
                }
            else:
                ev_cnt = int(conn.execute("SELECT COUNT(*) AS cnt FROM audit_events;").fetchone()["cnt"])
                integrity_dict = {
                    "checked": False,
                    "valid": None,
                    "events_checked": ev_cnt,
                    "message": "Verification skipped by query option.",
                }

            return OperationalMetricsSnapshot(
                measured_at_utc=now_dt,
                db_path=str(self.db_path),
                db_size_bytes=db_bytes,
                accepted_calls=accepted_calls,
                rejected_calls=rejected_calls,
                completed_calls=completed_calls,
                failed_calls=tracked_failed,
                processing_failures=processing_failures,
                pending_backlog=pending_backlog,
                retry_wait_events=retry_wait,
                dead_letter_events=dead_letter,
                retry_counts=max(q_retries, int(ct_summary["trace_retries"] or 0), w_retries),
                duplicate_events=int(ct_summary["dups"] or 0),
                conflicting_duplicates=int(ct_summary["conflicts"] or 0),
                incomplete_calls=active_incomplete,
                total_findings=int(run_totals["total_findings"] or 0),
                total_audit_runs=int(run_totals["audit_runs"] or 0),
                evaluation_throughput_cps=throughput_cps,
                end_to_end_latency_ms=latency_summary,
                worker_status=w_status,
                worker_id=w_id,
                worker_heartbeat_at_utc=w_hb,
                last_successful_checkpoint=last_cp,
                audit_integrity_status=integrity_dict,
            )
        finally:
            conn.close()
