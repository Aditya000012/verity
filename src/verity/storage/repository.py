"""Transactional SQLite repository for ingestion batches, audit runs, findings, and evidence."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
import json
from pathlib import Path
import sqlite3
from typing import Any, Literal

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
    ChainVerificationResult,
    PersistAuditOutcome,
    StorageConflictError,
    StorageError,
    StoredAuditRecord,
    StoredAuditRunSummary,
    StoredBatchSummary,
)
from verity.storage.schema import initialize_database
from verity.storage.verification import verify_audit_chain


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
                        evaluated_packs=[
                            p.model_dump(mode="json") for p in conv_res.evaluated_packs
                        ],
                        findings=canonical_findings,
                        evaluation_errors=[
                            e.model_dump(mode="json") for e in conv_res.evaluation_errors
                        ],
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

            with write_transaction(self.db_path) as conn:
                events_appended = 0

                # 1. Ingestion batch idempotency/conflict check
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
                        or json.loads(str(ingest_ev["payload_json"])).get("content_digest")
                        != batch_digest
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

                # 2. Audit run idempotency/conflict check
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
                        or json.loads(str(audit_ev["payload_json"])).get("content_digest")
                        != audit_digest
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

                # 3. Insert audit_run, conversation results, findings, and evidence references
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
                            canonicalize_json(
                                [p.model_dump(mode="json") for p in conv_res.evaluated_packs]
                            ),
                            canonicalize_json(
                                [e.model_dump(mode="json") for e in conv_res.evaluation_errors]
                            ),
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
