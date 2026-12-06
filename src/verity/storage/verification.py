"""Independent incremental verifier for the SHA-256 audit hash chain."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
import re
import sqlite3
from typing import Any

import orjson

from verity.storage.audit_log import (
    GENESIS_HASH,
    HASH_FORMAT_VERSION,
    canonical_conversation_result_dict,
    canonical_evidence_ref_dict,
    canonical_finding_dict,
    canonicalize_json,
    canonicalize_utc_timestamp,
    compute_audit_digest,
    compute_batch_digest,
    compute_event_hash,
    compute_finding_digest,
)
from verity.storage.database import open_connection
from verity.storage.models import ChainVerificationResult, StorageError

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _parse_strict_json(raw: str) -> Any:
    return orjson.loads(raw)


def _is_valid_utf8_str(value: Any, *, allow_empty: bool = False) -> bool:
    if not isinstance(value, str):
        return False
    if not allow_empty and len(value) == 0:
        return False
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return False
    return True


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?;",
        (table_name,),
    ).fetchone()
    return row is not None


def _mismatch_result(
    *,
    category: str,
    message: str,
    events_checked: int,
    last_hash: str,
) -> ChainVerificationResult:
    return ChainVerificationResult(
        valid=False,
        events_checked=events_checked,
        first_failing_seq_id=None,
        failure_category=category,
        message=message,
        tip_hash=last_hash,
        hash_version=HASH_FORMAT_VERSION,
    )


def _verify_batch_row_commitment(
    conn: sqlite3.Connection,
    brow: sqlite3.Row,
    *,
    events_checked: int,
    last_hash: str,
) -> ChainVerificationResult | None:
    bid = str(brow["batch_id"])
    ev = conn.execute(
        """
        SELECT event_type, batch_id, payload_json
        FROM audit_events
        WHERE event_id = ?;
        """,
        (f"evt_ingest_{bid}",),
    ).fetchone()
    if ev is None or ev["event_type"] != "INGESTION_BATCH_RECORDED" or ev["batch_id"] != bid:
        return _mismatch_result(
            category="MISSING_LINKED_EVENT",
            message=f"Persisted ingestion_batch {bid!r} lacks its INGESTION_BATCH_RECORDED event.",
            events_checked=events_checked,
            last_hash=last_hash,
        )

    ev_payload = _parse_strict_json(str(ev["payload_json"]))
    try:
        utf8_raw = brow["utf8_valid"]
        utf8_val: bool | None
        if utf8_raw is None:
            utf8_val = None
        elif utf8_raw in (0, 1) and not isinstance(utf8_raw, bool):
            utf8_val = bool(int(utf8_raw))
        else:
            raise ValueError(f"invalid utf8_valid={utf8_raw!r}")

        rejected_records = _parse_strict_json(str(brow["rejected_summary_json"]))
        if not isinstance(rejected_records, list):
            raise ValueError("rejected_summary_json must be a JSON array")

        recomputed_batch_digest = compute_batch_digest(
            batch_id=bid,
            source_name=str(brow["source_name"]),
            source_format=str(brow["source_format"]),
            file_sha256=str(brow["file_sha256"]),
            utf8_valid=utf8_val,
            ingested_at_utc=canonicalize_utc_timestamp(str(brow["ingested_at_utc"])),
            total_records=int(brow["total_records"]),
            accepted_count=int(brow["accepted_count"]),
            rejected_count=int(brow["rejected_count"]),
            rejected_records=rejected_records,
        )
    except Exception as exc:
        return _mismatch_result(
            category="CROSS_TABLE_MISMATCH",
            message=f"Corrupt ingestion_batches relational data for batch_id={bid!r}: {exc}",
            events_checked=events_checked,
            last_hash=last_hash,
        )

    committed_digest = ev_payload.get("content_digest")
    if recomputed_batch_digest != committed_digest:
        return _mismatch_result(
            category="CROSS_TABLE_MISMATCH",
            message=(
                f"Recomputed digest mismatch for batch_id={bid!r}: persisted ingestion_batches row "
                "does not match INGESTION_BATCH_RECORDED commitment."
            ),
            events_checked=events_checked,
            last_hash=last_hash,
        )
    if str(brow["content_digest"]) != recomputed_batch_digest:
        return _mismatch_result(
            category="CROSS_TABLE_MISMATCH",
            message=f"Stored content_digest mismatch in ingestion_batches for batch_id={bid!r}.",
            events_checked=events_checked,
            last_hash=last_hash,
        )

    scalar_checks = (
        ("source_name", str(brow["source_name"])),
        ("source_format", str(brow["source_format"])),
        ("file_sha256", str(brow["file_sha256"])),
        ("total_records", int(brow["total_records"])),
        ("accepted_count", int(brow["accepted_count"])),
        ("rejected_count", int(brow["rejected_count"])),
    )
    for key, row_val in scalar_checks:
        if ev_payload.get(key) != row_val:
            return _mismatch_result(
                category="CROSS_TABLE_MISMATCH",
                message=(
                    f"Relational field {key!r} mismatch for batch_id={bid!r}: "
                    f"row={row_val!r}, event={ev_payload.get(key)!r}."
                ),
                events_checked=events_checked,
                last_hash=last_hash,
            )
    return None


def _verify_audit_run_commitment(
    conn: sqlite3.Connection,
    rrow: sqlite3.Row,
    *,
    events_checked: int,
    last_hash: str,
) -> ChainVerificationResult | None:
    aid = str(rrow["audit_id"])
    ev = conn.execute(
        """
        SELECT event_type, batch_id, audit_id, payload_json
        FROM audit_events
        WHERE event_id = ?;
        """,
        (f"evt_audit_{aid}",),
    ).fetchone()
    if (
        ev is None
        or ev["event_type"] != "AUDIT_RUN_COMPLETED"
        or ev["audit_id"] != aid
        or ev["batch_id"] != rrow["batch_id"]
    ):
        return _mismatch_result(
            category="MISSING_LINKED_EVENT",
            message=f"Persisted audit_run {aid!r} lacks its AUDIT_RUN_COMPLETED event.",
            events_checked=events_checked,
            last_hash=last_hash,
        )

    ev_payload = _parse_strict_json(str(ev["payload_json"]))

    for required_child in ("conversation_audit_results", "findings", "evidence_references"):
        if not _table_exists(conn, required_child):
            return _mismatch_result(
                category="CROSS_TABLE_MISMATCH",
                message=f"Missing required audit table {required_child!r} while verifying audit_id={aid!r}.",
                events_checked=events_checked,
                last_hash=last_hash,
            )

    try:
        conv_rows = conn.execute(
            """
            SELECT call_id, domain, jurisdiction, status,
                   evaluated_packs_json, evaluation_errors_json
            FROM conversation_audit_results
            WHERE audit_id = ?
            ORDER BY rowid ASC;
            """,
            (aid,),
        ).fetchall()

        ev_ref_rows = conn.execute(
            """
            SELECT finding_id, ref_index, source_type, turn_index, event_id, field_path, excerpt
            FROM evidence_references
            WHERE audit_id = ?
            ORDER BY finding_id ASC, ref_index ASC;
            """,
            (aid,),
        ).fetchall()

        finding_rows = conn.execute(
            """
            SELECT finding_id, call_id, policy_pack_id, policy_pack_version,
                   rule_id, rule_version, category, severity, status, title, explanation,
                   turn_indices_json, event_ids_json, excerpts_json,
                   evaluated_at_utc, evaluation_metadata_json, content_digest
            FROM findings
            WHERE audit_id = ?
            ORDER BY rowid ASC;
            """,
            (aid,),
        ).fetchall()

        # Reassemble evidence_references per finding and validate ref_index 0..N-1 continuity
        refs_by_finding: dict[str, list[dict[str, Any]]] = defaultdict(list)
        expected_ref_idx: dict[str, int] = defaultdict(int)
        for er in ev_ref_rows:
            fid = str(er["finding_id"])
            ref_idx = er["ref_index"]
            if not isinstance(ref_idx, int) or isinstance(ref_idx, bool):
                return _mismatch_result(
                    category="CROSS_TABLE_MISMATCH",
                    message=f"Invalid evidence ref_index type for audit_id={aid!r}, finding_id={fid!r}.",
                    events_checked=events_checked,
                    last_hash=last_hash,
                )
            if ref_idx != expected_ref_idx[fid]:
                return _mismatch_result(
                    category="CROSS_TABLE_MISMATCH",
                    message=(
                        f"Evidence reference index gap/reordering for audit_id={aid!r}, "
                        f"finding_id={fid!r}: expected ref_index={expected_ref_idx[fid]}, got {ref_idx}."
                    ),
                    events_checked=events_checked,
                    last_hash=last_hash,
                )
            expected_ref_idx[fid] = ref_idx + 1
            refs_by_finding[fid].append(
                canonical_evidence_ref_dict(
                    source_type=str(er["source_type"]),
                    turn_index=er["turn_index"],
                    event_id=er["event_id"],
                    field_path=er["field_path"],
                    excerpt=er["excerpt"],
                )
            )

        # Verify no evidence_references belong to nonexistent findings in this audit
        known_finding_ids = {str(fr["finding_id"]) for fr in finding_rows}
        orphan_ev_findings = set(refs_by_finding) - known_finding_ids
        if orphan_ev_findings:
            return _mismatch_result(
                category="CROSS_TABLE_MISMATCH",
                message=(
                    f"Orphan evidence_references detected for audit_id={aid!r}, "
                    f"finding_ids={sorted(orphan_ev_findings)!r}."
                ),
                events_checked=events_checked,
                last_hash=last_hash,
            )

        findings_by_call: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for fr in finding_rows:
            fid = str(fr["finding_id"])
            cid = str(fr["call_id"])
            turn_indices = _parse_strict_json(str(fr["turn_indices_json"]))
            event_ids = _parse_strict_json(str(fr["event_ids_json"]))
            excerpts = _parse_strict_json(str(fr["excerpts_json"]))
            eval_meta = _parse_strict_json(str(fr["evaluation_metadata_json"]))
            f_refs = refs_by_finding.get(fid, [])
            if not f_refs:
                return _mismatch_result(
                    category="CROSS_TABLE_MISMATCH",
                    message=(
                        f"Finding {fid!r} (call_id={cid!r}, audit_id={aid!r}) has zero persisted "
                        "evidence_references."
                    ),
                    events_checked=events_checked,
                    last_hash=last_hash,
                )

            f_dict = canonical_finding_dict(
                finding_id=fid,
                call_id=cid,
                policy_pack_id=str(fr["policy_pack_id"]),
                policy_pack_version=str(fr["policy_pack_version"]),
                rule_id=str(fr["rule_id"]),
                rule_version=str(fr["rule_version"]),
                category=str(fr["category"]),
                severity=str(fr["severity"]),
                status=str(fr["status"]),
                title=str(fr["title"]),
                explanation=str(fr["explanation"]),
                evidence_references=f_refs,
                turn_indices=turn_indices,
                event_ids=event_ids,
                excerpts=excerpts,
                evaluated_at_utc=canonicalize_utc_timestamp(str(fr["evaluated_at_utc"])),
                evaluation_metadata=eval_meta,
            )
            recomputed_f_digest = compute_finding_digest(f_dict)
            if str(fr["content_digest"]) != recomputed_f_digest:
                return _mismatch_result(
                    category="CROSS_TABLE_MISMATCH",
                    message=(
                        f"Finding content digest mismatch for audit_id={aid!r}, "
                        f"call_id={cid!r}, finding_id={fid!r}."
                    ),
                    events_checked=events_checked,
                    last_hash=last_hash,
                )
            findings_by_call[cid].append(f_dict)

        known_call_ids = {str(cr["call_id"]) for cr in conv_rows}
        orphan_finding_calls = set(findings_by_call) - known_call_ids
        if orphan_finding_calls:
            return _mismatch_result(
                category="CROSS_TABLE_MISMATCH",
                message=(
                    f"Orphan findings detected for audit_id={aid!r}, "
                    f"call_ids={sorted(orphan_finding_calls)!r}."
                ),
                events_checked=events_checked,
                last_hash=last_hash,
            )

        canonical_convs: list[dict[str, Any]] = []
        for cr in conv_rows:
            cid = str(cr["call_id"])
            evaluated_packs = _parse_strict_json(str(cr["evaluated_packs_json"]))
            evaluation_errors = _parse_strict_json(str(cr["evaluation_errors_json"]))
            canonical_convs.append(
                canonical_conversation_result_dict(
                    call_id=cid,
                    domain=str(cr["domain"]),
                    jurisdiction=str(cr["jurisdiction"]),
                    status=str(cr["status"]),
                    evaluated_packs=evaluated_packs,
                    findings=findings_by_call.get(cid, []),
                    evaluation_errors=evaluation_errors,
                )
            )

        policy_packs_used = _parse_strict_json(str(rrow["policy_packs_json"]))
        recomputed_audit_digest = compute_audit_digest(
            audit_id=aid,
            batch_id=rrow["batch_id"],
            evaluated_at_utc=canonicalize_utc_timestamp(str(rrow["evaluated_at_utc"])),
            policy_packs_used=policy_packs_used,
            total_conversations=int(rrow["total_conversations"]),
            clean_count=int(rrow["clean_count"]),
            violating_count=int(rrow["violating_count"]),
            error_count=int(rrow["error_count"]),
            total_findings=int(rrow["total_findings"]),
            total_evaluation_errors=int(rrow["total_evaluation_errors"]),
            overall_status=str(rrow["overall_status"]),
            conversations=canonical_convs,
        )
    except Exception as exc:
        return _mismatch_result(
            category="CROSS_TABLE_MISMATCH",
            message=f"Failed to verify relational integrity for audit_id={aid!r}: {exc}",
            events_checked=events_checked,
            last_hash=last_hash,
        )

    if len(conv_rows) != int(rrow["total_conversations"]):
        return _mismatch_result(
            category="CROSS_TABLE_MISMATCH",
            message=(
                f"Audit run {aid!r} conversation count mismatch: "
                f"summary={rrow['total_conversations']}, stored={len(conv_rows)}."
            ),
            events_checked=events_checked,
            last_hash=last_hash,
        )
    if len(finding_rows) != int(rrow["total_findings"]):
        return _mismatch_result(
            category="CROSS_TABLE_MISMATCH",
            message=(
                f"Audit run {aid!r} finding count mismatch: "
                f"summary={rrow['total_findings']}, stored={len(finding_rows)}."
            ),
            events_checked=events_checked,
            last_hash=last_hash,
        )

    committed_audit_digest = ev_payload.get("content_digest")
    if recomputed_audit_digest != committed_audit_digest:
        return _mismatch_result(
            category="CROSS_TABLE_MISMATCH",
            message=(
                f"Recomputed audit commitment mismatch for audit_id={aid!r}: relational rows "
                "(conversations, findings, evidence_references, or policy metadata) do not match "
                "AUDIT_RUN_COMPLETED commitment."
            ),
            events_checked=events_checked,
            last_hash=last_hash,
        )
    if str(rrow["content_digest"]) != recomputed_audit_digest:
        return _mismatch_result(
            category="CROSS_TABLE_MISMATCH",
            message=f"Stored content_digest mismatch in audit_runs for audit_id={aid!r}.",
            events_checked=events_checked,
            last_hash=last_hash,
        )

    return None


def _check_cross_table_completeness(
    conn: sqlite3.Connection,
    *,
    chunk_size: int,
    events_checked: int,
    last_hash: str,
) -> ChainVerificationResult | None:
    """Stream persisted relational records and independently verify cryptographic commitments."""
    has_batches = _table_exists(conn, "ingestion_batches")
    has_runs = _table_exists(conn, "audit_runs")
    if not has_batches and not has_runs:
        return None

    batch_count = (
        int(conn.execute("SELECT COUNT(*) FROM ingestion_batches;").fetchone()[0])
        if has_batches
        else 0
    )
    run_count = (
        int(conn.execute("SELECT COUNT(*) FROM audit_runs;").fetchone()[0])
        if has_runs
        else 0
    )

    if events_checked == 0 and (batch_count > 0 or run_count > 0):
        return _mismatch_result(
            category="MISSING_AUDIT_HISTORY",
            message=(
                f"Audit event log is empty while database holds {batch_count} batch(es) "
                f"and {run_count} audit run(s); audit history was deleted or truncated."
            ),
            events_checked=0,
            last_hash=last_hash,
        )

    if has_batches:
        batch_cursor = conn.execute(
            """
            SELECT batch_id, source_name, source_format, file_sha256, utf8_valid,
                   ingested_at_utc, total_records, accepted_count, rejected_count,
                   rejected_summary_json, content_digest
            FROM ingestion_batches
            ORDER BY rowid ASC;
            """
        )
        while True:
            rows = batch_cursor.fetchmany(chunk_size)
            if not rows:
                break
            for brow in rows:
                failure = _verify_batch_row_commitment(
                    conn, brow, events_checked=events_checked, last_hash=last_hash
                )
                if failure is not None:
                    return failure

    if has_runs:
        run_cursor = conn.execute(
            """
            SELECT audit_id, batch_id, evaluated_at_utc, policy_packs_json,
                   total_conversations, clean_count, violating_count, error_count,
                   total_findings, total_evaluation_errors, overall_status, content_digest
            FROM audit_runs
            ORDER BY rowid ASC;
            """
        )
        while True:
            rows = run_cursor.fetchmany(chunk_size)
            if not rows:
                break
            for rrow in rows:
                failure = _verify_audit_run_commitment(
                    conn, rrow, events_checked=events_checked, last_hash=last_hash
                )
                if failure is not None:
                    return failure

        # Check for orphan child rows not attached to any existing audit_id
        for child_table in ("conversation_audit_results", "findings", "evidence_references"):
            if _table_exists(conn, child_table):
                orphan = conn.execute(
                    f"""
                    SELECT audit_id FROM {child_table} AS c
                    WHERE NOT EXISTS (
                        SELECT 1 FROM audit_runs AS a WHERE a.audit_id = c.audit_id
                    )
                    LIMIT 1;
                    """
                ).fetchone()
                if orphan is not None:
                    return _mismatch_result(
                        category="CROSS_TABLE_MISMATCH",
                        message=(
                            f"Orphan row in {child_table} referencing missing "
                            f"audit_id={orphan['audit_id']!r}."
                        ),
                        events_checked=events_checked,
                        last_hash=last_hash,
                    )

    if _table_exists(conn, "stream_checkpoints"):
        cp_rows = conn.execute(
            """
            SELECT stream_id, chunks_committed, last_committed_byte_offset,
                   last_committed_line_number, committed_prefix_sha256,
                   last_batch_id, last_audit_id
            FROM stream_checkpoints
            ORDER BY stream_id ASC;
            """
        ).fetchall()
        for cp in cp_rows:
            sid = str(cp["stream_id"])
            chunks = int(cp["chunks_committed"])
            if chunks <= 0:
                continue
            ev_id = f"evt_stream_{sid}_c{chunks}"
            ev = conn.execute(
                "SELECT event_type, payload_json FROM audit_events WHERE event_id = ?;",
                (ev_id,),
            ).fetchone()
            if ev is None or ev["event_type"] != "STREAM_CHECKPOINT_COMMITTED":
                return _mismatch_result(
                    category="CHECKPOINT_MISMATCH",
                    message=f"Stream checkpoint {sid!r} (chunk {chunks}) lacks its STREAM_CHECKPOINT_COMMITTED event.",
                    events_checked=events_checked,
                    last_hash=last_hash,
                )
            ev_payload = _parse_strict_json(str(ev["payload_json"]))
            if (
                ev_payload.get("stream_id") != sid
                or ev_payload.get("chunk_index") != chunks
                or ev_payload.get("byte_offset") != int(cp["last_committed_byte_offset"])
                or ev_payload.get("line_number") != int(cp["last_committed_line_number"])
                or ev_payload.get("committed_prefix_sha256") != str(cp["committed_prefix_sha256"])
                or ev_payload.get("last_batch_id") != cp["last_batch_id"]
                or ev_payload.get("last_audit_id") != cp["last_audit_id"]
            ):
                return _mismatch_result(
                    category="CHECKPOINT_MISMATCH",
                    message=f"Stream checkpoint {sid!r} row mismatches committed audit event {ev_id!r}.",
                    events_checked=events_checked,
                    last_hash=last_hash,
                )

    if _table_exists(conn, "audit_lifecycle_runs"):
        lc_rows = conn.execute(
            """
            SELECT submission_id, state, batch_id, audit_id, stream_id, attempt_count
            FROM audit_lifecycle_runs
            ORDER BY submission_id ASC;
            """
        ).fetchall()
        for lc in lc_rows:
            sid = str(lc["submission_id"])
            st = str(lc["state"])
            if st in {"completed", "completed_with_errors"}:
                aid = lc["audit_id"]
                bid = lc["batch_id"]
                if not aid or not bid:
                    return _mismatch_result(
                        category="LIFECYCLE_MISMATCH",
                        message=f"Completed lifecycle run {sid!r} is missing batch_id or audit_id.",
                        events_checked=events_checked,
                        last_hash=last_hash,
                    )
                if (
                    conn.execute("SELECT 1 FROM audit_runs WHERE audit_id = ?;", (aid,)).fetchone() is None
                    or conn.execute("SELECT 1 FROM ingestion_batches WHERE batch_id = ?;", (bid,)).fetchone() is None
                ):
                    return _mismatch_result(
                        category="LIFECYCLE_MISMATCH",
                        message=f"Completed lifecycle run {sid!r} references missing audit {aid!r} or batch {bid!r}.",
                        events_checked=events_checked,
                        last_hash=last_hash,
                    )
                ev_id = f"evt_lifecycle_{sid}_a{int(lc['attempt_count'])}"
                ev = conn.execute(
                    "SELECT event_type, payload_json FROM audit_events WHERE event_id = ?;",
                    (ev_id,),
                ).fetchone()
                if ev is None or ev["event_type"] != "AUDIT_LIFECYCLE_COMPLETED":
                    return _mismatch_result(
                        category="LIFECYCLE_MISMATCH",
                        message=f"Completed lifecycle run {sid!r} lacks AUDIT_LIFECYCLE_COMPLETED event {ev_id!r}.",
                        events_checked=events_checked,
                        last_hash=last_hash,
                    )
                ev_payload = _parse_strict_json(str(ev["payload_json"]))
                if (
                    ev_payload.get("audit_id") != aid
                    or ev_payload.get("batch_id") != bid
                    or ev_payload.get("terminal_state") != st
                ):
                    return _mismatch_result(
                        category="LIFECYCLE_MISMATCH",
                        message=f"Lifecycle record {sid!r} mismatches committed event {ev_id!r}.",
                        events_checked=events_checked,
                        last_hash=last_hash,
                    )
            else:
                ev_id = f"evt_lifecycle_{sid}_a{int(lc['attempt_count'])}"
                ev = conn.execute(
                    "SELECT 1 FROM audit_events WHERE event_id = ?;",
                    (ev_id,),
                ).fetchone()
                if ev is not None:
                    return _mismatch_result(
                        category="LIFECYCLE_MISMATCH",
                        message=(
                            f"Lifecycle record {sid!r} in state {st!r} conflicts with committed "
                            f"completion event {ev_id!r}."
                        ),
                        events_checked=events_checked,
                        last_hash=last_hash,
                    )

    if _table_exists(conn, "call_trace_lifecycle"):
        ct_rows = conn.execute(
            """
            SELECT call_id, current_stage, batch_id, audit_id
            FROM call_trace_lifecycle
            ORDER BY call_id ASC;
            """
        ).fetchall()
        for ct in ct_rows:
            cid = str(ct["call_id"])
            stage = str(ct["current_stage"])
            aid = ct["audit_id"]
            bid = ct["batch_id"]
            if stage in {"completed", "completed_with_errors"}:
                if not aid or not bid:
                    return _mismatch_result(
                        category="CALL_TRACE_MISMATCH",
                        message=f"Completed call trace {cid!r} is missing batch_id or audit_id.",
                        events_checked=events_checked,
                        last_hash=last_hash,
                    )
                if (
                    conn.execute(
                        "SELECT 1 FROM conversation_audit_results WHERE audit_id = ? AND call_id = ?;",
                        (aid, cid),
                    ).fetchone()
                    is None
                    or conn.execute(
                        "SELECT 1 FROM ingestion_batches WHERE batch_id = ?;",
                        (bid,),
                    ).fetchone()
                    is None
                ):
                    return _mismatch_result(
                        category="CALL_TRACE_MISMATCH",
                        message=(
                            f"Completed call trace {cid!r} references missing audit {aid!r}, "
                            f"conversation result, or batch {bid!r}."
                        ),
                        events_checked=events_checked,
                        last_hash=last_hash,
                    )
            elif stage == "rejected":
                if not bid or (
                    conn.execute(
                        "SELECT 1 FROM ingestion_batches WHERE batch_id = ?;",
                        (bid,),
                    ).fetchone()
                    is None
                ):
                    return _mismatch_result(
                        category="CALL_TRACE_MISMATCH",
                        message=f"Rejected call trace {cid!r} is missing committed ingestion batch {bid!r}.",
                        events_checked=events_checked,
                        last_hash=last_hash,
                    )
            elif aid is not None and (
                conn.execute(
                    "SELECT 1 FROM conversation_audit_results WHERE audit_id = ? AND call_id = ?;",
                    (aid, cid),
                ).fetchone()
                is not None
            ):
                return _mismatch_result(
                    category="CALL_TRACE_MISMATCH",
                    message=(
                        f"Call trace {cid!r} in stage {stage!r} conflicts with committed "
                        f"conversation audit result under audit_id={aid!r}."
                    ),
                    events_checked=events_checked,
                    last_hash=last_hash,
                )

    return None


def verify_audit_chain_conn(
    conn: sqlite3.Connection,
    *,
    chunk_size: int = 500,
    expected_tip_hash: str | None = None,
) -> ChainVerificationResult:
    """Incrementally verify the entire audit_events hash chain without trusting stored flags."""
    if not _table_exists(conn, "audit_events"):
        return ChainVerificationResult(
            valid=False,
            events_checked=0,
            first_failing_seq_id=None,
            failure_category="MISSING_AUDIT_TABLE",
            message="SQLite database is missing the required audit_events table.",
            tip_hash=GENESIS_HASH,
            hash_version=HASH_FORMAT_VERSION,
        )

    cursor = conn.execute(
        """
        SELECT seq_id, event_id, hash_version, event_type, occurred_at_utc,
               batch_id, audit_id, payload_json, prev_hash, event_hash
        FROM audit_events
        ORDER BY seq_id ASC, rowid ASC;
        """
    )

    events_checked = 0
    expected_seq = 1
    expected_prev_hash = GENESIS_HASH
    prev_seen_seq: int | None = None
    last_hash = GENESIS_HASH

    while True:
        rows = cursor.fetchmany(chunk_size)
        if not rows:
            break

        for row in rows:
            events_checked += 1

            raw_seq = row["seq_id"]
            if not isinstance(raw_seq, int) or isinstance(raw_seq, bool):
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=None,
                    failure_category="INVALID_SEQUENCE_TYPE",
                    message=f"Invalid non-integer seq_id value {raw_seq!r} at event #{events_checked}.",
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )
            seq_id = raw_seq

            raw_event_id = row["event_id"]
            raw_hash_version = row["hash_version"]
            raw_event_type = row["event_type"]
            raw_occurred = row["occurred_at_utc"]
            raw_payload = row["payload_json"]
            raw_prev_hash = row["prev_hash"]
            raw_event_hash = row["event_hash"]
            batch_id = row["batch_id"]
            audit_id = row["audit_id"]

            if (
                not _is_valid_utf8_str(raw_event_id)
                or not _is_valid_utf8_str(raw_hash_version)
                or not _is_valid_utf8_str(raw_event_type)
                or not _is_valid_utf8_str(raw_occurred)
                or not _is_valid_utf8_str(raw_payload)
                or not _is_valid_utf8_str(raw_prev_hash)
                or not _is_valid_utf8_str(raw_event_hash)
                or (batch_id is not None and not _is_valid_utf8_str(batch_id))
                or (audit_id is not None and not _is_valid_utf8_str(audit_id))
            ):
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=seq_id if seq_id >= 1 else None,
                    failure_category="CORRUPTED_ROW_DATA",
                    message=f"Row at seq_id={seq_id} contains null, wrong-typed, empty, or invalid UTF-8 field(s).",
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )

            event_id = raw_event_id
            hash_version = raw_hash_version
            event_type = raw_event_type
            occurred_at_raw = raw_occurred
            payload_json = raw_payload
            prev_hash = raw_prev_hash
            event_hash = raw_event_hash

            # 1. Sequence ordering and gap/duplicate checks
            if prev_seen_seq is not None and seq_id == prev_seen_seq:
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=seq_id,
                    failure_category="DUPLICATE_SEQUENCE",
                    message=f"Duplicate sequence number {seq_id} detected.",
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )

            if events_checked == 1 and seq_id != 1:
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=seq_id if seq_id >= 1 else None,
                    failure_category="INVALID_GENESIS",
                    message=(
                        f"First event has seq_id={seq_id}; expected seq_id=1 "
                        "(genesis event may have been deleted or renumbered)."
                    ),
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )

            if seq_id < expected_seq:
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=seq_id if seq_id >= 1 else None,
                    failure_category="REORDERED_SEQUENCE",
                    message=f"Event seq_id={seq_id} is out of order (expected {expected_seq}).",
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )

            if seq_id > expected_seq:
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=expected_seq,
                    failure_category="MISSING_SEQUENCE",
                    message=(
                        f"Missing sequence number {expected_seq} before seq_id={seq_id} "
                        "(event deletion or gap detected)."
                    ),
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )

            # 2. Hash format and chain linkage checks
            if not _SHA256_HEX_RE.fullmatch(prev_hash):
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=seq_id,
                    failure_category="INVALID_HASH_FORMAT",
                    message=f"Malformed prev_hash format at seq_id={seq_id}.",
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )

            if prev_hash != expected_prev_hash:
                category = "INVALID_GENESIS" if seq_id == 1 else "BROKEN_CHAIN_LINK"
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=seq_id,
                    failure_category=category,
                    message=(
                        f"Chain link mismatch at seq_id={seq_id}: expected prev_hash="
                        f"{expected_prev_hash[:12]}..., found {prev_hash[:12]}...."
                    ),
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )

            # 3. Hash format version check
            if hash_version != HASH_FORMAT_VERSION:
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=seq_id,
                    failure_category="UNSUPPORTED_HASH_VERSION",
                    message=f"Unsupported hash_version {hash_version!r} at seq_id={seq_id}.",
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )

            # 4. Timestamp canonicalization check
            try:
                dt = datetime.fromisoformat(occurred_at_raw)
                if dt.tzinfo is None or dt.utcoffset() is None:
                    raise ValueError("naive timestamp")
                canonical_ts = dt.astimezone(timezone.utc).isoformat()
                if canonical_ts != occurred_at_raw:
                    raise ValueError("non-canonical UTC timestamp representation")
            except ValueError as exc:
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=seq_id,
                    failure_category="INVALID_TIMESTAMP",
                    message=f"Invalid occurred_at_utc at seq_id={seq_id}: {exc}",
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )

            # 5. Canonical JSON payload check
            try:
                parsed_payload = _parse_strict_json(payload_json)
                if not isinstance(parsed_payload, dict):
                    raise ValueError("payload must be a JSON object")
                if canonicalize_json(parsed_payload) != payload_json:
                    raise ValueError("payload_json is not in canonical serialized form")
            except Exception as exc:
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=seq_id,
                    failure_category="CORRUPTED_PAYLOAD",
                    message=f"Invalid or non-canonical payload at seq_id={seq_id}: {exc}",
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )

            # 6. Independent SHA-256 format + recomputation
            if not _SHA256_HEX_RE.fullmatch(event_hash):
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=seq_id,
                    failure_category="INVALID_HASH_FORMAT",
                    message=f"Malformed event_hash format at seq_id={seq_id}.",
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )

            recomputed = compute_event_hash(
                seq_id=seq_id,
                event_id=event_id,
                event_type=event_type,
                occurred_at_utc=occurred_at_raw,
                batch_id=batch_id,
                audit_id=audit_id,
                payload=parsed_payload,
                prev_hash=prev_hash,
                hash_version=hash_version,
            )
            if event_hash != recomputed:
                return ChainVerificationResult(
                    valid=False,
                    events_checked=events_checked,
                    first_failing_seq_id=seq_id,
                    failure_category="HASH_MISMATCH",
                    message=(
                        f"Hash mismatch at seq_id={seq_id} (event_id={event_id}): "
                        "stored event_hash does not match recomputed SHA-256."
                    ),
                    tip_hash=last_hash,
                    hash_version=HASH_FORMAT_VERSION,
                )

            prev_seen_seq = seq_id
            expected_seq = seq_id + 1
            expected_prev_hash = event_hash
            last_hash = event_hash

    if expected_tip_hash is not None and last_hash != expected_tip_hash:
        return ChainVerificationResult(
            valid=False,
            events_checked=events_checked,
            first_failing_seq_id=None,
            failure_category="ANCHOR_MISMATCH",
            message=(
                f"Chain tip hash {last_hash} does not match expected anchor {expected_tip_hash}."
            ),
            tip_hash=last_hash,
            hash_version=HASH_FORMAT_VERSION,
        )

    cross_failure = _check_cross_table_completeness(
        conn,
        chunk_size=chunk_size,
        events_checked=events_checked,
        last_hash=last_hash,
    )
    if cross_failure is not None:
        return cross_failure

    subsystems = ["audit_events"]
    if _table_exists(conn, "ingestion_batches"):
        subsystems.extend(
            [
                "ingestion_batches",
                "audit_runs",
                "conversation_audit_results",
                "findings",
                "evidence_references",
            ]
        )
    if _table_exists(conn, "stream_checkpoints"):
        subsystems.append("stream_checkpoints")
    if _table_exists(conn, "audit_lifecycle_runs"):
        subsystems.append("audit_lifecycle_runs")
    if _table_exists(conn, "call_trace_lifecycle"):
        subsystems.append("call_trace_lifecycle")
    if _table_exists(conn, "ingress_queue"):
        subsystems.append("ingress_queue")

    msg = (
        "Audit event chain is empty (valid genesis state)."
        if events_checked == 0
        else f"Verified {events_checked} audit event(s); hash chain and cross-table commitments intact."
    )
    return ChainVerificationResult(
        valid=True,
        events_checked=events_checked,
        first_failing_seq_id=None,
        failure_category=None,
        message=msg,
        tip_hash=last_hash,
        hash_version=HASH_FORMAT_VERSION,
        verified_subsystems=subsystems,
    )


def verify_audit_chain(
    db_path: Path,
    *,
    chunk_size: int = 500,
    expected_tip_hash: str | None = None,
) -> ChainVerificationResult:
    """Open read-only SQLite connection and independently verify the audit event hash chain."""
    conn = open_connection(db_path, read_only=True)
    try:
        return verify_audit_chain_conn(
            conn,
            chunk_size=chunk_size,
            expected_tip_hash=expected_tip_hash,
        )
    except sqlite3.Error as exc:
        raise StorageError(f"Failed to verify audit hash chain in {db_path}: {exc}") from exc
    finally:
        conn.close()
