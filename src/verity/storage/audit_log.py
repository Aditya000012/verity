"""Append-only canonical SHA-256 hash-chained audit event log."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import sqlite3
from typing import Any

import orjson

from verity.storage.database import open_connection, write_transaction
from verity.storage.models import AuditEventRecord, StorageConflictError, StorageError

HASH_FORMAT_VERSION = "verity-hash-v1"
GENESIS_HASH = "0" * 64


def _inspect_json_scalars(value: Any) -> bool:
    """Reject non-finite floats iteratively and return True if any fallback-needed scalar exists."""
    needs_fallback = False
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        t = type(node)
        if t is float:
            if not math.isfinite(node):
                raise ValueError(f"Non-finite float value is forbidden in canonical JSON: {node!r}")
            needs_fallback = True
        elif t is dict:
            for k in node.keys():
                if type(k) is not str:
                    needs_fallback = True
            stack.extend(node.values())
        elif t is list or t is tuple:
            stack.extend(node)
        elif t not in (str, int, bool, type(None)):
            # Preserve exact stdlib json.dumps behavior for IntEnum/StrEnum/subclasses/unknown types
            if isinstance(node, float) and not math.isfinite(node):
                raise ValueError(f"Non-finite float value is forbidden in canonical JSON: {node!r}")
            needs_fallback = True
    return needs_fallback


def canonicalize_json(value: Any) -> str:
    """Serialize JSON deterministically: UTF-8, sorted keys, explicit separators, no NaN.

    Uses Rust-backed ``orjson`` when no floats are present (byte-identical to ``json.dumps``
    on all JSON strings/ints/bools/nulls/containers), and falls back to ``json.dumps`` if
    any finite float or large >64-bit integer is present so ``verity-hash-v1`` formatting is
    100% preserved across historical records.
    """
    has_float = _inspect_json_scalars(value)
    if not has_float:
        try:
            return orjson.dumps(value, option=orjson.OPT_SORT_KEYS).decode("utf-8")
        except TypeError:
            pass
    serialized = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    try:
        serialized.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Canonical JSON contains invalid Unicode surrogates: {exc}") from exc
    return serialized


def canonicalize_utc_timestamp(value: datetime | str) -> str:
    """Normalize a timezone-aware datetime or ISO string to canonical UTC ISO-8601."""
    if isinstance(value, str):
        dt = datetime.fromisoformat(value)
    else:
        dt = value
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("Audit event timestamp must be timezone-aware.")
    return dt.astimezone(timezone.utc).isoformat()


def sha256_canonical(value: Any) -> str:
    """Compute SHA-256 hex digest over canonical UTF-8 JSON representation."""
    return hashlib.sha256(canonicalize_json(value).encode("utf-8")).hexdigest()


def canonical_evidence_ref_dict(
    *,
    source_type: str,
    turn_index: int | None,
    event_id: str | None,
    field_path: str | None,
    excerpt: str | None,
) -> dict[str, Any]:
    """Return canonical representation of a single EvidenceReference."""
    return {
        "source_type": source_type,
        "turn_index": turn_index,
        "event_id": event_id,
        "field_path": field_path,
        "excerpt": excerpt,
    }


def canonical_finding_dict(
    *,
    finding_id: str,
    call_id: str,
    policy_pack_id: str,
    policy_pack_version: str,
    rule_id: str,
    rule_version: str,
    category: str,
    severity: str,
    status: str,
    title: str,
    explanation: str,
    evidence_references: list[dict[str, Any]],
    turn_indices: list[int],
    event_ids: list[str],
    excerpts: list[str],
    evaluated_at_utc: datetime | str,
    evaluation_metadata: dict[str, Any],
) -> dict[str, Any]:
    """Return canonical finding representation shared by persistence and verification."""
    return {
        "finding_id": finding_id,
        "call_id": call_id,
        "policy_pack_id": policy_pack_id,
        "policy_pack_version": policy_pack_version,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "category": category,
        "severity": severity,
        "status": status,
        "title": title,
        "explanation": explanation,
        "evidence_references": evidence_references,
        "turn_indices": turn_indices,
        "event_ids": event_ids,
        "excerpts": excerpts,
        "evaluated_at_utc": canonicalize_utc_timestamp(evaluated_at_utc),
        "evaluation_metadata": evaluation_metadata,
    }


def compute_finding_digest(finding_dict: dict[str, Any]) -> str:
    """Compute SHA-256 commitment for one canonical finding dict."""
    return sha256_canonical(finding_dict)


def canonical_conversation_result_dict(
    *,
    call_id: str,
    domain: str,
    jurisdiction: str,
    status: str,
    evaluated_packs: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    evaluation_errors: list[dict[str, Any]],
) -> dict[str, Any]:
    """Return canonical ConversationAuditResult representation."""
    return {
        "call_id": call_id,
        "domain": domain,
        "jurisdiction": jurisdiction,
        "status": status,
        "evaluated_packs": evaluated_packs,
        "findings": findings,
        "evaluation_errors": evaluation_errors,
    }


def compute_batch_digest(
    *,
    batch_id: str,
    source_name: str,
    source_format: str,
    file_sha256: str,
    utf8_valid: bool | None,
    ingested_at_utc: datetime | str,
    total_records: int,
    accepted_count: int,
    rejected_count: int,
    rejected_records: list[dict[str, Any]],
) -> str:
    """Compute canonical SHA-256 commitment for an ingestion batch."""
    return sha256_canonical(
        {
            "batch_id": batch_id,
            "source_name": source_name,
            "source_format": source_format,
            "file_sha256": file_sha256,
            "utf8_valid": utf8_valid,
            "ingested_at_utc": canonicalize_utc_timestamp(ingested_at_utc),
            "total_records": total_records,
            "accepted_count": accepted_count,
            "rejected_count": rejected_count,
            "rejected_records": rejected_records,
        }
    )


def compute_audit_digest(
    *,
    audit_id: str,
    batch_id: str | None,
    evaluated_at_utc: datetime | str,
    policy_packs_used: list[dict[str, Any]],
    total_conversations: int,
    clean_count: int,
    violating_count: int,
    error_count: int,
    total_findings: int,
    total_evaluation_errors: int,
    overall_status: str,
    conversations: list[dict[str, Any]],
) -> str:
    """Compute canonical SHA-256 commitment for a complete audit run and all nested results."""
    return sha256_canonical(
        {
            "audit_id": audit_id,
            "batch_id": batch_id,
            "evaluated_at_utc": canonicalize_utc_timestamp(evaluated_at_utc),
            "policy_packs_used": policy_packs_used,
            "total_conversations": total_conversations,
            "clean_count": clean_count,
            "violating_count": violating_count,
            "error_count": error_count,
            "total_findings": total_findings,
            "total_evaluation_errors": total_evaluation_errors,
            "overall_status": overall_status,
            "conversations": conversations,
        }
    )


def compute_event_hash(
    *,
    seq_id: int,
    event_id: str,
    event_type: str,
    occurred_at_utc: str,
    batch_id: str | None,
    audit_id: str | None,
    payload: dict[str, Any],
    prev_hash: str,
    hash_version: str = HASH_FORMAT_VERSION,
) -> str:
    """Compute SHA-256 over the canonical JSON preimage binding sequence, payload, and chain link."""
    preimage_obj = {
        "hash_version": hash_version,
        "seq_id": seq_id,
        "event_id": event_id,
        "event_type": event_type,
        "occurred_at_utc": occurred_at_utc,
        "batch_id": batch_id,
        "audit_id": audit_id,
        "payload": payload,
        "prev_hash": prev_hash,
    }
    encoded = canonicalize_json(preimage_obj).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _row_to_event_record(row: sqlite3.Row) -> AuditEventRecord:
    return AuditEventRecord(
        seq_id=int(row["seq_id"]),
        event_id=str(row["event_id"]),
        hash_version=str(row["hash_version"]),
        event_type=str(row["event_type"]),
        occurred_at_utc=datetime.fromisoformat(str(row["occurred_at_utc"])),
        batch_id=row["batch_id"],
        audit_id=row["audit_id"],
        payload=json.loads(str(row["payload_json"])),
        prev_hash=str(row["prev_hash"]),
        event_hash=str(row["event_hash"]),
    )


def append_audit_event_in_tx(
    conn: sqlite3.Connection,
    *,
    event_id: str,
    event_type: str,
    payload: dict[str, Any],
    occurred_at_utc: datetime | None = None,
    batch_id: str | None = None,
    audit_id: str | None = None,
) -> tuple[AuditEventRecord, bool]:
    """Append one hash-chained event inside an active BEGIN IMMEDIATE transaction.

    Returns ``(record, created)`` where ``created`` is ``False`` on an identical
    idempotent replay of ``event_id``. Raises ``StorageConflictError`` if ``event_id``
    already exists with different content.
    """
    occurred_str = canonicalize_utc_timestamp(occurred_at_utc or datetime.now(timezone.utc))
    payload_canonical = canonicalize_json(payload)

    existing = conn.execute(
        """
        SELECT seq_id, event_id, hash_version, event_type, occurred_at_utc,
               batch_id, audit_id, payload_json, prev_hash, event_hash
        FROM audit_events
        WHERE event_id = ?;
        """,
        (event_id,),
    ).fetchone()
    if existing is not None:
        same_content = (
            str(existing["event_type"]) == event_type
            and str(existing["occurred_at_utc"]) == occurred_str
            and existing["batch_id"] == batch_id
            and existing["audit_id"] == audit_id
            and str(existing["payload_json"]) == payload_canonical
        )
        if not same_content:
            raise StorageConflictError(
                f"Conflicting duplicate audit event_id {event_id!r}."
            )
        return _row_to_event_record(existing), False

    tip = conn.execute(
        "SELECT seq_id, event_hash FROM audit_events ORDER BY seq_id DESC LIMIT 1;"
    ).fetchone()
    if tip is None:
        next_seq = 1
        prev_hash = GENESIS_HASH
    else:
        next_seq = int(tip["seq_id"]) + 1
        prev_hash = str(tip["event_hash"])

    event_hash = compute_event_hash(
        seq_id=next_seq,
        event_id=event_id,
        event_type=event_type,
        occurred_at_utc=occurred_str,
        batch_id=batch_id,
        audit_id=audit_id,
        payload=json.loads(payload_canonical),
        prev_hash=prev_hash,
        hash_version=HASH_FORMAT_VERSION,
    )

    conn.execute(
        """
        INSERT INTO audit_events (
            seq_id, event_id, hash_version, event_type, occurred_at_utc,
            batch_id, audit_id, payload_json, prev_hash, event_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            next_seq,
            event_id,
            HASH_FORMAT_VERSION,
            event_type,
            occurred_str,
            batch_id,
            audit_id,
            payload_canonical,
            prev_hash,
            event_hash,
        ),
    )

    record = AuditEventRecord(
        seq_id=next_seq,
        event_id=event_id,
        hash_version=HASH_FORMAT_VERSION,
        event_type=event_type,
        occurred_at_utc=datetime.fromisoformat(occurred_str),
        batch_id=batch_id,
        audit_id=audit_id,
        payload=json.loads(payload_canonical),
        prev_hash=prev_hash,
        event_hash=event_hash,
    )
    return record, True


def append_audit_event(
    db_path: Path,
    *,
    event_id: str,
    event_type: str,
    payload: dict[str, Any],
    occurred_at_utc: datetime | None = None,
    batch_id: str | None = None,
    audit_id: str | None = None,
) -> tuple[AuditEventRecord, bool]:
    """Append a canonical hash-chained audit event in a standalone write transaction."""
    with write_transaction(db_path) as conn:
        return append_audit_event_in_tx(
            conn,
            event_id=event_id,
            event_type=event_type,
            payload=payload,
            occurred_at_utc=occurred_at_utc,
            batch_id=batch_id,
            audit_id=audit_id,
        )


def list_audit_events(
    db_path: Path,
    *,
    limit: int = 100,
    offset: int = 0,
) -> list[AuditEventRecord]:
    """Read paginated audit events ordered by seq_id."""
    conn = open_connection(db_path, read_only=True)
    try:
        rows = conn.execute(
            """
            SELECT seq_id, event_id, hash_version, event_type, occurred_at_utc,
                   batch_id, audit_id, payload_json, prev_hash, event_hash
            FROM audit_events
            ORDER BY seq_id ASC
            LIMIT ? OFFSET ?;
            """,
            (int(limit), int(offset)),
        ).fetchall()
        return [_row_to_event_record(r) for r in rows]
    except sqlite3.Error as exc:
        raise StorageError(f"Failed to read audit events from {db_path}: {exc}") from exc
    finally:
        conn.close()
