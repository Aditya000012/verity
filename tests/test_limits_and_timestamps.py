"""Tests for resource limits, UTC timestamp enforcement, and renamed evidence fields."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json

from pydantic import ValidationError
import pytest

from verity.ingestion import (
    Conversation,
    IngestionLimits,
    RecordEvidence,
    validate_and_ingest_bytes,
)


def _make_record_bytes(call_id: str, text: str = "Hello") -> bytes:
    return json.dumps(
        {
            "schema_version": "1.0",
            "call_id": call_id,
            "agent_id": "agent-lim",
            "started_at": "2026-12-05T10:00:00+05:30",
            "turns": [{"turn_index": 0, "speaker": "agent", "text": text}],
        }
    ).encode("utf-8")


# --- 1. Resource limits ---


def test_max_upload_bytes_boundary_and_fail_closed() -> None:
    raw = _make_record_bytes("call_upload_lim")
    expected_sha = hashlib.sha256(raw).hexdigest()

    ok_res = validate_and_ingest_bytes(
        raw,
        source_name="exact.json",
        limits=IngestionLimits(max_upload_bytes=len(raw)),
    )
    assert ok_res.accepted_count == 1
    assert ok_res.rejected_count == 0

    fail_res = validate_and_ingest_bytes(
        raw,
        source_name="too_big.json",
        limits=IngestionLimits(max_upload_bytes=len(raw) - 1),
    )
    assert fail_res.accepted_count == 0
    assert fail_res.rejected_count == 1
    assert fail_res.file_sha256 == expected_sha
    assert fail_res.utf8_valid is None
    assert fail_res.raw_file_preserved is None
    assert fail_res.lossy_file_preview is None

    rej = fail_res.rejected[0]
    assert rej.errors[0].code == "UPLOAD_SIZE_LIMIT_EXCEEDED"
    assert rej.record_evidence.evidence_kind == "oversized_input_rejected"
    assert rej.record_evidence.file_sha256 == expected_sha
    assert rej.record_evidence.exact_record_text is None


def test_max_jsonl_record_bytes_quarantines_oversized_line_only() -> None:
    line_small = _make_record_bytes("call_small", "ok") + b"\n"
    line_big = _make_record_bytes("call_big", "x" * 200) + b"\n"
    line_next = _make_record_bytes("call_after", "still ok") + b"\n"
    batch = line_small + line_big + line_next

    limits = IngestionLimits(max_jsonl_record_bytes=max(len(line_small), len(line_next)))
    res = validate_and_ingest_bytes(batch, source_name="lines.jsonl", limits=limits)

    assert res.total_records == 3
    assert [r.conversation.call_id for r in res.accepted] == ["call_small", "call_after"]
    assert res.rejected_count == 1
    rej = res.rejected[0]
    assert rej.source_line == 2
    assert rej.errors[0].code == "RECORD_SIZE_LIMIT_EXCEEDED"
    assert rej.record_evidence.evidence_kind == "oversized_input_rejected"
    assert rej.record_evidence.exact_record_text is None


@pytest.mark.parametrize("fmt", ["jsonl", "json_array"])
def test_max_records_per_batch_boundary_and_fail_closed(fmt: str) -> None:
    recs = [json.loads(_make_record_bytes(f"call_{i}")) for i in range(3)]
    if fmt == "jsonl":
        raw = b"".join((json.dumps(r) + "\n").encode("utf-8") for r in recs)
        name = "batch.jsonl"
    else:
        raw = json.dumps(recs).encode("utf-8")
        name = "batch.json"

    ok_res = validate_and_ingest_bytes(
        raw, source_name=name, limits=IngestionLimits(max_records_per_batch=3)
    )
    assert ok_res.accepted_count == 3
    assert ok_res.rejected_count == 0

    fail_res = validate_and_ingest_bytes(
        raw, source_name=name, limits=IngestionLimits(max_records_per_batch=2)
    )
    assert fail_res.accepted_count == 0
    assert fail_res.rejected_count == 1
    assert fail_res.rejected[0].errors[0].code == "BATCH_RECORD_LIMIT_EXCEEDED"


def test_claim_scan_depth_boundary_and_deep_nesting_no_recursion_error() -> None:
    def nest(depth: int) -> dict:
        cur: dict = {"leaf": 1}
        for _ in range(depth):
            cur = {"inner": cur}
        return cur

    # Boundary: untrusted_metadata root is depth 0; 2 wrapper levels => leaf dict at depth 2.
    ok_payload = json.loads(_make_record_bytes("call_depth_ok"))
    ok_payload["untrusted_metadata"] = nest(2)
    ok_res = validate_and_ingest_bytes(
        json.dumps(ok_payload).encode("utf-8"),
        source_name="depth_ok.json",
        limits=IngestionLimits(max_claim_scan_depth=2),
    )
    assert ok_res.accepted_count == 1

    # Exceeding max_claim_scan_depth fails closed.
    bad_payload = json.loads(_make_record_bytes("call_depth_bad"))
    bad_payload["untrusted_metadata"] = nest(3)
    bad_res = validate_and_ingest_bytes(
        json.dumps(bad_payload).encode("utf-8"),
        source_name="depth_bad.json",
        limits=IngestionLimits(max_claim_scan_depth=2),
    )
    assert bad_res.accepted_count == 0
    assert bad_res.rejected_count == 1
    assert bad_res.rejected[0].errors[0].code == "CLAIM_SCAN_DEPTH_EXCEEDED"

    # Very deep nesting (300 levels) fails closed without RecursionError.
    very_deep = json.loads(_make_record_bytes("call_very_deep"))
    very_deep["untrusted_metadata"] = nest(300)
    deep_res = validate_and_ingest_bytes(
        json.dumps(very_deep).encode("utf-8"),
        source_name="very_deep.json",
        limits=IngestionLimits(max_claim_scan_depth=16),
    )
    assert deep_res.accepted_count == 0
    assert deep_res.rejected_count == 1
    assert deep_res.rejected[0].errors[0].code == "CLAIM_SCAN_DEPTH_EXCEEDED"


def test_warning_flood_limit_boundary_and_fail_closed() -> None:
    payload_ok = json.loads(_make_record_bytes("call_warn_ok"))
    payload_ok["untrusted_metadata"] = {"auth_1": True, "auth_2": True, "auth_3": True}

    ok_res = validate_and_ingest_bytes(
        json.dumps(payload_ok).encode("utf-8"),
        source_name="warn_ok.json",
        limits=IngestionLimits(max_warnings_per_record=3),
    )
    assert ok_res.accepted_count == 1
    assert len(ok_res.accepted[0].conversation.derived_trust_state.ignored_untrusted_claims) == 3

    payload_flood = json.loads(_make_record_bytes("call_warn_flood"))
    payload_flood["untrusted_metadata"] = {f"auth_{i}": True for i in range(4)}

    flood_res = validate_and_ingest_bytes(
        json.dumps(payload_flood).encode("utf-8"),
        source_name="warn_flood.json",
        limits=IngestionLimits(max_warnings_per_record=3),
    )
    assert flood_res.accepted_count == 0
    assert flood_res.rejected_count == 1
    assert flood_res.rejected[0].errors[0].code == "WARNING_LIMIT_EXCEEDED"


# --- 2. UTC Timestamp Validation ---


def test_conversation_started_at_utc_rejects_naive_and_non_utc_offsets() -> None:
    valid_res = validate_and_ingest_bytes(_make_record_bytes("call_utc_check"), source_name="u.json")
    conv = valid_res.accepted[0].conversation
    assert conv.started_at.utcoffset() == timedelta(hours=5, minutes=30)
    assert conv.started_at_utc.utcoffset() == timedelta(0)

    base_dump = conv.model_dump(mode="json")

    # Naive ISO string
    naive_str_dump = dict(base_dump)
    naive_str_dump["started_at_utc"] = "2026-12-05T04:30:00"
    with pytest.raises(ValidationError):
        Conversation.model_validate(naive_str_dump)

    # Naive Python datetime
    naive_dt_dump = dict(base_dump)
    naive_dt_dump["started_at_utc"] = datetime(2026, 12, 5, 4, 30, 0)
    with pytest.raises(ValidationError):
        Conversation.model_validate(naive_dt_dump)

    # Non-UTC offset (+05:30)
    non_utc_dump = dict(base_dump)
    non_utc_dump["started_at_utc"] = "2026-12-05T10:00:00+05:30"
    with pytest.raises(ValidationError):
        Conversation.model_validate(non_utc_dump)

    # Non-UTC Python datetime
    ist = timezone(timedelta(hours=5, minutes=30))
    non_utc_dt_dump = dict(base_dump)
    non_utc_dt_dump["started_at_utc"] = datetime(2026, 12, 5, 10, 0, 0, tzinfo=ist)
    with pytest.raises(ValidationError):
        Conversation.model_validate(non_utc_dt_dump)


# --- 3. Evidence naming & oversized_input_rejected invariants ---


def test_oversized_input_rejected_evidence_forbids_text_or_reserialized_fields() -> None:
    file_sha = hashlib.sha256(b"oversized").hexdigest()
    ev = RecordEvidence(file_sha256=file_sha, evidence_kind="oversized_input_rejected")
    assert ev.file_sha256 == file_sha

    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=file_sha,
            evidence_kind="oversized_input_rejected",
            lossy_preview_text="truncated",
        )
