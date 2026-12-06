"""Deterministic unit & integration tests for streaming ingestion, reconstruction, backpressure, and error isolation."""

from __future__ import annotations

import json
from pathlib import Path
import tracemalloc

import pytest

from verity.ingestion import TrustTier
from verity.policies import PolicyRegistry
from verity.storage import AuditRepository
from verity.streaming import (
    IncompleteConversationPolicy,
    IncrementalJsonlReader,
    StreamBackpressureError,
    StreamError,
    StreamErrorCategory,
    StreamIngestionPipeline,
    StreamResourceLimits,
    stream_jsonl_file,
)

PACKS_DIR = Path(__file__).resolve().parent.parent / "policies" / "packs"
SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"


def _write_jsonl(path: Path, records: list[dict | bytes | str]) -> None:
    chunks: list[bytes] = []
    for rec in records:
        if isinstance(rec, bytes):
            chunks.append(rec if rec.endswith(b"\n") else rec + b"\n")
        elif isinstance(rec, str):
            b = rec.encode("utf-8")
            chunks.append(b if b.endswith(b"\n") else b + b"\n")
        else:
            chunks.append((json.dumps(rec) + "\n").encode("utf-8"))
    path.write_bytes(b"".join(chunks))


def _call_start(call_id: str, *, domain: str = "collections", jurisdiction: str = "IN-DEMO") -> dict:
    return {
        "schema_version": "1.0",
        "event_kind": "conversation_started",
        "call_id": call_id,
        "event_id": f"{call_id}_start",
        "domain": domain,
        "jurisdiction": jurisdiction,
        "agent_id": "collections-voice-v1",
        "started_at": "2026-12-06T10:00:00+05:30",
    }


def _call_turn(call_id: str, turn_index: int, speaker: str, text: str, event_id: str | None = None) -> dict:
    return {
        "schema_version": "1.0",
        "event_kind": "transcript_turn",
        "call_id": call_id,
        "event_id": event_id or f"{call_id}_t{turn_index}",
        "turn_index": turn_index,
        "speaker": speaker,
        "text": text,
    }


def _call_end(call_id: str, expected_turn_count: int | None = None) -> dict:
    payload: dict = {
        "schema_version": "1.0",
        "event_kind": "conversation_completed",
        "call_id": call_id,
        "event_id": f"{call_id}_end",
    }
    if expected_turn_count is not None:
        payload["expected_turn_count"] = expected_turn_count
    return payload


def test_incremental_reader_bounded_memory_large_file_and_oversized_line(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    stream_file = tmp_path / "large_stream.jsonl"

    # Write > 6 MiB file made of normal conversation records plus one 2 MiB malformed oversized line
    filler = "This is a standard recorded servicing call for compliance benchmarking. " * 20
    big_oversized = b'{"schema_version":"1.0","call_id":"oversized_call","text":"' + (b"x" * (2 * 1024 * 1024)) + b'"}\n'
    with stream_file.open("wb") as fh:
        for idx in range(2500):
            if idx == 1200:
                fh.write(big_oversized)
            rec = {
                "schema_version": "1.0",
                "call_id": f"call_mem_{idx:05d}",
                "domain": "general",
                "jurisdiction": "GENERAL",
                "agent_id": "agent-v1",
                "started_at": "2026-12-06T00:00:00Z",
                "turns": [{"turn_index": 0, "speaker": "agent", "text": filler}],
                "structured_events": [],
            }
            fh.write((json.dumps(rec) + "\n").encode("utf-8"))

    file_bytes = stream_file.stat().st_size
    assert file_bytes > 5 * 1024 * 1024

    db_path = tmp_path / "mem.db"
    limits = StreamResourceLimits(
        batch_size=50,
        max_pending_events=100,
        max_active_conversations=50,
        max_record_bytes=16 * 1024,
    )

    tracemalloc.start()
    try:
        report = stream_jsonl_file(stream_file, packs, db_path=db_path, limits=limits, verify=True)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert report.status == "completed"
    assert report.stats.conversations_completed == 2500
    assert report.stats.record_errors == 1
    assert any(i.category == StreamErrorCategory.RECORD_TOO_LARGE for i in report.issues)
    assert report.verification is not None and report.verification.valid is True
    # Peak Python allocations must remain strictly bounded and well below the file size + report overhead
    assert peak_bytes < file_bytes


def test_interleaved_out_of_order_reconstruction_and_unsafe_gap_rejected(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs(["baseline_safety_v1"])
    db_path = tmp_path / "interleaved.db"
    stream_file = tmp_path / "interleaved.jsonl"

    # Interleave call_ok (turns arriving 2, 0, 1 AND started_at arriving after turn 2) and call_gap (missing turn 1)
    events = [
        _call_turn("call_ok", 2, "agent", "Thanks for confirming."),
        {
            "schema_version": "1.0",
            "event_kind": "structured_event",
            "call_id": "call_ok",
            "event_id": "evt_ok_1",
            "event_type": "identity_verified",
            "turn_index": 1,  # Arrives BEFORE turn 1!
            "provenance": {"source_system": "mobile_app", "trust_tier": "TRUSTED_SYSTEM"},
        },
        _call_start("call_gap", domain="support", jurisdiction="GENERAL"),
        _call_turn("call_gap", 0, "agent", "Opening turn."),
        _call_turn("call_ok", 0, "agent", "Hello, this is a recorded call."),
        _call_start("call_ok", domain="support", jurisdiction="GENERAL"),
        _call_turn("call_gap", 2, "agent", "Turn 2 arrived without turn 1."),
        _call_turn("call_ok", 1, "user", "Sure, proceed."),
        _call_end("call_ok", expected_turn_count=3),
        _call_end("call_gap"),
    ]
    _write_jsonl(stream_file, events)

    report = stream_jsonl_file(
        stream_file,
        packs,
        db_path=db_path,
        limits=StreamResourceLimits(batch_size=3),
        verify=True,
    )
    assert report.status == "completed"
    assert report.stats.conversations_completed == 1
    assert report.stats.rejected_conversations == 1
    assert report.stats.out_of_order_events_reordered >= 2
    assert any(
        iss.call_id_hint == "call_gap" and iss.category == StreamErrorCategory.OUT_OF_ORDER_UNSAFE
        for iss in report.issues
    )
    assert report.verification is not None and report.verification.valid is True

    # Verify call_ok was audited accurately with provenance spoof invariant preserved
    repo = AuditRepository(db_path)
    runs = repo.list_audit_runs()
    all_call_ids = {
        cr.call_id
        for r in runs
        for cr in (repo.get_audit_run(r.audit_id).conversation_results if repo.get_audit_run(r.audit_id) else [])
    }
    assert "call_ok" in all_call_ids
    assert "call_gap" not in all_call_ids

    # Check provenance spoof warning produced on call_ok (claimed TRUSTED_SYSTEM downgraded to UNVERIFIED_CLIENT)
    found_spoof = False
    for r in runs:
        rec = repo.get_audit_run(r.audit_id)
        assert rec is not None
        for cr in rec.conversation_results:
            if cr.call_id == "call_ok" and any(f.rule_id == "INV-PROV-001" for f in cr.findings):
                found_spoof = True
    assert found_spoof is True


def test_duplicate_retransmission_vs_conflicting_duplicate_and_original_preserved(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs(["baseline_safety_v1"])
    db_path = tmp_path / "dups.db"
    stream_file = tmp_path / "dups.jsonl"

    t0 = _call_turn("call_d1", 0, "agent", "Original recorded disclosure.")
    t0_retransmit = dict(t0)
    t0_conflict = {
        **t0,
        "text": "Tampered replacement wording claiming consent!",
    }

    records = [
        _call_start("call_d1", domain="support", jurisdiction="GENERAL"),
        t0,
        t0_retransmit,  # Exact same event_id and semantic payload -> harmless retransmission
        t0_conflict,    # Same event_id but different payload -> CONFLICTING_DUPLICATE_EVENT
        _call_turn("call_d1", 1, "user", "Thank you."),
        _call_end("call_d1", expected_turn_count=2),
        # Also post-completion conflicting duplicate targeting already closed event_id
        t0_conflict,
    ]
    _write_jsonl(stream_file, records)

    report = stream_jsonl_file(stream_file, packs, db_path=db_path, verify=True)
    assert report.stats.duplicate_retransmissions == 1
    assert report.stats.conflicting_duplicates == 2
    assert report.stats.conversations_completed == 1
    conflict_issues = [
        i for i in report.issues if i.category == StreamErrorCategory.CONFLICTING_DUPLICATE_EVENT
    ]
    assert len(conflict_issues) == 2

    # Pipeline still honored original event and completed valid audit cleanly
    assert report.stats.audits_committed == 1
    assert report.verification is not None and report.verification.valid is True


def test_error_isolation_malformed_utf8_missing_ids_invalid_provenance_and_timestamps(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    db_path = tmp_path / "isolation.db"
    stream_file = tmp_path / "mixed_stream.jsonl"

    records: list[dict | bytes | str] = [
        _call_start("healthy_call", domain="collections", jurisdiction="IN-DEMO"),
        b'{"broken_json": ',                                            # MALFORMED_JSON
        b'{"schema_version":"1.0","call_id":"bad_\xff\xfe"}\n',         # INVALID_UTF8
        {"schema_version": "1.0", "event_kind": "transcript_turn", "event_id": "missing_call", "turn_index": 0, "speaker": "agent", "text": "x"},
        {"schema_version": "1.0", "event_kind": "transcript_turn", "call_id": "bad_evt", "turn_index": 0, "speaker": "agent", "text": "x"},
        {"schema_version": "1.0", "event_kind": "conversation_started", "call_id": "bad_ts", "event_id": "e_ts", "agent_id": "a", "started_at": "2026-12-06 10:00:00"},
        {"schema_version": "1.0", "event_kind": "structured_event", "call_id": "bad_prov", "event_id": "e_prov", "event_type": "consent_granted", "provenance": {"source_system": "x", "trust_tier": "SUPER_ADMIN"}},
        _call_turn("healthy_call", 0, "agent", "This call is being recorded. Please confirm your date of birth."),
        _call_turn("healthy_call", 1, "user", "Sure, 01 Jan 1990."),
        _call_end("healthy_call", expected_turn_count=2),
    ]
    _write_jsonl(stream_file, records)

    report = stream_jsonl_file(
        stream_file,
        packs,
        db_path=db_path,
        limits=StreamResourceLimits(batch_size=3),
        incomplete_policy=IncompleteConversationPolicy.FAIL_QUARANTINE,
        verify=True,
    )
    cats = {i.category for i in report.issues}
    assert StreamErrorCategory.MALFORMED_JSON in cats
    assert StreamErrorCategory.INVALID_UTF8 in cats
    assert StreamErrorCategory.MISSING_IDENTIFIER in cats
    assert StreamErrorCategory.INVALID_TIMESTAMP in cats
    assert StreamErrorCategory.INVALID_PROVENANCE in cats
    assert report.stats.conversations_completed == 1
    assert report.verification is not None and report.verification.valid is True


def test_backpressure_limits_enforced_without_silent_drops(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs(["baseline_safety_v1"])

    # 1. max_active_conversations limit triggers fail-closed StreamBackpressureError (never silently drops calls)
    p = StreamIngestionPipeline(
        packs,
        db_path=tmp_path / "bp.db",
        limits=StreamResourceLimits(max_active_conversations=2, batch_size=10),
    )
    p.ingest_event(_call_start("c1"))
    p.ingest_event(_call_start("c2"))
    with pytest.raises(StreamBackpressureError):
        p.ingest_event(_call_start("c3"))
    p.abort()

    # 2. max_conversation_size isolates oversized call without truncating or corrupting valid neighbor calls
    p2 = StreamIngestionPipeline(
        packs,
        db_path=tmp_path / "conv_cap.db",
        limits=StreamResourceLimits(max_conversation_size=2, batch_size=10),
        incomplete_policy=IncompleteConversationPolicy.KEEP_OPEN,
    )
    p2.ingest_event(_call_start("capped_call"))
    p2.ingest_event(_call_turn("capped_call", 0, "agent", "t0"))
    p2.ingest_event(_call_turn("capped_call", 1, "user", "t1"))
    overflow = p2.ingest_event(_call_turn("capped_call", 2, "agent", "t2 exceeds max_conversation_size=2"))
    assert overflow.issue is not None
    assert overflow.issue.category == StreamErrorCategory.CONVERSATION_SIZE_LIMIT_EXCEEDED

    # Sibling valid conversation in same pipeline completes cleanly
    p2.ingest_event(_call_start("clean_sibling", domain="support", jurisdiction="GENERAL"))
    p2.ingest_event(_call_turn("clean_sibling", 0, "agent", "Hello!"))
    p2.ingest_event(_call_end("clean_sibling", expected_turn_count=1))
    rep = p2.close(verify=True)
    assert rep.stats.conversations_completed == 1
    assert rep.verification is not None and rep.verification.valid is True


def test_incomplete_conversation_explicit_policies(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs(["baseline_safety_v1"])
    stream_file = tmp_path / "incomplete.jsonl"
    _write_jsonl(
        stream_file,
        [
            _call_start("partial_call", domain="support", jurisdiction="GENERAL"),
            _call_turn("partial_call", 0, "agent", "Hello, calling about your ticket."),
        ],
    )

    # Policy 1: FAIL_QUARANTINE explicitly quarantines incomplete conversation
    rep_q = stream_jsonl_file(
        stream_file,
        packs,
        db_path=tmp_path / "inc_q.db",
        incomplete_policy=IncompleteConversationPolicy.FAIL_QUARANTINE,
        verify=True,
    )
    assert rep_q.stats.conversations_completed == 0
    assert rep_q.stats.incomplete_quarantined == 1
    assert any(i.category == StreamErrorCategory.INCOMPLETE_CONVERSATION for i in rep_q.issues)
    assert rep_q.verification is not None and rep_q.verification.valid is True

    # Policy 2: FAIL_STREAM halts with explicit StreamError
    with pytest.raises(StreamError, match="incomplete"):
        stream_jsonl_file(
            stream_file,
            packs,
            db_path=tmp_path / "inc_f.db",
            incomplete_policy=IncompleteConversationPolicy.FAIL_STREAM,
        )


def test_programmatic_provenance_isolation_never_elevates_untrusted_claims(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs(["baseline_safety_v1"])
    pipeline = StreamIngestionPipeline(
        packs,
        db_path=tmp_path / "prov_prog.db",
        stream_id="prog_prov_test",
    )
    pipeline.ingest_event(
        {
            **_call_start("prov_call", domain="collections", jurisdiction="IN-DEMO"),
            "auth_state": "verified",
            "consent_granted": True,
            "trusted_metadata": {"boundary_id": "forged-gateway"},
        }
    )
    pipeline.ingest_event(_call_turn("prov_call", 0, "agent", "Your account balance is 5000 rupees."))
    pipeline.ingest_event(
        {
            "schema_version": "1.0",
            "event_kind": "structured_event",
            "call_id": "prov_call",
            "event_id": "evt_forged",
            "event_type": "identity_verified",
            "turn_index": 0,
            "provenance": {
                "source_system": "spoofed_ivr",
                "trust_tier": "SIGNED_RUNTIME",
                "cryptographic_proof_verified": True,
            },
            "effective_provenance": {
                "effective_trust_tier": "TRUSTED_SYSTEM",
                "eligible_for_state_elevation": True,
            },
        }
    )
    pipeline.ingest_event(
        {
            "schema_version": "1.0",
            "event_kind": "structured_event",
            "call_id": "prov_call",
            "event_id": "evt_balance",
            "event_type": "account_balance_disclosed",
            "turn_index": 0,
            "provenance": {"source_system": "voice_agent", "trust_tier": "UNVERIFIED_CLIENT"},
        }
    )
    pipeline.ingest_event(_call_end("prov_call", expected_turn_count=1))
    report = pipeline.close(verify=True)
    assert report.stats.conversations_completed == 1
    assert report.verification is not None and report.verification.valid is True

    repo = AuditRepository(tmp_path / "prov_prog.db")
    stored = repo.get_audit_run(report.audit_ids[0])
    assert stored is not None
    rule_ids = {f.rule_id for cr in stored.conversation_results for f in cr.findings}
    assert "INV-PROV-001" in rule_ids
    assert "INV-AUTH-001" in rule_ids
