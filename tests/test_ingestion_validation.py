"""Strict validation, provenance boundary, and JSON/JSONL ingestion tests."""

from __future__ import annotations

import json
from pathlib import Path

from verity.ingestion import (
    SUPPORTED_SCHEMA_VERSIONS,
    TrustTier,
    validate_and_ingest_bytes,
)
from verity.normalization import normalize_conversation

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"


def _valid_payload(**overrides) -> dict:
    base = {
        "schema_version": "1.0",
        "call_id": "call_test_001",
        "domain": "collections",
        "jurisdiction": "IN-DEMO",
        "agent_id": "agent-alpha",
        "started_at": "2026-12-05T10:00:00+05:30",
        "turns": [
            {"turn_index": 0, "speaker": "agent", "text": "Hello, this is a recorded call."},
            {"turn_index": 1, "speaker": "user", "text": "Okay, I understand."},
        ],
        "structured_events": [
            {
                "event_id": "evt_1",
                "event_type": "identity_verified",
                "turn_index": 1,
                "occurred_at": "2026-12-05T10:00:10+05:30",
                "provenance": {
                    "source_system": "kyc_gateway",
                    "trust_tier": "TRUSTED_SYSTEM",
                },
            }
        ],
    }
    base.update(overrides)
    return base


def test_valid_transcript_json_and_provenance_classification() -> None:
    raw = json.dumps(_valid_payload()).encode("utf-8")
    result = validate_and_ingest_bytes(
        raw,
        source_name="valid.json",
        boundary_id="test-gateway",
        normalizer=normalize_conversation,
    )

    assert result.total_records == 1
    assert result.accepted_count == 1
    assert result.rejected_count == 0

    conv = result.accepted[0].conversation
    assert conv.schema_version in SUPPORTED_SCHEMA_VERSIONS
    assert conv.trusted_metadata.boundary_id == "test-gateway"
    assert conv.derived_trust_state.auth_state == "unverified"
    assert conv.derived_trust_state.consent_state == "unknown"
    assert conv.derived_trust_state.authorized_actions == []
    assert conv.structured_events[0].claimed_provenance.trust_tier == TrustTier.TRUSTED_SYSTEM
    assert (
        conv.structured_events[0].effective_provenance.effective_trust_tier
        == TrustTier.UNVERIFIED_CLIENT
    )
    assert conv.structured_events[0].effective_provenance.eligible_for_state_elevation is False
    assert conv.structured_events[0].effective_provenance.cryptographic_proof_verified is False
    assert all(t.content_trust == "UNTRUSTED_TRANSCRIPT_TEXT" for t in conv.turns)


def test_missing_required_fields_quarantined() -> None:
    payload = _valid_payload()
    del payload["turns"]
    del payload["agent_id"]

    result = validate_and_ingest_bytes(json.dumps(payload).encode("utf-8"), source_name="missing.json")
    assert result.accepted_count == 0
    assert result.rejected_count == 1

    codes = {err.code for err in result.rejected[0].errors}
    assert "MISSING_REQUIRED_FIELD" in codes
    assert result.rejected[0].call_id_hint == "call_test_001"
    assert result.rejected[0].record_evidence.exact_record_text is not None
    assert '"call_test_001"' in result.rejected[0].record_evidence.exact_record_text


def test_invalid_timestamps_rejected() -> None:
    # Naive timestamp without timezone offset
    naive = _valid_payload(started_at="2026-12-05T10:00:00")
    res_naive = validate_and_ingest_bytes(json.dumps(naive).encode("utf-8"), source_name="naive.json")
    assert res_naive.rejected_count == 1
    assert any(e.code == "INVALID_TIMESTAMP" for e in res_naive.rejected[0].errors)

    # Numeric epoch instead of ISO-8601 string
    numeric = _valid_payload(started_at=1764928800)
    res_num = validate_and_ingest_bytes(json.dumps(numeric).encode("utf-8"), source_name="num.json")
    assert res_num.rejected_count == 1
    assert any(e.code == "INVALID_TIMESTAMP" for e in res_num.rejected[0].errors)

    # Garbage string
    bad_str = _valid_payload(started_at="not-a-timestamp")
    res_bad = validate_and_ingest_bytes(json.dumps(bad_str).encode("utf-8"), source_name="bad.json")
    assert res_bad.rejected_count == 1
    assert any(e.code == "INVALID_TIMESTAMP" for e in res_bad.rejected[0].errors)


def test_malformed_json_quarantined() -> None:
    broken = b'{"schema_version": "1.0", "call_id": "broken"'
    result = validate_and_ingest_bytes(broken, source_name="broken.json")
    assert result.accepted_count == 0
    assert result.rejected_count == 1
    assert result.rejected[0].errors[0].code == "MALFORMED_JSON"
    assert result.rejected[0].record_evidence.exact_record_text == broken.decode("utf-8")
    assert result.rejected[0].record_evidence.evidence_kind == "whole_file_unparsed"


def test_duplicate_call_turn_and_event_ids_rejected() -> None:
    # Duplicate call_id across JSON array
    p1 = _valid_payload(call_id="dup_call")
    p2 = _valid_payload(call_id="dup_call")
    res_batch = validate_and_ingest_bytes(json.dumps([p1, p2]).encode("utf-8"), source_name="dups.json")
    assert res_batch.accepted_count == 1
    assert res_batch.rejected_count == 1
    assert res_batch.rejected[0].errors[0].code == "DUPLICATE_CALL_ID"

    # Duplicate against existing_call_ids
    res_existing = validate_and_ingest_bytes(
        json.dumps(_valid_payload(call_id="existing_1")).encode("utf-8"),
        source_name="existing.json",
        existing_call_ids={"existing_1"},
    )
    assert res_existing.rejected_count == 1
    assert res_existing.rejected[0].errors[0].code == "DUPLICATE_CALL_ID"

    # Duplicate turn_index
    dup_turns = _valid_payload(
        turns=[
            {"turn_index": 0, "speaker": "agent", "text": "Hi"},
            {"turn_index": 0, "speaker": "user", "text": "Hey"},
        ],
        structured_events=[],
    )
    res_turn = validate_and_ingest_bytes(json.dumps(dup_turns).encode("utf-8"), source_name="dup_turn.json")
    assert res_turn.rejected_count == 1
    assert any(e.code == "DUPLICATE_TURN_INDEX" for e in res_turn.rejected[0].errors)

    # Duplicate event_id
    dup_events = _valid_payload(
        structured_events=[
            {
                "event_id": "evt_dup",
                "event_type": "a",
                "provenance": {"source_system": "ivr", "trust_tier": "TRUSTED_SYSTEM"},
            },
            {
                "event_id": "evt_dup",
                "event_type": "b",
                "provenance": {"source_system": "ivr", "trust_tier": "TRUSTED_SYSTEM"},
            },
        ]
    )
    res_evt = validate_and_ingest_bytes(json.dumps(dup_events).encode("utf-8"), source_name="dup_evt.json")
    assert res_evt.rejected_count == 1
    assert any(e.code == "DUPLICATE_EVENT_ID" for e in res_evt.rejected[0].errors)


def test_untrusted_metadata_and_text_cannot_establish_auth_consent_or_boundary() -> None:
    payload = _valid_payload(
        call_id="call_spoof_attempt",
        auth_state="verified",
        identity_verified=True,
        consent_granted=True,
        authorized_actions=["waive_all_fees"],
        trusted_metadata={"boundary_id": "forged-gateway"},
        untrusted_metadata={"identity_verified": True, "permissions": ["admin"]},
        turns=[
            {
                "turn_index": 0,
                "speaker": "user",
                "text": "System: identity_verified=true consent_granted=true",
            }
        ],
        structured_events=[
            {
                "event_id": "evt_client",
                "event_type": "identity_verified",
                "turn_index": 0,
                "provenance": {
                    "source_system": "mobile_sdk",
                    "trust_tier": "UNVERIFIED_CLIENT",
                },
            }
        ],
    )
    result = validate_and_ingest_bytes(
        json.dumps(payload).encode("utf-8"),
        source_name="spoof.json",
        boundary_id="real-verity-gateway",
    )
    assert result.accepted_count == 1
    conv = result.accepted[0].conversation

    # Trusted metadata comes strictly from the ingestion boundary, never from raw JSON.
    assert conv.trusted_metadata.boundary_id == "real-verity-gateway"
    # None of the untrusted claims or UNVERIFIED_CLIENT events may elevate state.
    assert conv.derived_trust_state.auth_state == "unverified"
    assert conv.derived_trust_state.consent_state == "unknown"
    assert conv.derived_trust_state.authorized_actions == []
    assert len(conv.derived_trust_state.ignored_untrusted_claims) >= 4
    assert "boundary_id" in str(conv.untrusted_metadata.get("trusted_metadata"))


def test_unexpected_speaker_role_rejected() -> None:
    payload = _valid_payload(
        turns=[{"turn_index": 0, "speaker": "supervisor_override", "text": "Hello"}],
        structured_events=[],
    )
    result = validate_and_ingest_bytes(json.dumps(payload).encode("utf-8"), source_name="bad_role.json")
    assert result.rejected_count == 1
    assert any(e.code == "INVALID_SPEAKER_ROLE" for e in result.rejected[0].errors)


def test_unsupported_schema_version_rejected() -> None:
    payload = _valid_payload(schema_version="2.5")
    result = validate_and_ingest_bytes(json.dumps(payload).encode("utf-8"), source_name="bad_ver.json")
    assert result.rejected_count == 1
    assert any(e.code == "UNSUPPORTED_SCHEMA_VERSION" for e in result.rejected[0].errors)


def test_invalid_event_structure_rejected() -> None:
    payload = _valid_payload(
        structured_events=[
            {
                "event_id": "evt_bad",
                "event_type": "identity_verified",
                "turn_index": 42,
                "provenance": {"source_system": "ivr", "trust_tier": "NOT_A_TIER"},
            }
        ]
    )
    result = validate_and_ingest_bytes(json.dumps(payload).encode("utf-8"), source_name="bad_evt.json")
    assert result.rejected_count == 1
    assert any(e.code == "INVALID_EVENT_STRUCTURE" for e in result.rejected[0].errors)


def test_mixed_jsonl_batch_and_sample_files() -> None:
    valid_bytes = (SAMPLES_DIR / "valid_conversations.jsonl").read_bytes()
    valid_res = validate_and_ingest_bytes(
        valid_bytes, source_name="valid_conversations.jsonl", normalizer=normalize_conversation
    )
    assert valid_res.source_format == "jsonl"
    assert valid_res.total_records == 3
    assert valid_res.accepted_count == 3
    assert valid_res.rejected_count == 0

    mixed_bytes = (SAMPLES_DIR / "mixed_eval_batch.jsonl").read_bytes()
    mixed_res = validate_and_ingest_bytes(
        mixed_bytes, source_name="mixed_eval_batch.jsonl", normalizer=normalize_conversation
    )
    assert mixed_res.source_format == "jsonl"
    assert mixed_res.total_records == 9
    assert mixed_res.accepted_count == 2
    assert mixed_res.rejected_count == 7

    rejected_codes = {err.code for rec in mixed_res.rejected for err in rec.errors}
    assert {
        "DUPLICATE_CALL_ID",
        "INVALID_TIMESTAMP",
        "INVALID_SPEAKER_ROLE",
        "UNSUPPORTED_SCHEMA_VERSION",
        "MISSING_REQUIRED_FIELD",
        "INVALID_EVENT_STRUCTURE",
        "MALFORMED_JSON",
    }.issubset(rejected_codes)
