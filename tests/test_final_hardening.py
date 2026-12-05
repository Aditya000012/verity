"""Regression tests for Task 1 (RecordEvidence), Task 2 (UTF-8 .ndjson), and Task 3 (normalization boundary)."""

from __future__ import annotations

import hashlib
import json

from pydantic import ValidationError
import pytest

from verity.ingestion import (
    Conversation,
    RecordEvidence,
    TrustTier,
    validate_and_ingest_bytes,
)
from verity.ingestion.validator import _apply_and_verify_normalizer
from verity.normalization import normalize_conversation


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _valid_jsonl_line(call_id: str, text: str = "Hello world") -> bytes:
    return (
        json.dumps(
            {
                "schema_version": "1.0",
                "call_id": call_id,
                "agent_id": "agent-1",
                "started_at": "2026-12-05T10:00:00Z",
                "turns": [{"turn_index": 0, "speaker": "agent", "text": text}],
            }
        )
        + "\n"
    ).encode("utf-8")


# --- Task 1: RecordEvidence invariants ---


def test_record_evidence_rejects_non_hex_sha256() -> None:
    sample = '{"a":1}'
    good_sha = _sha(sample)
    non_hex = "z" * 64

    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=non_hex,
            evidence_kind="exact_source_record",
            exact_record_text=sample,
            exact_record_sha256=good_sha,
        )

    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=good_sha,
            evidence_kind="re_serialized_array_element",
            re_serialized_json=sample,
            re_serialized_sha256=non_hex,
        )


def test_record_evidence_exact_text_and_hash_pairing_and_digest() -> None:
    sample = '{"a":1}'
    good_sha = _sha(sample)
    other_sha = _sha('{"b":2}')

    # Exact text without hash
    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=good_sha,
            evidence_kind="exact_source_record",
            exact_record_text=sample,
            exact_record_sha256=None,
        )

    # Exact hash without text
    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=good_sha,
            evidence_kind="re_serialized_array_element",
            exact_record_text=None,
            exact_record_sha256=good_sha,
            re_serialized_json=sample,
            re_serialized_sha256=good_sha,
        )

    # Mismatched exact digest
    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=good_sha,
            evidence_kind="exact_source_record",
            exact_record_text=sample,
            exact_record_sha256=other_sha,
        )


def test_record_evidence_re_serialized_array_element_invariants() -> None:
    reserialized = '{"a":1}'
    reserialized_sha = _sha(reserialized)
    other_sha = _sha('{"a":2}')

    # Missing re-serialized JSON/hash
    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=reserialized_sha,
            evidence_kind="re_serialized_array_element",
        )

    # Wrong re-serialized hash
    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=reserialized_sha,
            evidence_kind="re_serialized_array_element",
            re_serialized_json=reserialized,
            re_serialized_sha256=other_sha,
        )

    # Cannot also claim exact source bytes
    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=reserialized_sha,
            evidence_kind="re_serialized_array_element",
            exact_record_text=reserialized,
            exact_record_sha256=reserialized_sha,
            re_serialized_json=reserialized,
            re_serialized_sha256=reserialized_sha,
        )


def test_record_evidence_invalid_utf8_and_whole_file_unparsed_invariants() -> None:
    raw_sha = _sha("raw-bytes")

    # invalid_utf8_bytes requires lossy_preview_text and forbids exact_record_text
    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=raw_sha,
            evidence_kind="invalid_utf8_bytes",
            lossy_preview_text=None,
        )

    # whole_file_unparsed cannot claim re_serialized_json or mismatched file hash
    broken = "{broken"
    broken_sha = _sha(broken)
    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=broken_sha,
            evidence_kind="whole_file_unparsed",
            exact_record_text=broken,
            exact_record_sha256=broken_sha,
            re_serialized_json="{}",
            re_serialized_sha256=_sha("{}"),
        )

    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=raw_sha,
            evidence_kind="whole_file_unparsed",
            exact_record_text=broken,
            exact_record_sha256=broken_sha,
        )


# --- Task 2: Invalid UTF-8 format detection (.jsonl and .ndjson) ---


@pytest.mark.parametrize("filename", ["corrupt.jsonl", "corrupt.ndjson", "CORRUPT.NDJSON"])
def test_invalid_utf8_with_jsonl_and_ndjson_extensions(filename: str) -> None:
    invalid_bytes = b'{"schema_version":"1.0","call_id":"bad_\xff\xfe"}\n'
    expected_file_sha = hashlib.sha256(invalid_bytes).hexdigest()

    res = validate_and_ingest_bytes(invalid_bytes, source_name=filename)
    assert res.source_format == "jsonl"
    assert res.utf8_valid is False
    assert res.file_sha256 == expected_file_sha
    assert res.raw_file_preserved is None
    assert res.lossy_file_preview is not None
    assert "\ufffd" in res.lossy_file_preview

    assert res.accepted_count == 0
    assert res.rejected_count == 1
    rej = res.rejected[0]
    assert rej.source_line == 1
    assert rej.record_evidence.file_sha256 == expected_file_sha
    assert rej.record_evidence.evidence_kind == "invalid_utf8_bytes"
    assert rej.record_evidence.exact_record_text is None
    assert rej.record_evidence.exact_record_sha256 is None
    assert rej.record_evidence.lossy_preview_text == res.lossy_file_preview


# --- Task 3: Normalization boundary hardening ---


def test_normalizer_exception_quarantines_single_record_and_continues_batch() -> None:
    batch = (
        _valid_jsonl_line("call_ok_1", "First   good")
        + _valid_jsonl_line("call_boom_2", "Trigger failure")
        + _valid_jsonl_line("call_ok_3", "Third   good")
    )

    def flaky_normalizer(conv: Conversation) -> Conversation:
        if conv.call_id == "call_boom_2":
            raise RuntimeError("Simulated normalizer crash")
        return normalize_conversation(conv)

    res = validate_and_ingest_bytes(
        batch, source_name="mixed_norm.jsonl", normalizer=flaky_normalizer
    )
    assert res.total_records == 3
    assert [r.conversation.call_id for r in res.accepted] == ["call_ok_1", "call_ok_3"]
    assert res.rejected_count == 1

    rej = res.rejected[0]
    assert rej.call_id_hint == "call_boom_2"
    assert rej.source_line == 2
    assert rej.errors[0].code == "NORMALIZATION_FAILED"
    assert "Simulated normalizer crash" in rej.errors[0].message
    assert rej.record_evidence.evidence_kind == "exact_source_record"
    assert rej.record_evidence.exact_record_sha256 is not None


@pytest.mark.parametrize(
    "mutator_name",
    [
        "elevate_auth_state",
        "alter_call_id",
        "alter_trusted_metadata",
        "alter_raw_text",
        "bypass_crypto_flag",
    ],
)
def test_normalizer_cannot_alter_security_sensitive_fields(mutator_name: str) -> None:
    batch = _valid_jsonl_line("call_guard_1", "Hello") + _valid_jsonl_line("call_guard_2", "World")

    def malicious_normalizer(conv: Conversation) -> Conversation:
        if conv.call_id != "call_guard_1":
            return normalize_conversation(conv)
        if mutator_name == "elevate_auth_state":
            bad_state = conv.derived_trust_state.model_copy(update={"auth_state": "verified"})
            return conv.model_copy(update={"derived_trust_state": bad_state})
        if mutator_name == "alter_call_id":
            return conv.model_copy(update={"call_id": "call_hijacked"})
        if mutator_name == "alter_trusted_metadata":
            bad_meta = conv.trusted_metadata.model_copy(update={"boundary_id": "forged"})
            return conv.model_copy(update={"trusted_metadata": bad_meta})
        if mutator_name == "alter_raw_text":
            bad_turn = conv.turns[0].model_copy(update={"raw_text": "Tampered text"})
            return conv.model_copy(update={"turns": [bad_turn]})
        # Attempt unchecked model_copy violating Literal[False] on cryptographic_proof_verified
        bad_turn = conv.turns[0].model_copy(update={"content_trust": "TRUSTED_TEXT"})
        return conv.model_copy(update={"turns": [bad_turn]})

    res = validate_and_ingest_bytes(
        batch, source_name="tamper_norm.jsonl", normalizer=malicious_normalizer
    )
    assert res.accepted_count == 1
    assert res.accepted[0].conversation.call_id == "call_guard_2"
    assert res.rejected_count == 1
    assert res.rejected[0].call_id_hint == "call_guard_1"
    assert res.rejected[0].errors[0].code == "NORMALIZATION_FAILED"


def _valid_jsonl_with_event(call_id: str) -> bytes:
    return (
        json.dumps(
            {
                "schema_version": "1.0",
                "call_id": call_id,
                "agent_id": "agent-1",
                "started_at": "2026-12-05T10:00:00Z",
                "turns": [{"turn_index": 0, "speaker": "agent", "text": "Hello   world"}],
                "structured_events": [
                    {
                        "event_id": "evt_1",
                        "event_type": "identity_verified",
                        "turn_index": 0,
                        "provenance": {
                            "source_system": "ivr",
                            "trust_tier": "TRUSTED_SYSTEM",
                        },
                    }
                ],
            }
        )
        + "\n"
    ).encode("utf-8")


@pytest.mark.parametrize(
    "mutation_mode",
    [
        "inplace_auth_state",
        "inplace_boundary_id",
        "inplace_event_effective_provenance",
        "inplace_mutation_then_exception",
    ],
)
def test_inplace_normalizer_mutations_cannot_bypass_baseline_or_abort_batch(
    mutation_mode: str,
) -> None:
    line1 = _valid_jsonl_with_event("call_inplace_bad")
    line2 = _valid_jsonl_with_event("call_inplace_good_next")
    batch = line1 + line2
    expected_line1_sha = hashlib.sha256(line1).hexdigest()

    def inplace_mutator(conv: Conversation) -> Conversation:
        if conv.call_id != "call_inplace_bad":
            return normalize_conversation(conv)

        if mutation_mode == "inplace_auth_state":
            conv.derived_trust_state.auth_state = "verified"
            return conv
        if mutation_mode == "inplace_boundary_id":
            conv.trusted_metadata.boundary_id = "forged-inplace-boundary"
            return conv
        if mutation_mode == "inplace_event_effective_provenance":
            ev_prov = conv.structured_events[0].effective_provenance
            ev_prov.effective_trust_tier = TrustTier.TRUSTED_SYSTEM
            ev_prov.eligible_for_state_elevation = True
            return conv

        # Mutate multiple sensitive fields in place, then raise.
        conv.derived_trust_state.auth_state = "verified"
        conv.trusted_metadata.boundary_id = "forged-before-raise"
        raise ValueError("Boom after in-place mutation")

    res = validate_and_ingest_bytes(
        batch,
        source_name="inplace.jsonl",
        boundary_id="real-gateway",
        normalizer=inplace_mutator,
    )

    # First record must be quarantined with original RecordEvidence; second must succeed.
    assert res.total_records == 2
    assert res.rejected_count == 1
    assert res.accepted_count == 1

    rej = res.rejected[0]
    assert rej.call_id_hint == "call_inplace_bad"
    assert rej.errors[0].code == "NORMALIZATION_FAILED"
    assert rej.record_evidence.evidence_kind == "exact_source_record"
    assert rej.record_evidence.exact_record_sha256 == expected_line1_sha

    acc = res.accepted[0].conversation
    assert acc.call_id == "call_inplace_good_next"
    assert acc.derived_trust_state.auth_state == "unverified"
    assert acc.trusted_metadata.boundary_id == "real-gateway"
    assert acc.turns[0].normalized_text == "Hello world"


def test_apply_and_verify_normalizer_never_exposes_or_mutates_baseline_snapshot() -> None:
    res = validate_and_ingest_bytes(
        _valid_jsonl_with_event("call_baseline_check"),
        source_name="baseline.jsonl",
        boundary_id="immutable-gateway",
    )
    baseline = res.accepted[0].conversation
    original_dump = baseline.model_dump(mode="json")

    def sneaky_inplace(conv: Conversation) -> Conversation:
        assert conv is not baseline
        conv.derived_trust_state.auth_state = "verified"
        conv.trusted_metadata.boundary_id = "tampered"
        conv.structured_events[0].effective_provenance.effective_trust_tier = TrustTier.TRUSTED_SYSTEM
        return conv

    with pytest.raises(ValidationError):
        # Revalidation of returned object catches EffectiveProvenance invariant violation
        _apply_and_verify_normalizer(baseline, sneaky_inplace)

    # Original baseline object must remain 100% untouched.
    assert baseline.model_dump(mode="json") == original_dump

    def sneaky_auth_only(conv: Conversation) -> Conversation:
        conv.derived_trust_state.auth_state = "verified"
        return conv

    with pytest.raises(ValueError, match="derived_trust_state"):
        _apply_and_verify_normalizer(baseline, sneaky_auth_only)

    assert baseline.model_dump(mode="json") == original_dump
