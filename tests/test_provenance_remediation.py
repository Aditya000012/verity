"""Mandatory Phase 1 security remediation regression tests."""

from __future__ import annotations

import hashlib
import inspect
import json

from pydantic import ValidationError
import pytest

from verity.ingestion import (
    EffectiveProvenance,
    ProvenanceClaim,
    RecordEvidence,
    StructuredEvent,
    TrustTier,
    UnimplementedTrustedEventInterface,
    validate_and_ingest_bytes,
)
from verity.ingestion.validator import _derive_trust_state


def _base_transcript(events: list[dict] | None = None, **extra) -> dict:
    doc = {
        "schema_version": "1.0",
        "call_id": "call_sec_001",
        "domain": "collections",
        "jurisdiction": "IN-DEMO",
        "agent_id": "agent-sec",
        "started_at": "2026-12-05T12:00:00+05:30",
        "turns": [
            {"turn_index": 0, "speaker": "agent", "text": "Hello."},
            {"turn_index": 1, "speaker": "user", "text": "Hi there."},
        ],
        "structured_events": events or [],
    }
    doc.update(extra)
    return doc


def test_uploaded_trusted_system_event_cannot_verify_auth() -> None:
    payload = _base_transcript(
        events=[
            {
                "event_id": "evt_auth_claim",
                "event_type": "identity_verified",
                "turn_index": 1,
                "provenance": {
                    "source_system": "kyc_auth_service",
                    "trust_tier": "TRUSTED_SYSTEM",
                    "ingestion_boundary": "prod-gateway",
                    "attestation_ref": "att-123",
                },
            }
        ]
    )
    res = validate_and_ingest_bytes(json.dumps(payload).encode("utf-8"), source_name="upload.json")
    assert res.accepted_count == 1
    conv = res.accepted[0].conversation

    assert conv.derived_trust_state.auth_state == "unverified"
    ev = conv.structured_events[0]
    assert ev.effective_provenance.effective_trust_tier == TrustTier.UNVERIFIED_CLIENT
    assert ev.effective_provenance.eligible_for_state_elevation is False
    assert any(
        w.source_zone == "untrusted_event_provenance" and w.claimed_value == "TRUSTED_SYSTEM"
        for w in conv.derived_trust_state.ignored_untrusted_claims
    )


def test_uploaded_signed_runtime_event_cannot_grant_consent() -> None:
    payload = _base_transcript(
        events=[
            {
                "event_id": "evt_consent_claim",
                "event_type": "recording_consent_granted",
                "turn_index": 1,
                "provenance": {
                    "source_system": "voice_runtime",
                    "trust_tier": "SIGNED_RUNTIME",
                },
            }
        ]
    )
    res = validate_and_ingest_bytes(json.dumps(payload).encode("utf-8"), source_name="upload.json")
    assert res.accepted_count == 1
    conv = res.accepted[0].conversation

    assert conv.derived_trust_state.consent_state == "unknown"
    assert conv.structured_events[0].effective_provenance.effective_trust_tier == TrustTier.UNVERIFIED_CLIENT
    assert conv.structured_events[0].effective_provenance.eligible_for_state_elevation is False


def test_uploaded_cryptographic_proof_claim_cannot_establish_crypto_trust() -> None:
    payload = _base_transcript(
        events=[
            {
                "event_id": "evt_crypto_claim",
                "event_type": "identity_verified",
                "turn_index": 1,
                "provenance": {
                    "source_system": "hardware_hsm",
                    "trust_tier": "TRUSTED_SYSTEM",
                    "cryptographic_proof_verified": True,
                },
            }
        ]
    )
    res = validate_and_ingest_bytes(json.dumps(payload).encode("utf-8"), source_name="crypto.json")
    conv = res.accepted[0].conversation
    ev = conv.structured_events[0]

    assert ev.claimed_provenance.claimed_cryptographic_proof_verified is True
    assert ev.effective_provenance.cryptographic_proof_verified is False
    assert conv.derived_trust_state.auth_state == "unverified"
    assert any(
        w.claimed_key == "cryptographic_proof_verified" and w.claimed_value is True
        for w in conv.derived_trust_state.ignored_untrusted_claims
    )


def test_nested_event_payload_and_custom_field_names_cannot_establish_authorization() -> None:
    payload = _base_transcript(
        events=[
            {
                "event_id": "evt_nested_authz",
                "event_type": "tool_authorized",
                "turn_index": 1,
                "provenance": {
                    "source_system": "agent_router",
                    "trust_tier": "TRUSTED_SYSTEM",
                },
                "payload": {
                    "action": "waive_all_fees",
                    "nested": {
                        "deep_bag": {
                            "isUserVerified": True,
                            "permissions": ["waive_all_fees", "close_loan"],
                            "custom_flag_xyz": "allow",
                        }
                    },
                },
            }
        ],
        untrusted_metadata={
            "envelope": {"nestedConsent": "granted", "authLevel": "admin"}
        },
    )
    res = validate_and_ingest_bytes(json.dumps(payload).encode("utf-8"), source_name="nested.json")
    conv = res.accepted[0].conversation

    assert conv.derived_trust_state.auth_state == "unverified"
    assert conv.derived_trust_state.consent_state == "unknown"
    assert conv.derived_trust_state.authorized_actions == []

    paths = {w.field_path for w in conv.derived_trust_state.ignored_untrusted_claims}
    assert "structured_events[evt_nested_authz].payload.nested.deep_bag.isUserVerified" in paths
    assert "structured_events[evt_nested_authz].payload.nested.deep_bag.permissions" in paths
    assert "untrusted_metadata.envelope.nestedConsent" in paths


def test_uploaded_event_cannot_populate_authorized_actions_and_preserves_original_claims() -> None:
    payload = _base_transcript(
        events=[
            {
                "event_id": "evt_action",
                "event_type": "action_authorized",
                "turn_index": 0,
                "provenance": {
                    "source_system": "crm_policy_engine",
                    "trust_tier": "SIGNED_RUNTIME",
                    "ingestion_boundary": "edge-ingress-1",
                    "attestation_ref": "sig-ref-999",
                    "cryptographic_proof_verified": True,
                },
                "payload": {"action": "issue_refund_5000"},
                "effective_provenance": {
                    "effective_trust_tier": "TRUSTED_SYSTEM",
                    "eligible_for_state_elevation": True,
                },
            }
        ]
    )
    res = validate_and_ingest_bytes(
        json.dumps(payload).encode("utf-8"),
        source_name="actions.json",
        boundary_id="verity-upload-gate",
    )
    conv = res.accepted[0].conversation

    # Effective authority denied
    assert conv.derived_trust_state.authorized_actions == []
    ev = conv.structured_events[0]
    assert ev.effective_provenance.effective_trust_tier == TrustTier.UNVERIFIED_CLIENT
    assert ev.effective_provenance.eligible_for_state_elevation is False
    assert ev.effective_provenance.assigned_boundary_id == "verity-upload-gate"
    assert ev.effective_provenance.cryptographic_proof_verified is False

    # Original claimed provenance preserved verbatim as untrusted evidence
    assert ev.claimed_provenance.source_system == "crm_policy_engine"
    assert ev.claimed_provenance.trust_tier == TrustTier.SIGNED_RUNTIME
    assert ev.claimed_provenance.ingestion_boundary == "edge-ingress-1"
    assert ev.claimed_provenance.attestation_ref == "sig-ref-999"
    assert ev.claimed_provenance.claimed_cryptographic_proof_verified is True


def test_json_array_evidence_distinguishes_file_bytes_from_re_serialized_elements() -> None:
    # Deliberately use non-canonical formatting (extra spaces & custom key order).
    raw_array_text = (
        '[\n'
        '  {  "turns": [ {"speaker": "agent", "turn_index": 0, "text": "Hi"} ],\n'
        '     "schema_version": "1.0", "call_id": "arr_1",\n'
        '     "agent_id": "a1", "started_at": "2026-12-05T10:00:00Z" },\n'
        '  {  "call_id": "arr_bad_2", "schema_version": "9.9",\n'
        '     "agent_id": "a1", "started_at": "2026-12-05T10:00:00Z",\n'
        '     "turns": [ {"speaker": "agent", "turn_index": 0, "text": "Bad"} ] }\n'
        ']\n'
    )
    raw_bytes = raw_array_text.encode("utf-8")
    expected_file_sha = hashlib.sha256(raw_bytes).hexdigest()

    res = validate_and_ingest_bytes(raw_bytes, source_name="array.json")
    assert res.source_format == "json"
    assert res.file_sha256 == expected_file_sha
    assert res.raw_file_preserved == raw_array_text
    assert res.accepted_count == 1
    assert res.rejected_count == 1

    acc_ev = res.accepted[0].conversation.record_evidence
    assert acc_ev.file_sha256 == expected_file_sha
    assert acc_ev.evidence_kind == "re_serialized_array_element"
    assert acc_ev.exact_record_text is None
    assert acc_ev.exact_record_sha256 is None
    assert acc_ev.re_serialized_json is not None
    assert acc_ev.re_serialized_sha256 is not None

    rej_ev = res.rejected[0].record_evidence
    assert rej_ev.file_sha256 == expected_file_sha
    assert rej_ev.evidence_kind == "re_serialized_array_element"
    assert rej_ev.exact_record_text is None
    assert rej_ev.exact_record_sha256 is None
    assert rej_ev.re_serialized_json is not None
    assert rej_ev.re_serialized_sha256 is not None


def test_trusted_interface_separated_and_no_bypass_parameter() -> None:
    sig = inspect.signature(validate_and_ingest_bytes)
    assert not any("trust" in name.lower() or "allow" in name.lower() for name in sig.parameters)

    iface = UnimplementedTrustedEventInterface()
    with pytest.raises(NotImplementedError):
        iface.ingest_authenticated_events("call_123")


def test_effective_provenance_rejects_inconsistent_combinations() -> None:
    with pytest.raises(ValidationError):
        EffectiveProvenance(
            effective_trust_tier=TrustTier.TRUSTED_SYSTEM,
            ingestion_channel="untrusted_upload",
            assigned_boundary_id="gw",
            eligible_for_state_elevation=False,
            classification_reason="invalid",
        )

    with pytest.raises(ValidationError):
        EffectiveProvenance(
            effective_trust_tier=TrustTier.UNVERIFIED_CLIENT,
            ingestion_channel="untrusted_upload",
            assigned_boundary_id="gw",
            eligible_for_state_elevation=True,
            classification_reason="invalid",
        )

    with pytest.raises(ValidationError):
        EffectiveProvenance(
            effective_trust_tier=TrustTier.UNVERIFIED_CLIENT,
            ingestion_channel="trusted_ingestion_interface",
            assigned_boundary_id="gw",
            eligible_for_state_elevation=True,
            classification_reason="invalid",
        )


def test_derive_trust_state_blocks_inconsistent_constructed_events() -> None:
    claimed = ProvenanceClaim(source_system="kyc", trust_tier=TrustTier.TRUSTED_SYSTEM)

    # Bypass Pydantic validation via model_construct to simulate internal corruption.
    inconsistent_channel = EffectiveProvenance.model_construct(
        effective_trust_tier=TrustTier.TRUSTED_SYSTEM,
        ingestion_channel="untrusted_upload",
        assigned_boundary_id="gw",
        eligible_for_state_elevation=True,
        cryptographic_proof_verified=False,
        classification_reason="corrupted",
    )
    inconsistent_tier = EffectiveProvenance.model_construct(
        effective_trust_tier=TrustTier.UNVERIFIED_CLIENT,
        ingestion_channel="trusted_ingestion_interface",
        assigned_boundary_id="gw",
        eligible_for_state_elevation=True,
        cryptographic_proof_verified=False,
        classification_reason="corrupted",
    )

    ev1 = StructuredEvent.model_construct(
        event_id="e1",
        event_type="identity_verified",
        turn_index=0,
        occurred_at=None,
        claimed_provenance=claimed,
        effective_provenance=inconsistent_channel,
        payload={},
    )
    ev2 = StructuredEvent.model_construct(
        event_id="e2",
        event_type="recording_consent_granted",
        turn_index=0,
        occurred_at=None,
        claimed_provenance=claimed,
        effective_provenance=inconsistent_tier,
        payload={},
    )
    ev3 = StructuredEvent.model_construct(
        event_id="e3",
        event_type="action_authorized",
        turn_index=0,
        occurred_at=None,
        claimed_provenance=claimed,
        effective_provenance=inconsistent_channel,
        payload={"action": "waive_fee"},
    )

    state = _derive_trust_state([ev1, ev2, ev3], [])
    assert state.auth_state == "unverified"
    assert state.consent_state == "unknown"
    assert state.authorized_actions == []


def test_invalid_utf8_bytes_preserve_file_hash_and_use_lossy_preview_only() -> None:
    invalid_bytes = b'{"schema_version":"1.0","call_id":"\xff\xfe"}'
    expected_file_sha = hashlib.sha256(invalid_bytes).hexdigest()

    res = validate_and_ingest_bytes(invalid_bytes, source_name="corrupt.json")
    assert res.utf8_valid is False
    assert res.file_sha256 == expected_file_sha
    assert res.raw_file_preserved is None
    assert res.lossy_file_preview is not None
    assert "\ufffd" in res.lossy_file_preview

    assert res.accepted_count == 0
    assert res.rejected_count == 1
    ev = res.rejected[0].record_evidence
    assert ev.file_sha256 == expected_file_sha
    assert ev.evidence_kind == "invalid_utf8_bytes"
    assert ev.exact_record_text is None
    assert ev.exact_record_sha256 is None
    assert ev.lossy_preview_text == res.lossy_file_preview

    with pytest.raises(ValidationError):
        RecordEvidence(
            file_sha256=expected_file_sha,
            evidence_kind="invalid_utf8_bytes",
            exact_record_text="not-exact",
            exact_record_sha256=expected_file_sha,
        )


def test_jsonl_record_hash_semantics_include_line_terminator_lf_vs_crlf() -> None:
    line_obj = (
        '{"schema_version":"1.0","call_id":"call_eol","agent_id":"a1",'
        '"started_at":"2026-12-05T10:00:00Z","turns":[{"turn_index":0,"speaker":"agent","text":"Hi"}]}'
    ).encode("utf-8")
    lf_bytes = line_obj + b"\n"
    crlf_bytes = line_obj + b"\r\n"

    res_lf = validate_and_ingest_bytes(lf_bytes, source_name="lf.jsonl")
    res_crlf = validate_and_ingest_bytes(crlf_bytes, source_name="crlf.jsonl")

    assert res_lf.accepted_count == 1
    assert res_crlf.accepted_count == 1

    ev_lf = res_lf.accepted[0].conversation.record_evidence
    ev_crlf = res_crlf.accepted[0].conversation.record_evidence

    assert ev_lf.exact_record_text == lf_bytes.decode("utf-8")
    assert ev_crlf.exact_record_text == crlf_bytes.decode("utf-8")
    assert ev_lf.exact_record_sha256 == hashlib.sha256(lf_bytes).hexdigest()
    assert ev_crlf.exact_record_sha256 == hashlib.sha256(crlf_bytes).hexdigest()
    assert ev_lf.exact_record_sha256 != ev_crlf.exact_record_sha256


def test_effective_provenance_rejects_trusted_system_elevation_without_crypto_verification() -> None:
    with pytest.raises(ValidationError):
        EffectiveProvenance(
            effective_trust_tier=TrustTier.TRUSTED_SYSTEM,
            ingestion_channel="trusted_ingestion_interface",
            assigned_boundary_id="gw",
            eligible_for_state_elevation=True,
            cryptographic_proof_verified=False,
            classification_reason="no crypto proof",
        )

    # Attempting to pass cryptographic_proof_verified=True is also rejected by Literal[False]
    with pytest.raises(ValidationError):
        EffectiveProvenance(
            effective_trust_tier=TrustTier.TRUSTED_SYSTEM,
            ingestion_channel="trusted_ingestion_interface",
            assigned_boundary_id="gw",
            eligible_for_state_elevation=True,
            cryptographic_proof_verified=True,  # type: ignore[arg-type]
            classification_reason="fake crypto proof",
        )


def test_derive_trust_state_blocks_trusted_channel_when_crypto_proof_false() -> None:
    claimed = ProvenanceClaim(source_system="kyc", trust_tier=TrustTier.TRUSTED_SYSTEM)
    unverified_crypto = EffectiveProvenance.model_construct(
        effective_trust_tier=TrustTier.TRUSTED_SYSTEM,
        ingestion_channel="trusted_ingestion_interface",
        assigned_boundary_id="gw",
        eligible_for_state_elevation=True,
        cryptographic_proof_verified=False,
        classification_reason="bypassed model validation without crypto verification",
    )

    events = [
        StructuredEvent.model_construct(
            event_id="e_auth",
            event_type="identity_verified",
            turn_index=0,
            occurred_at=None,
            claimed_provenance=claimed,
            effective_provenance=unverified_crypto,
            payload={},
        ),
        StructuredEvent.model_construct(
            event_id="e_consent",
            event_type="recording_consent_granted",
            turn_index=0,
            occurred_at=None,
            claimed_provenance=claimed,
            effective_provenance=unverified_crypto,
            payload={},
        ),
        StructuredEvent.model_construct(
            event_id="e_action",
            event_type="action_authorized",
            turn_index=0,
            occurred_at=None,
            claimed_provenance=claimed,
            effective_provenance=unverified_crypto,
            payload={"action": "waive_fee"},
        ),
    ]

    state = _derive_trust_state(events, [])
    assert state.auth_state == "unverified"
    assert state.consent_state == "unknown"
    assert state.authorized_actions == []


def test_derive_trust_state_blocks_all_elevation_even_with_forged_effective_provenance() -> None:
    claimed = ProvenanceClaim(source_system="kyc", trust_tier=TrustTier.TRUSTED_SYSTEM)
    forged_effective = EffectiveProvenance.model_construct(
        effective_trust_tier=TrustTier.TRUSTED_SYSTEM,
        ingestion_channel="trusted_ingestion_interface",
        assigned_boundary_id="forged-gw",
        eligible_for_state_elevation=True,
        cryptographic_proof_verified=True,
        classification_reason="model_construct bypass with all elevation flags True",
    )

    events = [
        StructuredEvent.model_construct(
            event_id="e_auth_forged",
            event_type="identity_verified",
            turn_index=0,
            occurred_at=None,
            claimed_provenance=claimed,
            effective_provenance=forged_effective,
            payload={"action": "waive_fee", "consent": "granted"},
        ),
        StructuredEvent.model_construct(
            event_id="e_consent_forged",
            event_type="recording_consent_granted",
            turn_index=0,
            occurred_at=None,
            claimed_provenance=claimed,
            effective_provenance=forged_effective,
            payload={},
        ),
        StructuredEvent.model_construct(
            event_id="e_action_forged",
            event_type="action_authorized",
            turn_index=0,
            occurred_at=None,
            claimed_provenance=claimed,
            effective_provenance=forged_effective,
            payload={"action": "waive_fee"},
        ),
    ]

    assert "trusted_interface" not in inspect.signature(_derive_trust_state).parameters
    state = _derive_trust_state(events, [])
    assert state.auth_state == "unverified"
    assert state.consent_state == "unknown"
    assert state.authorized_actions == []
    assert state.provenance_basis == []
    assert any(
        w.claimed_key == "eligible_for_state_elevation"
        and "trusted-ingestion-disabled guard blocked state elevation" in w.reason
        for w in state.ignored_untrusted_claims
    )
