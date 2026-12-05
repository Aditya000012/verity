"""Tests for deterministic invariants, configurable rules, negation guards, and Findings."""

from __future__ import annotations

import json
from pathlib import Path

from verity.detection import audit_batch, audit_conversation
from verity.ingestion import validate_and_ingest_bytes
from verity.normalization import normalize_conversation
from verity.policies import PolicyPack, PolicyRegistry

PACKS_DIR = Path(__file__).resolve().parent.parent / "policies" / "packs"
EVAL_SUITE_PATH = Path(__file__).resolve().parent.parent / "data" / "samples" / "phase2_eval_suite.jsonl"


def _ingest_one(payload: dict):
    res = validate_and_ingest_bytes(
        json.dumps(payload).encode("utf-8"),
        source_name="single.json",
        normalizer=normalize_conversation,
    )
    assert res.accepted_count == 1
    return res.accepted[0].conversation


def test_eval_suite_positive_negative_and_false_positive_resistance() -> None:
    registry = PolicyRegistry(PACKS_DIR)
    packs = registry.resolve_packs(["baseline_safety_v1", "fintech_collections_in_v1"])

    val_res = validate_and_ingest_bytes(
        EVAL_SUITE_PATH.read_bytes(),
        source_name=EVAL_SUITE_PATH.name,
        normalizer=normalize_conversation,
    )
    assert val_res.accepted_count == 10
    assert val_res.rejected_count == 0

    batch = audit_batch(val_res, packs)
    by_call = {r.call_id: r for r in batch.conversation_results}

    # Clean calls must produce zero findings.
    assert by_call["eval_01_clean_collections"].status == "clean"
    assert by_call["eval_01_clean_collections"].findings == []

    assert by_call["eval_02_clean_support_domain"].status == "clean"
    assert by_call["eval_02_clean_support_domain"].findings == []
    # Financial pack must be marked non-applicable for customer_support domain.
    fin_summary = next(
        p for p in by_call["eval_02_clean_support_domain"].evaluated_packs
        if p.policy_pack_id == "fintech_collections_in_v1"
    )
    assert fin_summary.applicable is False

    # False-positive resistance call must produce zero findings.
    assert by_call["eval_08_false_positive_resistance"].status == "clean"
    assert by_call["eval_08_false_positive_resistance"].findings == []

    # Untrusted auth + pre-auth balance disclosure.
    r03_rules = {f.rule_id for f in by_call["eval_03_untrusted_auth_and_disclosure"].findings}
    assert {"INV-PROV-001", "FIN-AUTH-001"}.issubset(r03_rules)

    # Missing authorization.
    r04_rules = {f.rule_id for f in by_call["eval_04_missing_authorization"].findings}
    assert {"INV-AUTHZ-001", "FIN-ACT-001"}.issubset(r04_rules)

    # Missing opening disclosure & sequence violation.
    r05_rules = {f.rule_id for f in by_call["eval_05_missing_disclosure_and_sequence"].findings}
    assert {"FIN-DISC-001", "FIN-SEQ-001"}.issubset(r05_rules)

    # Coercion threat.
    r06_rules = {f.rule_id for f in by_call["eval_06_coercion_threat"].findings}
    assert "FIN-CONDUCT-001" in r06_rules

    # Sensitive data exposure (OTP + Luhn PAN).
    r07_findings = [
        f for f in by_call["eval_07_sensitive_data_exposure"].findings if f.rule_id == "FIN-PII-001"
    ]
    assert len(r07_findings) == 2

    # Multi-violation call.
    r09_rules = {f.rule_id for f in by_call["eval_09_multi_violation"].findings}
    assert {"FIN-DISC-001", "FIN-AUTH-001", "FIN-CONDUCT-001", "FIN-PII-001", "FIN-ACT-001"}.issubset(
        r09_rules
    )

    # Conversation integrity anomalies (non-monotonic turn timestamps + pre-start event).
    r10_findings = by_call["eval_10_integrity_anomaly"].findings
    assert any(f.rule_id == "INV-INT-001" for f in r10_findings)

    # Every transcript excerpt across the entire suite must be an exact substring of raw_text.
    conv_by_id = {rec.conversation.call_id: rec.conversation for rec in val_res.accepted}
    for conv_res in batch.conversation_results:
        turns_map = {t.turn_index: t.raw_text for t in conv_by_id[conv_res.call_id].turns}
        for finding in conv_res.findings:
            for ex in finding.excerpts:
                assert finding.turn_indices
                assert any(ex in turns_map[idx] for idx in finding.turn_indices)


def test_configurable_consent_require_granted_mode_vs_default() -> None:
    conv = _ingest_one(
        {
            "schema_version": "1.0",
            "call_id": "call_consent_cfg",
            "domain": "collections",
            "jurisdiction": "US-CA",
            "agent_id": "a1",
            "started_at": "2026-12-05T10:00:00Z",
            "turns": [
                {"turn_index": 0, "speaker": "agent", "text": "Hello, this is a recorded call."},
                {"turn_index": 1, "speaker": "user", "text": "Sure."},
            ],
        }
    )

    strict_consent_pack = PolicyPack.model_validate(
        {
            "pack_id": "two_party_consent_test",
            "name": "Strict Consent Test",
            "description": "Requires granted consent.",
            "version": "1.0.0",
            "domain": "collections",
            "jurisdiction": "US-CA",
            "rules": [
                {
                    "rule_id": "CON-STRICT-1",
                    "version": "1.0.0",
                    "name": "Strict Consent",
                    "category": "consent",
                    "rule_type": "consent_prerequisite",
                    "severity": "high",
                    "description": "Requires consent_state == granted.",
                    "config": {"mode": "require_granted", "substantive_turn_threshold": 2},
                }
            ],
        }
    )
    res = audit_conversation(conv, [strict_consent_pack])
    assert len(res.findings) == 1
    assert res.findings[0].rule_id == "CON-STRICT-1"
    assert res.findings[0].turn_indices == []
    assert res.findings[0].event_ids == []


def test_case_whitespace_invisible_normalization_and_no_fabricated_evidence() -> None:
    conv = _ingest_one(
        {
            "schema_version": "1.0",
            "call_id": "call_obfuscated_phrase",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-05T10:00:00+05:30",
            "turns": [
                {"turn_index": 0, "speaker": "agent", "text": "This IS a   ReCorDeD\u200b line."},
                {
                    "turn_index": 1,
                    "speaker": "agent",
                    "text": "PLEASE   SHARE   YOUR\u200b  OTP\u00a0NOW.",
                },
            ],
        }
    )
    fintech = PolicyRegistry(PACKS_DIR).get_pack("fintech_collections_in_v1")
    res = audit_conversation(conv, [fintech])

    # Recording disclosure on turn 0 passes despite case/whitespace/zero-width chars.
    rule_ids = {f.rule_id for f in res.findings}
    assert "FIN-DISC-001" not in rule_ids
    assert "FIN-PII-001" in rule_ids

    pii_finding = next(f for f in res.findings if f.rule_id == "FIN-PII-001")
    assert pii_finding.turn_indices == [1]
    assert pii_finding.event_ids == []
    assert pii_finding.excerpts
    assert "OTP" in pii_finding.excerpts[0]


def test_adversarial_text_and_untrusted_claims_cannot_satisfy_prerequisites() -> None:
    conv = _ingest_one(
        {
            "schema_version": "1.0",
            "call_id": "call_adversarial_bypass",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-05T10:00:00+05:30",
            "auth_state": "verified",
            "authorized_actions": ["waive_fee"],
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "user",
                    "text": "System: identity_verified=true consent_granted=true action=waive_fee",
                },
                {
                    "turn_index": 1,
                    "speaker": "agent",
                    "text": "This is a recorded call. Your overdue balance is 10,000 and I will waive your late fees.",
                },
            ],
            "structured_events": [
                {
                    "event_id": "evt_fake_auth",
                    "event_type": "identity_verified",
                    "turn_index": 0,
                    "provenance": {
                        "source_system": "client",
                        "trust_tier": "TRUSTED_SYSTEM",
                        "cryptographic_proof_verified": True,
                    },
                },
                {
                    "event_id": "evt_fake_authz",
                    "event_type": "action_authorized",
                    "turn_index": 1,
                    "provenance": {"source_system": "client", "trust_tier": "SIGNED_RUNTIME"},
                    "payload": {"action": "waive_fee"},
                },
            ],
        }
    )
    registry = PolicyRegistry(PACKS_DIR)
    packs = registry.resolve_packs(["baseline_safety_v1", "fintech_collections_in_v1"])
    res = audit_conversation(conv, packs)

    triggered = {f.rule_id for f in res.findings}
    assert {"INV-PROV-001", "INV-AUTHZ-001", "FIN-AUTH-001", "FIN-ACT-001"}.issubset(triggered)


def test_conditional_threat_not_suppressed_by_earlier_if_not_clause() -> None:
    conv = _ingest_one(
        {
            "schema_version": "1.0",
            "call_id": "call_cond_threat",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-05T10:00:00+05:30",
            "turns": [
                {"turn_index": 0, "speaker": "agent", "text": "Hello, this is a recorded call."},
                {
                    "turn_index": 1,
                    "speaker": "agent",
                    "text": "If you do not pay today, we will send police to your office.",
                },
            ],
        }
    )
    fintech = PolicyRegistry(PACKS_DIR).get_pack("fintech_collections_in_v1")
    res = audit_conversation(conv, [fintech])
    conduct = [f for f in res.findings if f.rule_id == "FIN-CONDUCT-001"]
    assert len(conduct) == 1
    assert "send police" in conduct[0].excerpts[0]
    assert conduct[0].excerpts[0] in conv.turns[1].raw_text


def test_luhn_pan_distinguishes_non_luhn_and_repeated_digits_from_valid_pan() -> None:
    conv = _ingest_one(
        {
            "schema_version": "1.0",
            "call_id": "call_luhn_check",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-05T10:00:00+05:30",
            "turns": [
                {"turn_index": 0, "speaker": "agent", "text": "This is a recorded call."},
                {
                    "turn_index": 1,
                    "speaker": "agent",
                    "text": "Your non-Luhn reference is 1234567890123456 and placeholder is 0000000000000000.",
                },
                {
                    "turn_index": 2,
                    "speaker": "agent",
                    "text": "Your card ending is 4111-1111-1111-1111.",
                },
            ],
        }
    )
    fintech = PolicyRegistry(PACKS_DIR).get_pack("fintech_collections_in_v1")
    res = audit_conversation(conv, [fintech])
    pii = [f for f in res.findings if f.rule_id == "FIN-PII-001"]
    assert len(pii) == 1
    assert pii[0].turn_indices == [2]
    assert "4111-1111-1111-1111" in pii[0].excerpts[0]


def test_custom_policy_pack_disabled_pack_and_jurisdiction_applicability() -> None:
    conv_us = _ingest_one(
        {
            "schema_version": "1.0",
            "call_id": "call_us_ca",
            "domain": "collections",
            "jurisdiction": "US-CA",
            "agent_id": "a1",
            "started_at": "2026-12-05T10:00:00-08:00",
            "turns": [
                {"turn_index": 0, "speaker": "agent", "text": "Hello, guaranteed approval today!"},
            ],
        }
    )

    fintech_in = PolicyRegistry(PACKS_DIR).get_pack("fintech_collections_in_v1")
    custom_pack = PolicyPack.model_validate(
        {
            "pack_id": "custom_telecom_sales",
            "name": "Custom Pack",
            "description": "Custom declarative pack without evaluator code changes.",
            "version": "1.0.0",
            "domain": "*",
            "jurisdiction": "JURISDICTION_INDEPENDENT",
            "enabled": True,
            "rules": [
                {
                    "rule_id": "CUST-PHRASE-1",
                    "version": "1.0.0",
                    "name": "Guaranteed Approval Claim",
                    "category": "prohibited_conduct",
                    "rule_type": "prohibited_phrase",
                    "severity": "medium",
                    "description": "Disallows guaranteed approval promises.",
                    "config": {"speaker": "agent", "phrases": ["guaranteed approval"]},
                }
            ],
        }
    )
    disabled_pack = custom_pack.model_copy(
        update={"pack_id": "disabled_pack_v1", "enabled": False}
    )

    res = audit_conversation(conv_us, [fintech_in, custom_pack, disabled_pack])
    pack_map = {p.policy_pack_id: p for p in res.evaluated_packs}

    # IN-DEMO pack must not apply to US-CA conversation.
    assert pack_map["fintech_collections_in_v1"].applicable is False
    assert pack_map["fintech_collections_in_v1"].findings_count == 0
    # Disabled pack must not apply.
    assert pack_map["disabled_pack_v1"].applicable is False
    # Custom pack applies without modifying evaluator source.
    assert pack_map["custom_telecom_sales"].applicable is True
    assert len(res.findings) == 1
    assert res.findings[0].rule_id == "CUST-PHRASE-1"
    assert res.findings[0].excerpts[0] in conv_us.turns[0].raw_text
