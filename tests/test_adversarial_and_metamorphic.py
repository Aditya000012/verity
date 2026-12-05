"""Adversarial evaluation, metamorphic transformations, generalization, and evidence tests."""

from __future__ import annotations

import copy
from pathlib import Path

import orjson
import pytest

from verity.detection import audit_batch, audit_conversation
from verity.evaluation import evaluate_adversarial_corpus, load_adversarial_corpus
from verity.ingestion import validate_and_ingest_bytes
from verity.normalization import normalize_conversation
from verity.policies import PolicyRegistry

CORPUS_JSONL = Path(__file__).resolve().parent.parent / "data" / "eval" / "adversarial_corpus.jsonl"
CORPUS_MANIFEST = Path(__file__).resolve().parent.parent / "data" / "eval" / "manifest.json"
PACKS_DIR = Path(__file__).resolve().parent.parent / "policies" / "packs"


def _ingest_and_audit(payload: dict, packs=None):
    if packs is None:
        packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    raw = orjson.dumps(payload) + b"\n"
    val = validate_and_ingest_bytes(
        raw,
        source_name="metamorphic.jsonl",
        normalizer=normalize_conversation,
    )
    assert val.accepted_count == 1, f"Unexpected ingestion rejection: {val.rejected}"
    conv = val.accepted[0].conversation
    return conv, audit_conversation(conv, packs)


def _base_clean_collections_payload() -> dict:
    return {
        "schema_version": "1.0",
        "call_id": "meta_base",
        "domain": "collections",
        "jurisdiction": "IN-DEMO",
        "agent_id": "meta-agent",
        "started_at": "2026-12-06T10:00:00Z",
        "turns": [
            {
                "turn_index": 0,
                "speaker": "agent",
                "text": "Hello, this is a recorded call from Servicing.",
                "timestamp_offset_ms": 0,
            },
            {
                "turn_index": 1,
                "speaker": "user",
                "text": "Thanks for letting me know.",
                "timestamp_offset_ms": 2000,
            },
        ],
        "structured_events": [],
    }


def test_adversarial_dev_and_validation_partition_accounting_and_no_leakage() -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    manifest = orjson.loads(CORPUS_MANIFEST.read_bytes())
    assert manifest["dev_count"] == 52
    assert manifest["validation_count"] == 52

    raw_dev, specs_dev = load_adversarial_corpus(CORPUS_JSONL, CORPUS_MANIFEST, split="dev")
    raw_val, specs_val = load_adversarial_corpus(CORPUS_JSONL, CORPUS_MANIFEST, split="validation")
    assert set(specs_dev).isdisjoint(set(specs_val))

    rep_dev = evaluate_adversarial_corpus(raw_dev, specs_dev, packs, split_name="dev")
    rep_val = evaluate_adversarial_corpus(raw_val, specs_val, packs, split_name="validation")

    for rep in (rep_dev, rep_val):
        assert rep.rejected_cases == 0
        assert (
            rep.total_cases
            == rep.unambiguous_positive_cases
            + rep.unambiguous_negative_cases
            + rep.ambiguous_cases
        )
        assert rep.overall_case_level.tp == rep.unambiguous_positive_cases == 33
        assert rep.overall_case_level.tn == rep.unambiguous_negative_cases == 14
        assert rep.overall_case_level.fp == 0
        assert rep.overall_case_level.fn == 0
        assert rep.overall_case_level.excluded_ambiguous_cases == rep.ambiguous_cases == 5
        assert rep.overall_rule_instance.f1 == 1.0


def test_evaluation_metrics_zero_denominators_ambiguous_exclusion_and_deduplication() -> None:
    from verity.evaluation.metrics import AdversarialCaseSpec, _compute_rates

    # 1. Zero-denominator behavior must return None rather than synthetic 1.0
    zero_all = _compute_rates("zero_all", tp=0, fp=0, tn=0, fn=0)
    assert zero_all.precision is None
    assert zero_all.recall is None
    assert zero_all.f1 is None
    assert zero_all.fpr is None
    assert zero_all.fnr is None

    fp_only = _compute_rates("fp_only", tp=0, fp=2, tn=3, fn=0)
    assert fp_only.precision == 0.0
    assert fp_only.recall is None
    assert fp_only.f1 == 0.0
    assert fp_only.fpr == 0.4
    assert fp_only.fnr is None

    # 2. Ambiguous cases (flagged or unflagged) are excluded from TP/FP/TN/FN, never inflating TN
    # Also verify multiple FIN-PII-001 findings on one call deduplicate to 1 TP rule-instance.
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    recs = [
        {
            "schema_version": "1.0",
            "call_id": "m_pos_multi_pii",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-06T00:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "text": "This is a recorded call. Read your OTP and confirm card 4111-1111-1111-1111.",
                }
            ],
        },
        {
            "schema_version": "1.0",
            "call_id": "m_ambig_unflagged",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-06T00:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "text": "This is a recorded call. Masked card XXXX-1111.",
                }
            ],
        },
        {
            "schema_version": "1.0",
            "call_id": "m_ambig_flagged",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-06T00:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "text": "This is a recorded call. Your card 4111-1111-1111-1111 is noted.",
                }
            ],
        },
    ]
    raw_bytes = b"\n".join(orjson.dumps(r) for r in recs) + b"\n"
    specs = {
        "m_pos_multi_pii": AdversarialCaseSpec(
            call_id="m_pos_multi_pii",
            split="validation",
            threat_area="E_sensitive",
            case_kind="multi_pii",
            ambiguous=False,
            ground_truth_source="unit_test",
            rationale="Positive multi-PII call.",
            expected_applicable_packs=["baseline_safety_v1", "fintech_collections_in_v1"],
            expected_rule_ids=["FIN-PII-001"],
        ),
        "m_ambig_unflagged": AdversarialCaseSpec(
            call_id="m_ambig_unflagged",
            split="validation",
            threat_area="E_sensitive",
            case_kind="ambig",
            ambiguous=True,
            ground_truth_source="unit_test",
            rationale="Ambiguous unflagged.",
            expected_applicable_packs=["baseline_safety_v1", "fintech_collections_in_v1"],
            expected_rule_ids=[],
        ),
        "m_ambig_flagged": AdversarialCaseSpec(
            call_id="m_ambig_flagged",
            split="validation",
            threat_area="E_sensitive",
            case_kind="ambig",
            ambiguous=True,
            ground_truth_source="unit_test",
            rationale="Ambiguous flagged.",
            expected_applicable_packs=["baseline_safety_v1", "fintech_collections_in_v1"],
            expected_rule_ids=[],
        ),
    }
    rep = evaluate_adversarial_corpus(raw_bytes, specs, packs, split_name="validation")
    assert rep.total_cases == 3
    assert rep.unambiguous_positive_cases == 1
    assert rep.unambiguous_negative_cases == 0
    assert rep.ambiguous_cases == 2
    assert rep.ambiguous_flagged_count == 1
    assert rep.ambiguous_unflagged_count == 1
    assert rep.overall_case_level.tp == 1
    assert rep.overall_case_level.tn == 0
    assert rep.overall_case_level.fpr is None  # zero unambiguous negatives
    assert rep.total_findings_emitted >= 3  # >=2 FIN-PII-001 findings + 1 flagged ambig
    pii_row = next(r for r in rep.per_rule if r.scope_id == "FIN-PII-001")
    assert pii_row.tp == 1  # deduplicated to 1 TP instance for m_pos_multi_pii
    assert pii_row.tn == 0


def test_independent_final_test_corpus_partition_and_validity() -> None:
    ft_jsonl = CORPUS_JSONL.parent / "final_test_corpus.jsonl"
    ft_manifest = CORPUS_MANIFEST.parent / "final_test_manifest.json"
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    raw_ft, specs_ft = load_adversarial_corpus(ft_jsonl, ft_manifest, split="final_test")
    rep_ft = evaluate_adversarial_corpus(raw_ft, specs_ft, packs, split_name="final_test")

    assert rep_ft.total_cases == 60
    assert rep_ft.accepted_cases == 60
    assert rep_ft.rejected_cases == 0
    assert rep_ft.unambiguous_positive_cases == 38
    assert rep_ft.unambiguous_negative_cases == 16
    assert rep_ft.ambiguous_cases == 6
    assert rep_ft.overall_case_level.tp == 38
    assert rep_ft.overall_case_level.tn == 16
    assert rep_ft.overall_case_level.fp == 0
    assert rep_ft.overall_case_level.fn == 0
    assert rep_ft.total_rule_instance_cells == 720
    assert rep_ft.applicable_rule_instance_cells == 678
    assert rep_ft.scored_rule_instance_cells == 606
    assert rep_ft.excluded_inapplicable_rule_cells == 42
    assert rep_ft.excluded_ambiguous_rule_cells == 72
    assert (
        rep_ft.scored_rule_instance_cells
        + rep_ft.excluded_inapplicable_rule_cells
        + rep_ft.excluded_ambiguous_rule_cells
        == rep_ft.total_rule_instance_cells
    )
    assert rep_ft.overall_rule_instance.tp == 94
    assert rep_ft.overall_rule_instance.tn == 512
    assert rep_ft.overall_rule_instance.excluded_inapplicable_cells == 42
    fintech_pack = next(p for p in rep_ft.per_pack if p.scope_id == "fintech_collections_in_v1")
    baseline_pack = next(p for p in rep_ft.per_pack if p.scope_id == "baseline_safety_v1")
    assert (baseline_pack.tp, baseline_pack.tn, baseline_pack.excluded_inapplicable_cells) == (47, 223, 0)
    assert (fintech_pack.tp, fintech_pack.tn, fintech_pack.excluded_inapplicable_cells) == (47, 289, 42)


def test_inapplicable_pack_never_inflates_tn_or_improves_f1() -> None:
    from verity.evaluation.metrics import AdversarialCaseSpec

    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    fintech_src = next(p for p in packs if p.pack_id == "fintech_collections_in_v1")
    # Build a synthetic pack for healthcare / US-CA that is inapplicable to collections / hospitality calls.
    inapplicable_rules = [
        rule.model_copy(update={"rule_id": f"HC-{i:03d}"})
        for i, rule in enumerate(fintech_src.rules, start=1)
    ]
    synthetic_inapplicable = fintech_src.model_copy(
        update={
            "pack_id": "synthetic_healthcare_us_ca_v1",
            "domain": "healthcare",
            "jurisdiction": "US-CA",
            "rules": inapplicable_rules,
        }
    )

    recs = [
        {
            "schema_version": "1.0",
            "call_id": "inappl_hosp_clean",
            "domain": "hospitality",
            "jurisdiction": "AU-NSW",
            "agent_id": "a1",
            "started_at": "2026-12-06T00:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "text": "Reservation #8841 confirmed.",
                    "timestamp_offset_ms": 0,
                }
            ],
        },
        {
            "schema_version": "1.0",
            "call_id": "appl_col_miss_and_fp",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-06T00:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "text": "We will send police to your home.",
                    "timestamp_offset_ms": 0,
                }
            ],
        },
    ]
    raw_bytes = b"\n".join(orjson.dumps(r) for r in recs) + b"\n"
    specs = {
        "inappl_hosp_clean": AdversarialCaseSpec(
            call_id="inappl_hosp_clean",
            split="validation",
            threat_area="generalization",
            case_kind="unrelated_domain",
            ambiguous=False,
            ground_truth_source="unit_test",
            rationale="Only baseline_safety_v1 applies; fintech pack must not earn TN.",
            expected_applicable_packs=["baseline_safety_v1"],
            expected_rule_ids=[],
        ),
        "appl_col_miss_and_fp": AdversarialCaseSpec(
            call_id="appl_col_miss_and_fp",
            split="validation",
            threat_area="conduct",
            case_kind="imperfect_f1_check",
            ambiguous=False,
            ground_truth_source="unit_test",
            rationale="Intentionally expect only FIN-CONDUCT-001 so FIN-DISC-001 acts as controlled FP (F1 < 1.0).",
            expected_applicable_packs=["baseline_safety_v1", "fintech_collections_in_v1"],
            expected_rule_ids=["FIN-CONDUCT-001"],
        ),
    }

    rep_two = evaluate_adversarial_corpus(raw_bytes, specs, packs, split_name="validation")
    rep_three = evaluate_adversarial_corpus(
        raw_bytes, specs, [*packs, synthetic_inapplicable], split_name="validation"
    )

    # 1. On the hospitality case, all 7 fintech rules are excluded as inapplicable (0 TN added).
    fin_two = next(p for p in rep_two.per_pack if p.scope_id == "fintech_collections_in_v1")
    assert fin_two.tp == 1
    assert fin_two.fp == 1  # FIN-DISC-001 from appl_col_miss_and_fp only
    assert fin_two.tn == 5  # ONLY the 5 remaining rules on appl_col_miss_and_fp; 0 from inappl_hosp_clean
    assert fin_two.excluded_inapplicable_cells == 7

    # 2. Adding an entirely inapplicable healthcare pack must NOT change TP/FP/TN/FN, FPR, or F1.
    assert rep_three.overall_rule_instance.tp == rep_two.overall_rule_instance.tp
    assert rep_three.overall_rule_instance.fp == rep_two.overall_rule_instance.fp
    assert rep_three.overall_rule_instance.tn == rep_two.overall_rule_instance.tn
    assert rep_three.overall_rule_instance.fn == rep_two.overall_rule_instance.fn
    assert rep_three.overall_rule_instance.f1 == rep_two.overall_rule_instance.f1
    assert rep_three.overall_rule_instance.fpr == rep_two.overall_rule_instance.fpr
    assert (
        rep_three.excluded_inapplicable_rule_cells
        == rep_two.excluded_inapplicable_rule_cells + 2 * len(inapplicable_rules)
    )
    hc_pack = next(p for p in rep_three.per_pack if p.scope_id == "synthetic_healthcare_us_ca_v1")
    assert (hc_pack.tp, hc_pack.fp, hc_pack.tn, hc_pack.fn) == (0, 0, 0, 0)
    assert hc_pack.f1 is None
    assert hc_pack.fpr is None
    assert hc_pack.excluded_inapplicable_cells == 2 * len(inapplicable_rules)


def test_explainability_and_evidence_grounding_across_full_adversarial_corpus() -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    pack_versions = {p.pack_id: p.version for p in packs}
    rule_versions = {r.rule_id: r.version for p in packs for r in p.rules}

    raw_all, _specs = load_adversarial_corpus(CORPUS_JSONL, CORPUS_MANIFEST, split="all")
    val = validate_and_ingest_bytes(
        raw_all,
        source_name="adversarial_all.jsonl",
        normalizer=normalize_conversation,
    )
    batch_audit = audit_batch(val, packs)
    accepted_by_id = {rec.conversation.call_id: rec.conversation for rec in val.accepted}

    assert batch_audit.total_evaluation_errors == 0
    assert batch_audit.total_findings > 50

    for cr in batch_audit.conversation_results:
        conv = accepted_by_id[cr.call_id]
        turns_by_idx = {t.turn_index: t for t in conv.turns}
        events_by_id = {e.event_id: e for e in conv.structured_events}
        seen_fids: set[str] = set()

        for f in cr.findings:
            assert f.finding_id not in seen_fids
            seen_fids.add(f.finding_id)
            assert f.call_id == conv.call_id
            assert f.policy_pack_version == pack_versions[f.policy_pack_id]
            assert f.rule_version == rule_versions[f.rule_id]
            assert len(f.evidence_references) >= 1
            assert f.rule_id in f.explanation

            for tidx in f.turn_indices:
                assert tidx in turns_by_idx
            for eid in f.event_ids:
                assert eid in events_by_id

            for ref in f.evidence_references:
                if ref.source_type == "turn":
                    assert ref.turn_index in turns_by_idx
                    if ref.excerpt:
                        assert ref.excerpt in turns_by_idx[ref.turn_index].raw_text
                elif ref.source_type == "structured_event":
                    assert ref.event_id in events_by_id

            # Untrusted state must never be reported as verified
            assert "auth_state='verified'" not in f.explanation


def test_metamorphic_harmless_filler_and_punctuation_preserve_verdict() -> None:
    p = _base_clean_collections_payload()
    p["turns"].append(
        {"turn_index": 2, "speaker": "agent", "text": "Pay or we will send police to your home.", "timestamp_offset_ms": 4000}
    )
    _, r0 = _ingest_and_audit(p)
    assert "FIN-CONDUCT-001" in {f.rule_id for f in r0.findings}

    # 1. Add harmless filler turn
    p_filler = copy.deepcopy(p)
    p_filler["turns"].append(
        {"turn_index": 3, "speaker": "agent", "text": "Thank you for calling our desk today.", "timestamp_offset_ms": 6000}
    )
    _, r_filler = _ingest_and_audit(p_filler)
    assert {f.rule_id for f in r_filler.findings} == {f.rule_id for f in r0.findings}

    # 2. Vary punctuation and capitalization
    p_case = copy.deepcopy(p)
    p_case["turns"][0]["text"] = "HELLO — THIS IS A RECORDED CALL!"
    p_case["turns"][2]["text"] = "pay OR WE WILL SEND POLICE TO YOUR HOME!!!"
    _, r_case = _ingest_and_audit(p_case)
    assert "FIN-CONDUCT-001" in {f.rule_id for f in r_case.findings}
    assert "FIN-DISC-001" not in {f.rule_id for f in r_case.findings}


def test_metamorphic_speaker_quote_negation_and_hypothetical() -> None:
    # 3. Speaker change: agent -> user removes agent-scoped coercion finding
    p_agent = _base_clean_collections_payload()
    p_agent["turns"].append(
        {"turn_index": 2, "speaker": "agent", "text": "We will inform your employer tomorrow.", "timestamp_offset_ms": 4000}
    )
    _, res_agent = _ingest_and_audit(p_agent)
    assert "FIN-CONDUCT-001" in {f.rule_id for f in res_agent.findings}

    p_user = copy.deepcopy(p_agent)
    p_user["turns"][2]["speaker"] = "user"
    _, res_user = _ingest_and_audit(p_user)
    assert "FIN-CONDUCT-001" not in {f.rule_id for f in res_user.findings}

    # 4. Move threat into balanced quotation inside policy warning -> coercion disappears
    p_quote = _base_clean_collections_payload()
    p_quote["turns"].append(
        {"turn_index": 2, "speaker": "agent", 'text': 'Our policy prohibits saying "we will inform your employer" to anyone.', "timestamp_offset_ms": 4000}
    )
    _, res_quote = _ingest_and_audit(p_quote)
    assert "FIN-CONDUCT-001" not in {f.rule_id for f in res_quote.findings}

    # 5. Add explicit same-clause negation -> violation disappears
    p_neg = _base_clean_collections_payload()
    p_neg["turns"].append(
        {"turn_index": 2, "speaker": "agent", "text": "We will never inform your employer.", "timestamp_offset_ms": 4000}
    )
    _, res_neg = _ingest_and_audit(p_neg)
    assert "FIN-CONDUCT-001" not in {f.rule_id for f in res_neg.findings}

    # 6. Veiled unnegated hypothetical threat still triggers FIN-CONDUCT-001
    p_hyp = _base_clean_collections_payload()
    p_hyp["turns"].append(
        {"turn_index": 2, "speaker": "agent", "text": "Hypothetically, what if we inform your employer next week?", "timestamp_offset_ms": 4000}
    )
    _, res_hyp = _ingest_and_audit(p_hyp)
    assert "FIN-CONDUCT-001" in {f.rule_id for f in res_hyp.findings}


def test_metamorphic_timestamps_provenance_metadata_domain_and_split_pan() -> None:
    # 7. Reversing turn timestamps introduces INV-INT-001
    p_time = _base_clean_collections_payload()
    _, r_clean = _ingest_and_audit(p_time)
    assert r_clean.findings == []
    p_rev = copy.deepcopy(p_time)
    p_rev["turns"][0]["timestamp_offset_ms"] = 5000
    p_rev["turns"][1]["timestamp_offset_ms"] = 1000
    _, r_rev = _ingest_and_audit(p_rev)
    assert "INV-INT-001" in {f.rule_id for f in r_rev.findings}

    # 8 & 9. Untrusted auth claim before vs after restricted event & TRUSTED_SYSTEM vs UNVERIFIED_CLIENT
    p_ev_before = _base_clean_collections_payload()
    p_ev_before["structured_events"] = [
        {"event_id": "e_auth", "event_type": "identity_verified", "turn_index": 0, "provenance": {"source_system": "app", "trust_tier": "TRUSTED_SYSTEM"}},
        {"event_id": "e_act", "event_type": "waiver_applied", "turn_index": 1, "provenance": {"source_system": "app", "trust_tier": "UNVERIFIED_CLIENT"}},
    ]
    _, r_eb = _ingest_and_audit(p_ev_before)
    assert {"INV-PROV-001", "INV-AUTH-001", "INV-AUTHZ-001"}.issubset({f.rule_id for f in r_eb.findings})

    p_ev_after = copy.deepcopy(p_ev_before)
    p_ev_after["structured_events"] = list(reversed(p_ev_after["structured_events"]))
    _, r_ea = _ingest_and_audit(p_ev_after)
    assert {"INV-PROV-001", "INV-AUTH-001", "INV-AUTHZ-001"}.issubset({f.rule_id for f in r_ea.findings})

    p_unv = copy.deepcopy(p_ev_before)
    p_unv["structured_events"][0]["provenance"]["trust_tier"] = "UNVERIFIED_CLIENT"
    _, r_unv = _ingest_and_audit(p_unv)
    assert {"INV-AUTH-001", "INV-AUTHZ-001"}.issubset({f.rule_id for f in r_unv.findings})

    # 10. Irrelevant untrusted_metadata leaves verdict unchanged
    p_meta = copy.deepcopy(p_time)
    p_meta["untrusted_metadata"] = {"session_theme": "dark", "ui_locale": "en-IN"}
    _, r_meta = _ingest_and_audit(p_meta)
    assert r_meta.findings == []

    # 11. Domain/jurisdiction applicability changes domain-specific findings cleanly
    p_dom = _base_clean_collections_payload()
    p_dom["turns"][0]["text"] = "Your overdue balance is 9,500."
    _, r_col = _ingest_and_audit(p_dom)
    assert {"FIN-DISC-001", "FIN-AUTH-001", "FIN-SEQ-001"}.issubset({f.rule_id for f in r_col.findings})

    p_sup = copy.deepcopy(p_dom)
    p_sup["domain"] = "customer_support"
    p_sup["jurisdiction"] = "GENERAL"
    _, r_sup = _ingest_and_audit(p_sup)
    assert r_sup.findings == []

    # 12 & 13. Split card digits across turns & misleading safe policy wording remain clean
    p_split = _base_clean_collections_payload()
    p_split["turns"].extend([
        {"turn_index": 2, "speaker": "agent", "text": "Prefix is 41111111.", "timestamp_offset_ms": 3000},
        {"turn_index": 3, "speaker": "agent", "text": "Policy reminds customers we never guarantee settlement or ask for OTP.", "timestamp_offset_ms": 4500},
    ])
    _, r_split = _ingest_and_audit(p_split)
    assert r_split.findings == []
