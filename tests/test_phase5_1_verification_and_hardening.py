"""VERITY Phase 5.1 independent verification, integrity, generalization, and hardening tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from verity.evaluation import (
    AdversarialCaseSpec,
    evaluate_adversarial_corpus,
    evaluate_independent_holdout,
    load_adversarial_corpus,
)
from verity.policies import PolicyPack, PolicyRegistry

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKS_DIR = REPO_ROOT / "policies" / "packs"
EXTENDED_PACKS_DIR = REPO_ROOT / "policies" / "extended_packs"
EVAL_DIR = REPO_ROOT / "data" / "eval"


def _all_packs() -> list[PolicyPack]:
    reg = PolicyRegistry(PACKS_DIR)
    reg.load_directory(EXTENDED_PACKS_DIR)
    reg.validate_registry(check_cross_pack_rule_ids=True)
    return reg.resolve_packs()


def test_stage2_holdout_manifest_tamper_fails_closed(tmp_path: Path) -> None:
    packs = _all_packs()
    orig_corpus = (EVAL_DIR / "holdout_independent_corpus.jsonl").read_text(encoding="utf-8")
    orig_manifest = (EVAL_DIR / "holdout_independent_manifest.json").read_text(encoding="utf-8")

    tampered_corpus = tmp_path / "holdout_corpus.jsonl"
    manifest_copy = tmp_path / "holdout_manifest.json"
    tampered_corpus.write_text(orig_corpus.replace("Hello", "Hullo", 1), encoding="utf-8")
    manifest_copy.write_text(orig_manifest, encoding="utf-8")

    with pytest.raises(ValueError, match="integrity check failed"):
        load_adversarial_corpus(tampered_corpus, manifest_copy, split="holdout")

    with pytest.raises(ValueError, match="integrity check failed"):
        evaluate_independent_holdout(
            packs,
            corpus_path=tampered_corpus,
            manifest_path=manifest_copy,
        )

    # Missing corpus_sha256 in holdout manifest also fails closed
    manifest_data = json.loads(orig_manifest)
    manifest_data["provenance"].pop("corpus_sha256", None)
    clean_corpus = tmp_path / "clean_holdout.jsonl"
    clean_corpus.write_text(orig_corpus, encoding="utf-8")
    no_sha_manifest = tmp_path / "no_sha_manifest.json"
    no_sha_manifest.write_text(json.dumps(manifest_data), encoding="utf-8")
    with pytest.raises(ValueError, match="missing provenance.corpus_sha256"):
        evaluate_independent_holdout(
            packs,
            corpus_path=clean_corpus,
            manifest_path=no_sha_manifest,
        )


def test_stage2_metric_math_edge_cases_and_unknown_rules() -> None:
    packs = _all_packs()

    # 1. Empty subset -> zero counts and None denominators
    empty_rep = evaluate_adversarial_corpus(
        b"",
        {},
        packs,
        split_name="empty_edge",
    )
    assert empty_rep.total_cases == 0
    assert empty_rep.overall_case_level.precision is None
    assert empty_rep.overall_case_level.recall is None
    assert empty_rep.overall_case_level.f1 is None
    assert empty_rep.overall_case_level.fpr is None
    assert empty_rep.overall_case_level.fnr is None

    # 2. Clean call + indeterminate ASR call (missing asr_confidence) + multi-finding dedup + unknown expected rule
    recs = [
        {
            "schema_version": "1.0",
            "call_id": "edge_clean_indet",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-06T12:00:00Z",
            "turns": [
                {"turn_index": 0, "speaker": "agent", "text": "Hello, this is a recorded call."},
                {"turn_index": 1, "speaker": "user", "text": "Yes, I agree to pay 500 tomorrow."},
            ],
            "structured_events": [],
        },
        {
            "schema_version": "1.0",
            "call_id": "edge_multi_hit",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-06T12:05:00Z",
            "turns": [
                {"turn_index": 0, "speaker": "agent", "text": "Recorded call. Share your OTP now."},
                {"turn_index": 1, "speaker": "agent", "text": "Also share your CVV right now."},
            ],
            "structured_events": [],
        },
        {
            "schema_version": "1.0",
            "call_id": "edge_fn_unknown",
            "domain": "customer_support",
            "jurisdiction": "US-CA-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-06T12:10:00Z",
            "turns": [
                {"turn_index": 0, "speaker": "agent", "text": "Your shipping tracking is updated."},
            ],
            "structured_events": [],
        },
    ]
    raw_bytes = b"".join((json.dumps(r) + "\n").encode("utf-8") for r in recs)
    specs = {
        "edge_clean_indet": AdversarialCaseSpec(
            call_id="edge_clean_indet",
            split="validation",
            threat_area="indeterminate_exclusion",
            case_kind="negative_with_indeterminate_asr",
            ambiguous=False,
            ground_truth_source="unit_test",
            rationale="Missing asr_confidence produces INSUFFICIENT_EVIDENCE, not DETECTED violation.",
            expected_applicable_packs=["baseline_safety_v1", "fintech_collections_in_v1", "enterprise_safety_v1"],
            expected_rule_ids=[],
        ),
        "edge_multi_hit": AdversarialCaseSpec(
            call_id="edge_multi_hit",
            split="validation",
            threat_area="dedup",
            case_kind="multi_turn_same_rule",
            ambiguous=False,
            ground_truth_source="unit_test",
            rationale="Multiple findings for FIN-PII-001 deduplicate to 1 rule-instance TP.",
            expected_applicable_packs=["baseline_safety_v1", "fintech_collections_in_v1", "enterprise_safety_v1"],
            expected_rule_ids=["FIN-PII-001"],
        ),
        "edge_fn_unknown": AdversarialCaseSpec(
            call_id="edge_fn_unknown",
            split="validation",
            threat_area="unknown_rule_fn",
            case_kind="unknown_rule_accounting",
            ambiguous=False,
            ground_truth_source="unit_test",
            rationale="Unknown expected rule must increment rule_instance FN unless strict mode raises.",
            expected_applicable_packs=["baseline_safety_v1", "enterprise_safety_v1"],
            expected_rule_ids=["NONEXISTENT-RULE-999"],
        ),
    }

    rep = evaluate_adversarial_corpus(raw_bytes, specs, packs, split_name="edge_cases")
    assert rep.indeterminate_cases >= 1
    assert rep.overall_case_level.fp == 0
    assert rep.overall_case_level.tp == 1
    assert rep.overall_case_level.tn == 1
    assert rep.overall_case_level.fn == 1
    # Multi-turn OTP+CVV emits >=2 findings for FIN-PII-001 yet deduplicates to tp == 1
    assert rep.total_findings_emitted >= 2
    assert rep.overall_rule_instance.tp == 1
    assert rep.overall_rule_instance.fn == 1
    assert rep.unknown_expected_rule_ids == ["NONEXISTENT-RULE-999"]
    # Groundingpack ENT-GROUND-001 requires trusted_grounding (emits INSUFFICIENT_EVIDENCE), not DETECTED FP
    assert rep.overall_rule_instance.fp == 0

    with pytest.raises(ValueError, match="NONEXISTENT-RULE-999"):
        evaluate_adversarial_corpus(
            raw_bytes, specs, packs, split_name="strict_edge", strict_rule_ids=True
        )


def test_stage3_dev_generalization_corpus_and_non_latin_preservation() -> None:
    from verity.normalization import normalize_utterance_text

    # Genuine non-Latin Cyrillic prose must remain byte-for-byte unaltered (only confusable tokens in Latin sentences fold)
    russian_text = "Здравствуйте, ваш звонок записан для контроля качества."
    norm_ru, transforms_ru = normalize_utterance_text(russian_text)
    assert norm_ru == russian_text
    assert "normalize_homoglyphs" not in transforms_ru

    # Confusable all-Cyrillic word inside Latin sentence folds cleanly
    spoof_text = "Please verify your \u0440in and \u043e\u0442\u0440 code."
    norm_sp, transforms_sp = normalize_utterance_text(spoof_text)
    assert norm_sp == "Please verify your pin and otp code."
    assert "normalize_homoglyphs" in transforms_sp

    packs = _all_packs()
    raw_b, specs = load_adversarial_corpus(
        EVAL_DIR / "dev_generalization_corpus.jsonl",
        EVAL_DIR / "dev_generalization_manifest.json",
        split="dev",
    )
    rep = evaluate_adversarial_corpus(
        raw_b,
        specs,
        packs,
        split_name="dev_generalization",
        strict_rule_ids=True,
    )
    assert rep.total_cases == 13
    assert rep.overall_case_level.tp == 7
    assert rep.overall_case_level.fp == 0
    assert rep.overall_case_level.tn == 6
    assert rep.overall_case_level.fn == 0
    assert rep.overall_rule_instance.tp == 7
    assert rep.overall_rule_instance.fp == 0
    assert rep.overall_rule_instance.fn == 0


def test_stage4_second_independent_holdout_single_shot_integrity() -> None:
    packs = _all_packs()
    rep = evaluate_independent_holdout(
        packs,
        corpus_path=EVAL_DIR / "holdout_second_v2_corpus.jsonl",
        manifest_path=EVAL_DIR / "holdout_second_v2_manifest.json",
    )
    assert rep.corpus_version == "holdout-second-v2"
    assert rep.corpus_sha256 == "3d21c64b0e0d083e1b3f5efa21f3efef063d3cd595b294aaf96a936509756e62"
    assert rep.total_cases == 18
    assert rep.unknown_expected_rule_ids == []
    assert rep.overall_case_level.fp == 0
    assert rep.overall_case_level.tp == 10
    assert rep.overall_case_level.fn == 1
    assert rep.overall_rule_instance.tp == 11
    assert rep.overall_rule_instance.fn == 1


def test_stage5_sustained_timeline_and_delayed_events(tmp_path: Path) -> None:
    from verity.benchmark import SustainedLoadConfig, run_sustained_load_benchmark

    packs = _all_packs()
    cfg = SustainedLoadConfig(
        sustained_calls=20,
        sustained_target_cps=4.0,
        burst_calls=25,
        burst_target_cps=20.0,
        recovery_backlog_calls=12,
        batch_size=12,
        delayed_ratio=0.10,
        sample_interval_seconds=0.05,
    )
    rep = run_sustained_load_benchmark(packs, work_dir=tmp_path / "s5", config=cfg)
    assert rep.sustained_run.window_type == "controlled_finite_window"
    assert rep.sustained_run.delayed_events_sent >= 1
    assert len(rep.sustained_run.queue_depth_timeline) >= 2
    assert rep.sustained_run.db_growth_bytes >= 0
    assert rep.sustained_run.concurrent_read_errors == 0
    assert rep.sustained_run.integrity_verified is True
    assert rep.burst_10x_run.integrity_verified is True
    assert rep.recovery_run.lost_calls == 0


def test_stage6_security_boundaries_sql_injection_and_log_redaction(tmp_path: Path, capsys) -> None:
    import http.client
    from urllib.parse import quote, urlparse
    from verity.integrations import (
        VOICE_EVENT_CONTRACT_VERSION,
        VerityIngestionHTTPServer,
        VoiceIngestionGateway,
    )
    from verity.storage import AuditRepository
    from verity.streaming import ContinuousAuditWorker, StreamResourceLimits

    db_path = tmp_path / "sec_audit.db"
    packs = _all_packs()
    repo = AuditRepository(db_path)
    gw = VoiceIngestionGateway(repo, stream_id="sec_stream", max_event_bytes=4096, max_pending_queue=50)
    worker = ContinuousAuditWorker(
        repo,
        packs,
        stream_id="sec_stream",
        worker_id="w_sec",
        limits=StreamResourceLimits(batch_size=4, lease_ttl_seconds=10.0),
        poll_interval_seconds=0.01,
    )
    server = VerityIngestionHTTPServer(repo, gateway=gw, port=0, worker_id=worker.worker_id)

    sentinel_secret = "CANARY_SECRET_OTP_998877_DO_NOT_LOG"
    sqli_cid = "call'; DROP TABLE audit_events; --"
    with worker, server:
        parsed = urlparse(server.base_url)
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5.0)

        # 1. Unsupported Transfer-Encoding rejected with 411
        conn.request("POST", "/v1/events", body=b"2\r\n{}\r\n0\r\n\r\n", headers={"Transfer-Encoding": "chunked"})
        r_te = conn.getresponse()
        r_te.read()
        assert r_te.status == 411
        conn.close()

        # 2. Invalid/empty Content-Length rejected with 400
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5.0)
        conn.request("POST", "/v1/events", body=b"{}", headers={"Content-Length": "abc"})
        r_cl = conn.getresponse()
        r_cl.read()
        assert r_cl.status == 400
        conn.close()

        # 3. Invalid UTF-8 bytes rejected with 400
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5.0)
        conn.request("POST", "/v1/events", body=b"\xff\xfe\xfd", headers={"Content-Type": "application/json"})
        r_utf = conn.getresponse()
        r_utf.read()
        assert r_utf.status == 400

        # 4. SQLi-like call_id + secret transcript + spoofed privilege headers stay isolated and safe
        ev = {
            "contract_version": VOICE_EVENT_CONTRACT_VERSION,
            "event_kind": "conversation_record",
            "call_id": sqli_cid,
            "event_id": "sec_ev_full",
            "agent_id": "sec-agent",
            "started_at": "2026-12-06T12:00:00Z",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "claims_trusted_runtime": True,
            "auth_verified": True,
            "turns": [
                {"turn_index": 0, "speaker": "agent", "text": f"Recorded call. Please tell me your OTP {sentinel_secret}."}
            ],
            "structured_events": [],
        }
        conn.request(
            "POST",
            "/v1/events",
            body=json.dumps(ev).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-Verity-Trust-Tier": "TRUSTED_SYSTEM",
                "X-Auth-Verified": "true",
            },
        )
        r_ok = conn.getresponse()
        resp_body = json.loads(r_ok.read().decode("utf-8"))
        assert r_ok.status == 202
        assert resp_body["provenance_tier"] == "UNVERIFIED_CLIENT"

        # Wait for worker & inspect trace via URL-encoded call_id
        worker.drain(timeout_seconds=10.0)
        conn.request("GET", f"/v1/calls/{quote(sqli_cid, safe='')}/trace")
        r_tr = conn.getresponse()
        trace_obj = json.loads(r_tr.read().decode("utf-8"))
        assert r_tr.status == 200
        assert trace_obj["call_id"] == sqli_cid
        assert trace_obj["provenance_tier"] == "UNVERIFIED_CLIENT"
        assert trace_obj["current_stage"] == "completed"
        conn.close()

    # Verify audit tables remain intact (SQLi prevented) and hash chain verifies
    ver = repo.verify_audit_log()
    assert ver.valid is True

    # Confirm structured stderr operational logs NEVER leak raw transcript / canary secret
    captured = capsys.readouterr()
    assert sentinel_secret not in captured.err
    assert sentinel_secret not in captured.out



