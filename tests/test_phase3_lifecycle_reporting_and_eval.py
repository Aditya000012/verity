"""Comprehensive Phase 3 tests: lifecycle state machine, reporting/CSV/JSON, verifier, metamorphic & benchmarks."""

from __future__ import annotations

import copy
import csv
import io
import json
from pathlib import Path

import orjson
import pytest

from verity import cli
from verity.benchmark import WorkloadConfig, run_extended_system_benchmark
from verity.detection import TrustedGroundingContext, audit_batch, audit_conversation
from verity.evaluation import build_phase3_procedural_corpus, evaluate_adversarial_corpus
from verity.ingestion import validate_and_ingest_bytes
from verity.normalization import normalize_conversation
from verity.policies import PolicyPack, PolicyRegistry
from verity.storage import (
    AuditLifecycleState,
    AuditRepository,
    InvalidLifecycleTransitionError,
    StorageConflictError,
    build_audit_report,
    export_audit_report_json,
    export_findings_csv,
    run_audited_submission,
    write_transaction,
)
from verity.streaming import StreamResourceLimits, stream_jsonl_file

PACKS_DIR = Path(__file__).resolve().parent.parent / "policies" / "packs"
EXTENDED_PACKS_DIR = Path(__file__).resolve().parent.parent / "policies" / "extended_packs"
SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"


def _all_three_packs() -> list[PolicyPack]:
    reg = PolicyRegistry(PACKS_DIR)
    reg.load_directory(EXTENDED_PACKS_DIR)
    reg.validate_registry(check_cross_pack_rule_ids=True)
    return reg.resolve_packs()


def test_lifecycle_transitions_crash_recovery_replay_and_verifier(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    db_path = tmp_path / "lifecycle.db"
    repo = AuditRepository(db_path)
    raw_bytes = (SAMPLES_DIR / "phase2_eval_suite.jsonl").read_bytes()

    # 1. Crash during EVALUATED stage leaves zero committed audit_runs and interrupted lifecycle state
    with pytest.raises(RuntimeError, match="Simulated interruption"):
        run_audited_submission(
            raw_bytes,
            packs,
            repo=repo,
            submission_id="sub_crash_recover",
            source_name="phase2_eval_suite.jsonl",
            simulate_crash_at_stage="evaluated",
        )
    assert repo.list_audit_runs() == []
    lc_int = repo.get_audit_lifecycle_record("sub_crash_recover")
    assert lc_int is not None
    assert lc_int.state == AuditLifecycleState.INTERRUPTED

    # 2. Recover cleanly using same submission_id & fingerprint -> reaches COMPLETED
    res_rec = run_audited_submission(
        raw_bytes,
        packs,
        repo=repo,
        submission_id="sub_crash_recover",
        source_name="phase2_eval_suite.jsonl",
    )
    assert res_rec.replayed is False
    assert res_rec.lifecycle.state == AuditLifecycleState.COMPLETED
    assert res_rec.lifecycle.attempt_count == 2
    states_trace = [h.to_state for h in res_rec.lifecycle.history]
    assert AuditLifecycleState.RECOVERABLE in states_trace
    assert states_trace[-2:] == [AuditLifecycleState.PERSISTING, AuditLifecycleState.COMPLETED]

    # 3. Replay (simulating caller retry after commit/ack drop) -> idempotent, zero duplicate runs
    res_replay = run_audited_submission(
        raw_bytes,
        packs,
        repo=repo,
        submission_id="sub_crash_recover",
        source_name="phase2_eval_suite.jsonl",
    )
    assert res_replay.replayed is True
    assert res_replay.lifecycle.audit_id == res_rec.lifecycle.audit_id
    assert len(repo.list_audit_runs()) == 1

    # 4. Conflicting replay (different payload under same submission_id) -> rejected
    with pytest.raises(StorageConflictError, match="Conflicting replay"):
        run_audited_submission(
            raw_bytes + b"\n",
            packs,
            repo=repo,
            submission_id="sub_crash_recover",
            source_name="phase2_eval_suite.jsonl",
        )

    # 5. Impossible lifecycle transitions rejected fail-closed (with valid active owner + terminal guard)
    from verity.storage import validate_lifecycle_transition

    with pytest.raises(InvalidLifecycleTransitionError):
        validate_lifecycle_transition(AuditLifecycleState.COMPLETED, AuditLifecycleState.FAILED)

    illegal_lc, _ = repo.claim_audit_lifecycle(
        submission_id="sub_illegal_tx",
        request_fingerprint="fp_illegal",
        source_name="illegal.jsonl",
        owner_token="tok_illegal",
    )
    with pytest.raises(InvalidLifecycleTransitionError):
        repo.transition_audit_lifecycle(
            "sub_illegal_tx",
            AuditLifecycleState.COMPLETED,
            owner_token="tok_illegal",
            expected_fence_epoch=illegal_lc.fence_epoch,
        )

    # 6. Hash-chain + lifecycle verification passes, and detects tampering
    ver_ok = repo.verify_audit_log()
    assert ver_ok.valid is True
    assert "audit_lifecycle_runs" in ver_ok.verified_subsystems
    assert "not privileged-admin immutable" in ver_ok.trust_boundary_note

    with write_transaction(db_path) as conn:
        conn.execute(
            "UPDATE audit_lifecycle_runs SET state = 'completed_with_errors' WHERE submission_id = ?;",
            ("sub_crash_recover",),
        )
    ver_bad = repo.verify_audit_log()
    assert ver_bad.valid is False
    assert ver_bad.failure_category == "LIFECYCLE_MISMATCH"


def test_filtered_retrieval_pagination_and_json_csv_reporting(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    db_path = tmp_path / "reporting.db"
    repo = AuditRepository(db_path)
    raw_bytes = (SAMPLES_DIR / "phase2_eval_suite.jsonl").read_bytes()

    exec_res = run_audited_submission(
        raw_bytes,
        packs,
        repo=repo,
        submission_id="sub_report_01",
        source_name="phase2_eval_suite.jsonl",
    )
    aid = exec_res.lifecycle.audit_id
    assert aid is not None

    # Paginated run queries & filters
    runs_all, total_runs = repo.query_audit_runs(limit=10, offset=0, policy_pack_id="fintech_collections_in_v1")
    assert total_runs == 1
    assert runs_all[0].audit_id == aid

    crit_findings, crit_total = repo.query_findings(audit_id=aid, severity="critical")
    assert crit_total > 0 and all(f.severity.value == "critical" for f in crit_findings)

    rule_findings, rule_total = repo.query_findings(audit_id=aid, rule_id="FIN-PII-001")
    assert rule_total == 3 and all(f.rule_id == "FIN-PII-001" for f in rule_findings)

    conv_res = repo.get_conversation_audit_result(aid, "eval_07_sensitive_data_exposure")
    assert conv_res is not None and len(conv_res.findings) >= 2
    ev_map = repo.get_evidence_references(aid)
    assert len(ev_map) > 0

    # Complete JSON + CSV report generated strictly from persisted SQLite data
    report = build_audit_report(repo, aid, include_integrity=True)
    assert report.audit_id == aid
    assert report.lifecycle_state == "completed"
    assert report.outcome_counts.total_findings == 20
    assert report.integrity_verification is not None and report.integrity_verification.valid is True
    assert len(report.rule_applicability) == 2

    json_str = export_audit_report_json(report)
    parsed_json = orjson.loads(json_str)
    assert parsed_json["outcome_counts"]["total_findings"] == 20

    csv_str = export_findings_csv(report)
    rows = list(csv.DictReader(io.StringIO(csv_str)))
    assert len(rows) == 20
    assert all(r["audit_id"] == aid and r["integrity_valid"] == "true" for r in rows)

    # CLI --show-audit --export-json --export-csv
    out_json = tmp_path / "exports" / "audit.json"
    out_csv = tmp_path / "exports" / "findings.csv"
    rc = cli.main(
        [
            "--show-audit",
            aid,
            "--db",
            str(db_path),
            "--export-json",
            str(out_json),
            "--export-csv",
            str(out_csv),
        ]
    )
    assert rc == 0
    assert out_json.exists() and out_csv.exists()


def test_phase3_procedural_evaluation_metrics_and_metamorphic_properties(tmp_path: Path) -> None:
    packs = _all_three_packs()
    bundle = build_phase3_procedural_corpus(seed=20261207)

    rep = evaluate_adversarial_corpus(
        bundle.raw_bytes,
        bundle.specs_by_call_id,
        packs,
        split_name="phase3_procedural",
        corpus_version=bundle.corpus_version,
        seed=bundle.seed,
        corpus_sha256=bundle.corpus_sha256,
        trusted_grounding_by_call=bundle.grounding_by_call,
    )
    assert rep.corpus_version == "phase3-proc-v1"
    assert rep.seed == 20261207
    assert rep.overall_case_level.fp == 0
    assert rep.overall_case_level.fn == 0
    assert rep.overall_rule_instance.f1 == 1.0
    assert rep.excluded_inapplicable_rule_cells > 0
    assert rep.indeterminate_rule_cells > 0
    assert rep.indeterminate_cases >= 1
    assert "must not be presented as proof of production real-world accuracy" in rep.synthetic_disclaimer

    # Metamorphic property: adding inapplicable pack does not change applicable rule metrics
    inapplicable_pack = packs[0].model_copy(
        update={
            "pack_id": "synthetic_maritime_pack_v1",
            "domain": "maritime_shipping",
            "jurisdiction": "AQ-AN",
            "rules": [
                packs[0].rules[0].model_copy(update={"rule_id": "MAR-001"})
            ],
        }
    )
    rep_with_inapp = evaluate_adversarial_corpus(
        bundle.raw_bytes,
        bundle.specs_by_call_id,
        [*packs, inapplicable_pack],
        split_name="phase3_with_inapp",
        trusted_grounding_by_call=bundle.grounding_by_call,
    )
    assert rep_with_inapp.overall_rule_instance.tp == rep.overall_rule_instance.tp
    assert rep_with_inapp.overall_rule_instance.tn == rep.overall_rule_instance.tn
    assert rep_with_inapp.overall_rule_instance.f1 == rep.overall_rule_instance.f1

    # Metamorphic property: reordering independent conversations preserves each call's exact verdicts
    lines = [ln for ln in bundle.raw_bytes.splitlines() if ln.strip()]
    reversed_bytes = b"\n".join(reversed(lines)) + b"\n"
    val_orig = validate_and_ingest_bytes(bundle.raw_bytes, source_name="orig.jsonl", normalizer=normalize_conversation)
    val_rev = validate_and_ingest_bytes(reversed_bytes, source_name="rev.jsonl", normalizer=normalize_conversation)
    b_orig = audit_batch(val_orig, packs, trusted_grounding_by_call=bundle.grounding_by_call)
    b_rev = audit_batch(val_rev, packs, trusted_grounding_by_call=bundle.grounding_by_call)
    map_orig = {cr.call_id: (cr.status, [f.rule_id for f in cr.findings]) for cr in b_orig.conversation_results}
    map_rev = {cr.call_id: (cr.status, [f.rule_id for f in cr.findings]) for cr in b_rev.conversation_results}
    assert map_orig == map_rev

    # Metamorphic property: missing evidence produces indeterminate outcome, NEVER clean
    bare_conv = val_orig.accepted[0].conversation.model_copy(
        update={
            "turns": [
                t.model_copy(update={"asr_confidence": None, "raw_text": "Yes, balance 1000."})
                if t.speaker.value == "user"
                else t
                for t in val_orig.accepted[0].conversation.turns
            ]
        }
    )
    bare_res = audit_conversation(bare_conv, packs, trusted_grounding=None)
    assert bare_res.outcome_classification == "insufficient_evidence"

    # Metamorphic property: stream replay idempotency produces zero duplicate findings
    s_file = tmp_path / "meta_stream.jsonl"
    s_file.write_bytes(bundle.raw_bytes)
    s_db = tmp_path / "meta_stream.db"
    r1 = stream_jsonl_file(
        s_file,
        packs,
        db_path=s_db,
        stream_id="meta_s",
        limits=StreamResourceLimits(batch_size=5),
        trusted_grounding_by_call=bundle.grounding_by_call,
    )
    r2 = stream_jsonl_file(
        s_file,
        packs,
        db_path=s_db,
        stream_id="meta_s",
        resume=True,
        verify=True,
        trusted_grounding_by_call=bundle.grounding_by_call,
    )
    assert r1.status == "completed" and r2.status == "already_completed"
    assert r2.verification is not None and r2.verification.valid is True


def test_extended_system_benchmark_runner_and_recovery_metrics(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    cfg = WorkloadConfig(size=40, batch_size=20, seed=99)
    ext = run_extended_system_benchmark(
        cfg,
        packs,
        work_dir=tmp_path / "bench",
        include_streaming=True,
        include_recovery=True,
        include_concurrency=True,
    )
    assert {
        "ingestion",
        "normalization",
        "reconstruction",
        "evaluation",
        "persistence",
        "verification",
        "streaming_end_to_end",
        "end_to_end",
    }.issubset(set(ext.stages))
    assert ext.recovery is not None
    assert ext.recovery.total_records == 40
    assert ext.recovery.duplicate_audits == 0
    assert ext.recovery.final_chain_valid is True
    assert ext.capacity_analysis["target_daily_calls"] == 100_000
    assert ext.capacity_analysis["headroom_vs_daily_avg_x"] > 1.0
    assert len(ext.concurrency) == 3
