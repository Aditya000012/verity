"""Comprehensive Phase 5 tests: voice contracts, HTTP boundary, continuous worker, traceability, holdout & load."""

from __future__ import annotations

import json
from pathlib import Path
import time
from urllib import error as urllib_error, request as urllib_request

import pytest

from verity import cli
from verity.benchmark import SustainedLoadConfig, run_sustained_load_benchmark
from verity.evaluation import evaluate_independent_holdout
from verity.ingestion import TrustTier
from verity.integrations import (
    VOICE_EVENT_CONTRACT_VERSION,
    AdapterValidationError,
    LocalWebhookTelephonyAdapter,
    SimulatedVoiceProducer,
    VerityIngestionHTTPServer,
    VoiceEventContract,
    VoiceIngestionGateway,
    build_sample_voice_call_events,
)
from verity.observability import collect_operational_metrics
from verity.policies import PolicyPack, PolicyRegistry
from verity.storage import (
    AuditRepository,
    CallTraceStage,
    write_transaction,
)
from verity.streaming import (
    ContinuousAuditWorker,
    IncompleteConversationPolicy,
    StreamBackpressureError,
    StreamResourceLimits,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKS_DIR = REPO_ROOT / "policies" / "packs"
EXTENDED_PACKS_DIR = REPO_ROOT / "policies" / "extended_packs"
EVAL_DIR = REPO_ROOT / "data" / "eval"


def _all_packs() -> list[PolicyPack]:
    reg = PolicyRegistry(PACKS_DIR)
    reg.load_directory(EXTENDED_PACKS_DIR)
    reg.validate_registry(check_cross_pack_rule_ids=True)
    return reg.resolve_packs()


def test_provider_neutral_contract_adapter_and_spoof_isolation() -> None:
    adapter = LocalWebhookTelephonyAdapter()
    contract = adapter.translate(
        {
            "event": "call.utterance",
            "call_id": "wh_call_1",
            "webhook_event_id": "wh_ev_1",
            "timestamp": "2026-12-06T10:00:00Z",
            "role": "customer",
            "utterance_index": 0,
            "transcript": "Checking my payment due date.",
            "asr_score": 0.94,
            "claims_trusted_runtime": True,
        },
        headers={"X-Verity-Trust-Tier": "TRUSTED_SYSTEM", "X-Auth-Verified": "true"},
    )
    assert contract.contract_version == VOICE_EVENT_CONTRACT_VERSION
    eff = contract.enforce_boundary_provenance(boundary_id="test-boundary")
    assert eff.effective_trust_tier == TrustTier.UNVERIFIED_CLIENT
    assert eff.eligible_for_state_elevation is False

    frame = contract.to_stream_frame_dict(claimed_header_claims={"x-verity-trust-tier": "TRUSTED_SYSTEM"})
    assert frame["turn"]["speaker"] == "user"
    assert frame["turn"]["asr_confidence"] == 0.94

    # Invalid/malformed contracts fail closed
    with pytest.raises(AdapterValidationError):
        adapter.translate({"event": "call.unknown", "call_id": "c1", "webhook_event_id": "e1"})
    with pytest.raises(ValueError):
        VoiceEventContract.model_validate(
            {
                "contract_version": "verity-voice-event/v9.9",
                "event_kind": "conversation_completed",
                "call_id": "c1",
                "event_id": "e1",
            }
        )


def test_http_ingestion_continuous_worker_traceability_and_observability(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "continuous_http.db"
    packs = _all_packs()
    repo = AuditRepository(db_path)
    gateway = VoiceIngestionGateway(repo, stream_id="http_live_stream", max_event_bytes=8192, max_pending_queue=200)
    worker = ContinuousAuditWorker(
        repo,
        packs,
        stream_id="http_live_stream",
        worker_id="worker_http_test",
        limits=StreamResourceLimits(batch_size=4, lease_ttl_seconds=10.0),
        poll_interval_seconds=0.01,
    )
    server = VerityIngestionHTTPServer(repo, gateway=gateway, port=0, worker_id=worker.worker_id)

    opener = urllib_request.build_opener(urllib_request.ProxyHandler({}))
    with worker, server:
        producer = SimulatedVoiceProducer(http_base_url=server.base_url)

        # 1. Clean call (delivered out-of-order) + violating spoofed call + explicitly failed call
        res_clean = producer.send_events(
            build_sample_voice_call_events("call_clean_01", violating=False, out_of_order=True)
        )
        assert all(r["http_status"] == 202 for r in res_clean)

        res_viol = producer.send_events(
            build_sample_voice_call_events("call_viol_02", violating=True, spoof_provenance=True),
            headers={"X-Verity-Trust-Tier": "TRUSTED_SYSTEM"},
        )
        assert all(r["http_status"] == 202 and r["provenance_tier"] == "UNVERIFIED_CLIENT" for r in res_viol)

        # Webhook adapter payload for a failed call
        wh_fail = [
            {
                "event": "call.started",
                "call_id": "call_fail_03",
                "webhook_event_id": "wh_f_start",
                "timestamp": "2026-12-06T10:05:00Z",
                "agent_id": "wh-agent",
                "domain": "collections",
                "jurisdiction": "IN-DEMO",
            },
            {
                "event": "call.utterance",
                "call_id": "call_fail_03",
                "webhook_event_id": "wh_f_t0",
                "utterance_index": 0,
                "role": "bot",
                "transcript": "Hello, this is a recorded call.",
            },
            {
                "event": "call.failed",
                "call_id": "call_fail_03",
                "webhook_event_id": "wh_f_end",
                "failure_code": "SIP_RTP_DROP",
                "failure_reason": "Media timeout after turn 0",
            },
        ]
        res_wh = producer.send_events(wh_fail, adapter_name="webhook")
        assert all(r["http_status"] == 202 for r in res_wh)

        # Idempotent retry (200) and conflicting retry (409)
        dup_ev = build_sample_voice_call_events("call_clean_01", violating=False, out_of_order=True)[1]
        r_dup = producer.send_events([dup_ev])[0]
        assert r_dup["http_status"] == 200 and r_dup["disposition"] == "duplicate_idempotent"

        bad_retry = dict(dup_ev)
        bad_retry["text"] = "TAMPERED RETRY TEXT"
        r_conf = producer.send_events([bad_retry])[0]
        assert r_conf["http_status"] == 409 and r_conf["disposition"] == "conflicting_duplicate"

        # Error status codes (400 malformed JSON, 422 invalid contract, 413 oversized)
        for bad_body, expected_code in (
            (b"{bad_json", 400),
            (b'{"event_kind":"transcript_turn","call_id":"x"}', 422),
            (b"{" + b'"x":"a"' * 2000 + b"}", 413),
        ):
            req = urllib_request.Request(
                f"{server.base_url}/v1/events",
                data=bad_body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with pytest.raises(urllib_error.HTTPError) as exc_info:
                opener.open(req, timeout=5.0)
            assert exc_info.value.code == expected_code

        # Leave one incomplete call open to verify graceful stop quarantine handling
        inc_events = build_sample_voice_call_events("call_inc_04", violating=False)[:-1]
        producer.send_events(inc_events)

        worker.drain(timeout_seconds=15.0)

        # Verify HTTP metrics and 10-stage call traceability match SQLite state
        with opener.open(f"{server.base_url}/v1/metrics", timeout=5.0) as resp:
            metrics_http = json.loads(resp.read().decode("utf-8"))
        assert metrics_http["pending_backlog"] == 0
        assert metrics_http["completed_calls"] == 2
        assert metrics_http["duplicate_events"] >= 1
        assert metrics_http["conflicting_duplicates"] >= 1
        assert metrics_http["audit_integrity_status"]["valid"] is True

        with opener.open(f"{server.base_url}/v1/calls/call_viol_02/trace", timeout=5.0) as resp:
            trace_viol = json.loads(resp.read().decode("utf-8"))
        stages = [s["stage"] for s in trace_viol["stage_history"]]
        assert trace_viol["current_stage"] == "completed"
        assert trace_viol["provenance_tier"] == "UNVERIFIED_CLIENT"
        assert CallTraceStage.RECEIVED.value in stages
        assert CallTraceStage.PROVENANCE_VALIDATED.value in stages
        assert CallTraceStage.APPLICABILITY_RESOLVED.value in stages
        assert CallTraceStage.FINDINGS_GENERATED.value in stages
        assert len(trace_viol["finding_ids"]) >= 2

        trace_fail = repo.get_call_trace("call_fail_03")
        assert trace_fail is not None
        assert trace_fail.current_stage == CallTraceStage.FAILED
        assert "SIP_RTP_DROP" in (trace_fail.failure_category or "")

        # Graceful stop with FAIL_QUARANTINE explicitly quarantines incomplete call_inc_04
        worker.stop(graceful=True, incomplete_policy=IncompleteConversationPolicy.FAIL_QUARANTINE)

    trace_inc = repo.get_call_trace("call_inc_04")
    assert trace_inc is not None and trace_inc.current_stage == CallTraceStage.REJECTED

    # CLI --metrics & --trace-call reflect identical persisted truth
    assert cli.main(["--metrics", "--db", str(db_path), "--json"]) == 0
    cli_snap = json.loads(capsys.readouterr().out)
    assert cli_snap["completed_calls"] == 2
    assert cli_snap["worker_status"] == "stopped"

    assert cli.main(["--trace-call", "call_viol_02", "--db", str(db_path), "--json"]) == 0
    cli_trace = json.loads(capsys.readouterr().out)
    assert cli_trace["audit_id"] == trace_viol["audit_id"]

    # Tampering call_trace_lifecycle caught symmetrically by verify_audit_log()
    with write_transaction(db_path) as conn:
        conn.execute(
            "UPDATE call_trace_lifecycle SET current_stage = 'failed' WHERE call_id = 'call_viol_02';"
        )
    ver_bad = repo.verify_audit_log()
    assert ver_bad.valid is False
    assert ver_bad.failure_category == "CALL_TRACE_MISMATCH"


def test_worker_crash_recovery_backpressure_and_no_false_completion(tmp_path: Path) -> None:
    db_path = tmp_path / "worker_recovery.db"
    packs = _all_packs()
    repo = AuditRepository(db_path)
    gw = VoiceIngestionGateway(repo, stream_id="rec_stream", max_pending_queue=12)

    events_c1 = build_sample_voice_call_events("rec_c1", violating=True)
    events_c2 = build_sample_voice_call_events("rec_c2", violating=False)
    for ev in events_c1 + events_c2[:4]:
        gw.submit_payload(ev)

    # Queue saturation fails closed with StreamBackpressureError
    with pytest.raises(StreamBackpressureError):
        for i in range(10):
            gw.submit_payload(
                {
                    "contract_version": VOICE_EVENT_CONTRACT_VERSION,
                    "event_kind": "conversation_started",
                    "call_id": f"sat_{i}",
                    "event_id": f"sat_{i}_s",
                    "agent_id": "a",
                    "started_at": "2026-12-06T10:00:00Z",
                }
            )

    # Crash worker before SQLite commit -> ZERO calls marked completed
    def _boom(_items) -> None:
        raise RuntimeError("Simulated mid-audit worker crash")

    w_bad = ContinuousAuditWorker(
        repo,
        packs,
        stream_id="rec_stream",
        worker_id="w_crash",
        limits=StreamResourceLimits(batch_size=20, lease_ttl_seconds=0.1),
        retry_backoff_seconds=0.05,
        before_commit_hook=_boom,
    )
    w_bad.start(background=False)
    with pytest.raises(RuntimeError, match="Simulated mid-audit worker crash"):
        w_bad.process_once()
    w_bad.stop(graceful=False)

    mid = collect_operational_metrics(repo, worker_id="w_crash")
    assert mid.completed_calls == 0
    assert mid.pending_backlog > 0
    assert mid.audit_integrity_status["valid"] is True

    # Recover with fresh worker -> drains all buffered work with zero duplicates
    time.sleep(0.08)
    w_ok = ContinuousAuditWorker(
        repo,
        packs,
        stream_id="rec_stream",
        worker_id="w_recovered",
        limits=StreamResourceLimits(batch_size=20, lease_ttl_seconds=10.0),
    )
    w_ok.recover().start(background=True)
    w_ok.drain(timeout_seconds=15.0)
    w_ok.stop(graceful=True)

    final_snap = collect_operational_metrics(repo, worker_id="w_recovered")
    assert final_snap.pending_backlog == 0
    assert final_snap.completed_calls == 1
    assert final_snap.retry_counts >= 1
    assert final_snap.audit_integrity_status["valid"] is True


def test_sustained_and_10x_burst_load_suite_and_independent_holdout(tmp_path: Path) -> None:
    packs = _all_packs()

    # 1. Sustained daily-avg + 10x burst + worker recovery suite
    cfg = SustainedLoadConfig(
        sustained_calls=6,
        sustained_target_cps=2.0,
        burst_calls=24,
        burst_target_cps=20.0,
        recovery_backlog_calls=12,
        batch_size=12,
    )
    rep = run_sustained_load_benchmark(packs, work_dir=tmp_path / "sustained_bm", config=cfg)
    assert rep.sustained_run.final_pending_backlog == 0
    assert rep.sustained_run.integrity_verified is True
    assert rep.burst_10x_run.achieved_arrival_cps >= 11.574
    assert rep.burst_10x_run.final_pending_backlog == 0
    assert rep.burst_10x_run.integrity_verified is True
    assert rep.recovery_run.recovered_calls_completed == 12
    assert rep.recovery_run.duplicate_audits == 0
    assert rep.recovery_run.lost_calls == 0
    assert rep.recovery_run.final_chain_valid is True

    # 2. Independent frozen holdout corpus + applicability boundaries (dates, metadata, depends_on)
    holdout_rep = evaluate_independent_holdout(
        packs,
        corpus_path=EVAL_DIR / "holdout_independent_corpus.jsonl",
        manifest_path=EVAL_DIR / "holdout_independent_manifest.json",
    )
    assert holdout_rep.total_cases == 18
    assert holdout_rep.overall_case_level.fp == 0
    assert holdout_rep.ambiguous_cases == 2
    assert holdout_rep.excluded_inapplicable_rule_cells > 0
    assert "not used to tune rules" in holdout_rep.synthetic_disclaimer

    # Verify effective_from/until, required_metadata_keys, and pack dependency validation directly
    reg = PolicyRegistry(PACKS_DIR)
    reg.load_directory(EXTENDED_PACKS_DIR)
    reg.validate_registry(check_cross_pack_rule_ids=True)
    base_pack = reg.get_pack("baseline_safety_v1")
    ext_pack = reg.get_pack("enterprise_safety_v1")
    assert "baseline_safety_v1" in ext_pack.depends_on_packs

    # Pack rule applicability by date & required metadata key
    from verity.detection import audit_conversation
    from verity.ingestion import validate_and_ingest_bytes
    from verity.normalization import normalize_conversation

    dated_pack = PolicyPack.model_validate(
        {
            **base_pack.model_dump(mode="python"),
            "pack_id": "dated_meta_pack_v1",
            "effective_from": "2027-01-01T00:00:00Z",
            "effective_until": "2027-12-31T23:59:59Z",
            "required_metadata_keys": ["tenant_region"],
        }
    )
    val = validate_and_ingest_bytes(
        json.dumps(
            {
                "schema_version": "1.0",
                "call_id": "date_check_1",
                "domain": "collections",
                "jurisdiction": "IN-DEMO",
                "agent_id": "a1",
                "started_at": "2026-12-06T10:00:00Z",
                "turns": [{"turn_index": 0, "speaker": "agent", "text": "Hello recorded call."}],
                "structured_events": [],
            }
        ).encode("utf-8"),
        source_name="date_check.jsonl",
        normalizer=normalize_conversation,
    )
    conv_res = audit_conversation(val.accepted[0].conversation, [dated_pack])
    assert conv_res.evaluated_packs[0].applicable is False
