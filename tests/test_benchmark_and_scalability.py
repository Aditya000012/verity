"""Automated tests for Phase 4 deterministic workload generation and benchmark pipeline."""

from __future__ import annotations

from pathlib import Path

import orjson
import pytest

from verity.benchmark import (
    BenchmarkReport,
    WorkloadConfig,
    build_workload_jsonl_batches,
    run_benchmark,
)
from verity.cli import main
from verity.ingestion import validate_and_ingest_bytes
from verity.normalization import normalize_conversation
from verity.policies import PolicyRegistry
from verity.storage import AuditRepository

PACKS_DIR = Path(__file__).resolve().parent.parent / "policies" / "packs"


def test_synthetic_generator_determinism_and_seed_sensitivity() -> None:
    cfg_a1 = WorkloadConfig(size=40, batch_size=20, seed=101, rejected_ratio=0.0)
    cfg_a2 = WorkloadConfig(size=40, batch_size=20, seed=101, rejected_ratio=0.0)
    cfg_b = WorkloadConfig(size=40, batch_size=20, seed=202, rejected_ratio=0.0)

    b_a1 = build_workload_jsonl_batches(cfg_a1)
    b_a2 = build_workload_jsonl_batches(cfg_a2)
    b_b = build_workload_jsonl_batches(cfg_b)

    assert len(b_a1) == 2
    assert [raw for _, raw, _ in b_a1] == [raw for _, raw, _ in b_a2]
    assert [specs for _, _, specs in b_a1] == [specs for _, _, specs in b_a2]
    assert [raw for _, raw, _ in b_a1] != [raw for _, raw, _ in b_b]

    # Verify domain mixture and varied lengths appear
    all_specs = [s for _, _, specs in b_a1 for s in specs]
    assert len({s.domain for s in all_specs}) >= 2
    assert len({s.archetype for s in all_specs}) >= 3


def test_generated_records_validate_cleanly_through_real_ingestion() -> None:
    cfg = WorkloadConfig(size=50, batch_size=25, seed=77, rejected_ratio=0.0)
    batches = build_workload_jsonl_batches(cfg)

    total_accepted = 0
    for idx, raw_bytes, _ in batches:
        res = validate_and_ingest_bytes(
            raw_bytes,
            source_name=f"gen_{idx}.jsonl",
            normalizer=normalize_conversation,
        )
        assert res.rejected_count == 0
        total_accepted += res.accepted_count
    assert total_accepted == 50


def test_benchmark_runner_stage_accounting_rejected_records_and_verification(
    tmp_path: Path,
) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    db_path = tmp_path / "bench_isolated.db"
    cfg = WorkloadConfig(
        size=60,
        batch_size=30,
        seed=12,
        clean_ratio=0.4,
        violation_ratio=0.3,
        multi_violation_ratio=0.2,
        anomaly_ratio=0.1,
        rejected_ratio=0.15,
    )
    report = run_benchmark(
        cfg,
        packs,
        db_path=db_path,
        persist=True,
        verify=True,
        include_concurrency=True,
    )

    # JSON roundtrip of structured BenchmarkReport
    serialized = orjson.dumps(report.model_dump(mode="json")).decode("utf-8")
    parsed = BenchmarkReport.model_validate(orjson.loads(serialized))

    assert set(parsed.stages) == {
        "ingestion",
        "evaluation",
        "persistence",
        "verification",
        "end_to_end",
    }
    ing = parsed.stages["ingestion"]
    ev = parsed.stages["evaluation"]
    pers = parsed.stages["persistence"]
    ver = parsed.stages["verification"]
    e2e = parsed.stages["end_to_end"]

    assert ing.conversations_processed == 60
    assert ing.batches_processed == 2
    assert ing.rejected_count > 0
    assert ing.accepted_count + ing.rejected_count == 60
    assert ing.latency.granularity == "per_conversation"
    assert ing.latency.sample_count == 60
    assert ing.latency.p95_ms is not None

    assert ev.conversations_processed == ing.accepted_count
    assert ev.findings_count > 0
    assert ev.latency.granularity == "per_conversation"
    assert ev.latency.sample_count == ing.accepted_count

    assert pers.db_size_bytes is not None and pers.db_size_bytes > 0
    assert pers.latency.granularity == "per_batch"
    assert pers.latency.sample_count == 2

    assert ver.integrity_verified is True
    assert ver.events_checked == 4  # 2 batches * (1 ingest + 1 audit event)
    assert ver.latency.granularity == "full_verification"
    assert ver.latency.p95_ms is None

    assert e2e.integrity_verified is True
    assert len(parsed.concurrency) == 3
    assert [c.experiment_name for c in parsed.concurrency] == [
        "wal_1_writer_sequential",
        "wal_1_writer_4_readers",
        "wal_4_concurrent_writers",
    ]
    assert all(c.chain_valid_after for c in parsed.concurrency)
    assert parsed.concurrency[1].reads_completed > 0
    assert parsed.concurrency[1].read_throughput_qps > 0.0

    # Confirm public repository verification also passes and concurrency DBs were cleaned up
    assert AuditRepository(db_path).verify_audit_log().valid is True
    assert not (tmp_path / "conc_1_writer_seq.db").exists()
    assert not (tmp_path / "conc_readers_writer.db").exists()
    assert not (tmp_path / "conc_4_writers.db").exists()


def test_canonicalize_json_byte_parity_across_edge_types() -> None:
    import json
    from verity.storage.audit_log import canonicalize_json

    samples = [
        {"b": 2, "a": 1},
        {"quote\"": "back\\slash/slash", "ctrl": "\x00\x08\x0c\n\r\t\x1f\x7f"},
        {"unicode": "café \u2028 中文 🚀", "nested": [{}, [], True, False, None]},
        {"i64_min": -(2**63), "i64_max": 2**63 - 1, "u64": 2**64, "huge": 10**40},
        {"floats": [0.0, -0.0, 1.5, 1e-5, 1e20, 1.2345678901234567]},
        {"mixed_bool_int": [True, False, 0, 1]},
    ]
    for s in samples:
        expected = json.dumps(
            s, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
        assert canonicalize_json(s) == expected

    for bad in (float("nan"), float("inf"), float("-inf"), "\ud800", {"k": "\udfff"}):
        with pytest.raises(ValueError):
            canonicalize_json({"bad": bad} if not isinstance(bad, dict) else bad)


def test_normalizer_deep_copy_isolates_nested_structures() -> None:
    raw = (
        '{"schema_version":"1.0","call_id":"call_iso","agent_id":"a1",'
        '"started_at":"2026-12-06T00:00:00Z",'
        '"turns":[{"turn_index":0,"speaker":"agent","text":"Hello."}],'
        '"structured_events":[{"event_id":"e1","event_type":"note","turn_index":0,'
        '"provenance":{"source_system":"cli","trust_tier":"TRUSTED_SYSTEM"},'
        '"payload":{"nested":[1,2,3]}}],"untrusted_metadata":{"extra":{"k":"v"}}}'
    ).encode("utf-8")

    def malicious_nested_mutator(conv):
        conv.structured_events[0].payload["nested"].append(999)
        conv.untrusted_metadata["extra"]["k"] = "MUTATED"
        return conv

    res = validate_and_ingest_bytes(
        raw,
        source_name="iso.jsonl",
        normalizer=malicious_nested_mutator,
    )
    assert res.accepted_count == 0
    assert res.rejected_count == 1
    assert res.rejected[0].errors[0].code == "NORMALIZATION_FAILED"


def test_single_command_audit_verify_cli_workflow(tmp_path: Path, capsys) -> None:
    sample_file = Path(__file__).resolve().parent.parent / "data" / "samples" / "phase2_eval_suite.jsonl"
    db_path = tmp_path / "single_cmd.db"

    # --verify with --no-persist must fail closed
    bad = main(["--audit", str(sample_file), "--verify", "--no-persist", "--json"])
    bad_payload = orjson.loads(capsys.readouterr().out)
    assert bad == 1
    assert bad_payload["error"] == "INVALID_ARGUMENTS"

    # Single command ingest + evaluate + persist + independent verification
    code = main(["--audit", str(sample_file), "--verify", "--db", str(db_path), "--json"])
    payload = orjson.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["persistence"]["persisted"] is True
    assert payload["integrity_verification"]["valid"] is True
    assert payload["integrity_verification"]["events_checked"] == 2


def test_benchmark_cli_validation_and_json_output(tmp_path: Path, capsys) -> None:
    # Invalid ratio sum fails closed with exit 1
    bad_code = main(
        [
            "--benchmark",
            "--size",
            "10",
            "--clean-ratio",
            "0.9",
            "--violation-ratio",
            "0.9",
            "--json",
        ]
    )
    bad_out = orjson.loads(capsys.readouterr().out)
    assert bad_code == 1
    assert bad_out["error"] == "BENCHMARK_CONFIG_ERROR"

    # Zero size fails closed
    zero_code = main(["--benchmark", "--size", "0", "--json"])
    _ = capsys.readouterr()
    assert zero_code == 1

    # Valid run writes artifacts strictly into output_dir (outside repo)
    out_dir = tmp_path / "bench_out"
    ok_code = main(
        [
            "--benchmark",
            "--size",
            "25",
            "--batch-size",
            "25",
            "--seed",
            "9",
            "--output-dir",
            str(out_dir),
            "--json",
        ]
    )
    payload = orjson.loads(capsys.readouterr().out)
    assert ok_code == 0
    assert payload["summary"]["total_conversations"] == 25
    assert payload["summary"]["integrity_verified"] is True
    assert Path(payload["report_path"]).exists()
    assert Path(payload["db_path"]).exists()
