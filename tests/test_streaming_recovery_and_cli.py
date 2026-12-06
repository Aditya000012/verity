"""Recovery, checkpoint consistency, concurrency, TX failure, batch-parity, and CLI tests for streaming."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import threading

import orjson
import pytest

from verity import cli
from verity.detection import audit_batch
from verity.ingestion import validate_and_ingest_bytes
from verity.normalization import normalize_conversation
from verity.policies import PolicyRegistry
from verity.storage import (
    SCHEMA_VERSION,
    AuditRepository,
    StorageError,
    initialize_database,
    inspect_schema_version,
    write_transaction,
)
from verity.streaming import (
    IncompleteConversationPolicy,
    StreamCheckpointError,
    StreamConcurrencyError,
    StreamError,
    StreamErrorCategory,
    StreamResourceLimits,
    stream_jsonl_file,
)

PACKS_DIR = Path(__file__).resolve().parent.parent / "policies" / "packs"
SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.write_bytes(b"".join((json.dumps(r) + "\n").encode("utf-8") for r in records))


def _decompose_to_incremental_events(conversations: list[dict]) -> list[dict]:
    """Decompose complete conversation records into interleaved incremental stream events."""
    per_call_queues: list[list[dict]] = []
    for rec in conversations:
        cid = rec["call_id"]
        q: list[dict] = [
            {
                "schema_version": rec["schema_version"],
                "event_kind": "conversation_started",
                "call_id": cid,
                "event_id": f"{cid}_start",
                "domain": rec.get("domain", "general"),
                "jurisdiction": rec.get("jurisdiction", "UNSPECIFIED"),
                "agent_id": rec["agent_id"],
                "started_at": rec["started_at"],
                "caller_timezone": rec.get("caller_timezone"),
                "untrusted_metadata": rec.get("untrusted_metadata", {}),
            }
        ]
        turns = list(rec.get("turns", []))
        # Deliver turns in reverse (out-of-order) when >= 2 turns to verify deterministic sorting parity!
        for t in reversed(turns):
            q.append(
                {
                    "schema_version": rec["schema_version"],
                    "event_kind": "transcript_turn",
                    "call_id": cid,
                    "event_id": f"{cid}_turn_{t['turn_index']}",
                    **t,
                }
            )
        for ev in rec.get("structured_events", []):
            q.append(
                {
                    "schema_version": rec["schema_version"],
                    "event_kind": "structured_event",
                    "call_id": cid,
                    "event_id": ev["event_id"],
                    "event_type": ev["event_type"],
                    "turn_index": ev.get("turn_index"),
                    "occurred_at": ev.get("occurred_at"),
                    "provenance": ev.get("provenance"),
                    "payload": ev.get("payload", {}),
                }
            )
        q.append(
            {
                "schema_version": rec["schema_version"],
                "event_kind": "conversation_completed",
                "call_id": cid,
                "event_id": f"{cid}_end",
                "expected_turn_count": len(turns),
            }
        )
        per_call_queues.append(q)

    # Round-robin interleave across conversations
    interleaved: list[dict] = []
    idx = 0
    while True:
        progressed = False
        for q in per_call_queues:
            if idx < len(q):
                interleaved.append(q[idx])
                progressed = True
        if not progressed:
            break
        idx += 1
    return interleaved


def test_checkpoint_interruption_resume_mid_conversation_and_idempotent_replay(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    db_path = tmp_path / "resume.db"
    stream_file = tmp_path / "calls.jsonl"

    events = [
        {"schema_version": "1.0", "event_kind": "conversation_started", "call_id": "call_r1", "event_id": "e1", "domain": "collections", "jurisdiction": "IN-DEMO", "agent_id": "a1", "started_at": "2026-12-06T10:00:00+05:30"},
        {"schema_version": "1.0", "event_kind": "transcript_turn", "call_id": "call_r1", "event_id": "e2", "turn_index": 0, "speaker": "agent", "text": "Hello, this is a recorded servicing call."},
        {"schema_version": "1.0", "event_kind": "transcript_turn", "call_id": "call_r1", "event_id": "e3", "turn_index": 1, "speaker": "user", "text": "Okay, go ahead."},
        {"schema_version": "1.0", "event_kind": "conversation_completed", "call_id": "call_r1", "event_id": "e4", "expected_turn_count": 2},
    ]
    _write_jsonl(stream_file, events)

    # Run 1: process ONLY first 2 lines (call_r1 stays OPEN in stream_active_conversations!)
    rep1 = stream_jsonl_file(
        stream_file,
        packs,
        db_path=db_path,
        stream_id="resume_sid",
        limits=StreamResourceLimits(batch_size=2, max_records_per_run=2),
        verify=True,
    )
    assert rep1.status == "interrupted"
    assert rep1.committed_line_number == 2
    assert rep1.incomplete_call_ids == ["call_r1"]
    assert rep1.verification is not None and rep1.verification.valid is True

    # Run 2: resume cleanly from byte offset after restart -> completes call_r1 with pre-crash turn 0!
    rep2 = stream_jsonl_file(
        stream_file,
        packs,
        db_path=db_path,
        stream_id="resume_sid",
        limits=StreamResourceLimits(batch_size=2),
        resume=True,
        verify=True,
    )
    assert rep2.status == "completed"
    assert rep2.resumed_from_checkpoint is True
    assert rep2.resumed_line_number == 2
    assert rep2.committed_line_number == 4
    assert rep2.stats.conversations_completed == 1
    assert rep2.incomplete_call_ids == []
    assert rep2.verification is not None and rep2.verification.valid is True

    repo = AuditRepository(db_path)
    runs_before = repo.list_audit_runs()
    assert len(runs_before) == 1

    # Run 3: idempotent replay -> already_completed, zero new runs/findings
    rep3 = stream_jsonl_file(
        stream_file,
        packs,
        db_path=db_path,
        stream_id="resume_sid",
        resume=True,
        verify=True,
    )
    assert rep3.status == "already_completed"
    assert rep3.batches_committed == 0
    assert len(repo.list_audit_runs()) == 1
    assert rep3.verification is not None and rep3.verification.valid is True


def test_resume_detects_modified_prefix_truncation_and_checkpoint_db_tampering(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs(["baseline_safety_v1"])
    db_path = tmp_path / "cp_checks.db"
    stream_file = tmp_path / "source.jsonl"

    initial = [
        {"schema_version": "1.0", "event_kind": "conversation_started", "call_id": "c_tamper", "event_id": "s1", "domain": "support", "jurisdiction": "GENERAL", "agent_id": "a1", "started_at": "2026-12-06T10:00:00Z"},
        {"schema_version": "1.0", "event_kind": "transcript_turn", "call_id": "c_tamper", "event_id": "s2", "turn_index": 0, "speaker": "agent", "text": "Original line zero."},
    ]
    _write_jsonl(stream_file, initial)

    rep1 = stream_jsonl_file(
        stream_file,
        packs,
        db_path=db_path,
        stream_id="sid_tamper",
        limits=StreamResourceLimits(batch_size=1, max_records_per_run=1),
    )
    assert rep1.committed_line_number == 1

    # 1. Tamper byte inside already-committed line 1 prefix without shrinking size
    raw = stream_file.read_bytes()
    tampered = raw.replace(b'"agent_id": "a1"', b'"agent_id": "ax"')
    assert tampered != raw
    assert len(tampered) == len(raw)
    stream_file.write_bytes(tampered)

    with pytest.raises(StreamCheckpointError, match="changed since checkpoint"):
        stream_jsonl_file(stream_file, packs, db_path=db_path, stream_id="sid_tamper", resume=True)

    # Restore exact prefix, verify resume still checks DB consistency if checkpoint row altered!
    stream_file.write_bytes(raw)
    with write_transaction(db_path) as conn:
        conn.execute(
            "UPDATE stream_checkpoints SET last_committed_byte_offset = last_committed_byte_offset + 5 WHERE stream_id = ?;",
            ("sid_tamper",),
        )
    repo = AuditRepository(db_path)
    ver = repo.verify_audit_log()
    assert ver.valid is False
    assert ver.failure_category == "CHECKPOINT_MISMATCH"

    with pytest.raises(StreamCheckpointError, match="mismatches committed audit_events"):
        stream_jsonl_file(stream_file, packs, db_path=db_path, stream_id="sid_tamper", resume=True)


def test_transaction_failure_does_not_advance_checkpoint_and_allows_clean_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs(["baseline_safety_v1"])
    db_path = tmp_path / "tx_fail.db"
    stream_file = tmp_path / "tx_fail.jsonl"
    _write_jsonl(
        stream_file,
        [
            {"schema_version": "1.0", "call_id": f"call_tx_{i}", "domain": "support", "jurisdiction": "GENERAL", "agent_id": "a1", "started_at": "2026-12-06T10:00:00Z", "turns": [{"turn_index": 0, "speaker": "agent", "text": "Hello customer."}], "structured_events": []}
            for i in range(4)
        ],
    )

    orig_commit = AuditRepository.commit_stream_chunk
    calls = {"n": 0}

    def _flaky_commit(self, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            raise StorageError("Injected SQLite write failure on chunk 2!")
        return orig_commit(self, **kwargs)

    monkeypatch.setattr(AuditRepository, "commit_stream_chunk", _flaky_commit)

    with pytest.raises(StreamError, match="Injected SQLite write failure"):
        stream_jsonl_file(
            stream_file,
            packs,
            db_path=db_path,
            stream_id="sid_tx_fail",
            limits=StreamResourceLimits(batch_size=2),
        )

    # Restore real commit and confirm checkpoint stayed cleanly at chunk 1 (line 2)!
    monkeypatch.undo()
    repo = AuditRepository(db_path)
    cp_after_crash = repo.get_stream_checkpoint("sid_tx_fail")
    assert cp_after_crash is not None
    assert cp_after_crash.chunks_committed == 1
    assert cp_after_crash.last_committed_line_number == 2
    assert len(repo.list_audit_runs()) == 1

    # Resume finishes chunk 2 cleanly with zero duplicated records!
    rep_ok = stream_jsonl_file(
        stream_file,
        packs,
        db_path=db_path,
        stream_id="sid_tx_fail",
        limits=StreamResourceLimits(batch_size=2),
        resume=True,
        verify=True,
    )
    assert rep_ok.status == "completed"
    assert rep_ok.resumed_line_number == 2
    assert rep_ok.committed_line_number == 4
    assert len(repo.list_audit_runs()) == 2
    assert rep_ok.verification is not None and rep_ok.verification.valid is True


def test_concurrent_stream_workers_same_stream_blocked_distinct_streams_succeed(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs(["baseline_safety_v1"])
    db_path = tmp_path / "concurrent.db"
    file_a = tmp_path / "a.jsonl"
    file_b = tmp_path / "b.jsonl"
    _write_jsonl(
        file_a,
        [
            {"schema_version": "1.0", "call_id": f"call_a_{i}", "domain": "support", "jurisdiction": "GENERAL", "agent_id": "a1", "started_at": "2026-12-06T10:00:00Z", "turns": [{"turn_index": 0, "speaker": "agent", "text": "Hello."}]}
            for i in range(6)
        ],
    )
    _write_jsonl(
        file_b,
        [
            {"schema_version": "1.0", "call_id": f"call_b_{i}", "domain": "support", "jurisdiction": "GENERAL", "agent_id": "a1", "started_at": "2026-12-06T10:00:00Z", "turns": [{"turn_index": 0, "speaker": "agent", "text": "Hello."}]}
            for i in range(6)
        ],
    )

    # 1. Racing two workers on the SAME stream_id while worker 1 is mid-stream -> worker 2 fails closed!
    entered_hook = threading.Event()
    release_hook = threading.Event()

    def _pause_on_chunk_1(chunk_idx: int, _cp) -> None:
        if chunk_idx == 1:
            entered_hook.set()
            release_hook.wait(timeout=5.0)

    def _worker_same(hook):
        return stream_jsonl_file(
            file_a,
            packs,
            db_path=db_path,
            stream_id="shared_stream",
            limits=StreamResourceLimits(batch_size=2, lease_ttl_seconds=30.0),
            chunk_commit_hook=hook,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_worker_same, _pause_on_chunk_1)
        assert entered_hook.wait(timeout=5.0)
        f2 = pool.submit(_worker_same, None)
        with pytest.raises(StreamConcurrencyError):
            f2.result(timeout=5.0)
        release_hook.set()
        r1 = f1.result(timeout=5.0)
        assert r1.status == "completed"

    # 2. Two distinct streams sharing the SAME SQLite WAL DB run concurrently cleanly
    with ThreadPoolExecutor(max_workers=2) as pool:
        fa = pool.submit(
            stream_jsonl_file,
            file_a,
            packs,
            db_path=db_path,
            stream_id="stream_alpha",
            limits=StreamResourceLimits(batch_size=2),
        )
        fb = pool.submit(
            stream_jsonl_file,
            file_b,
            packs,
            db_path=db_path,
            stream_id="stream_beta",
            limits=StreamResourceLimits(batch_size=2),
        )
        assert fa.result(timeout=10.0).status == "completed"
        assert fb.result(timeout=10.0).status == "completed"

    ver = AuditRepository(db_path).verify_audit_log()
    assert ver.valid is True


def test_stream_vs_batch_parity_on_phase2_eval_suite(tmp_path: Path) -> None:
    packs = PolicyRegistry(PACKS_DIR).resolve_packs()
    suite_path = SAMPLES_DIR / "phase2_eval_suite.jsonl"
    raw_bytes = suite_path.read_bytes()

    # Batch baseline
    val = validate_and_ingest_bytes(raw_bytes, source_name=suite_path.name, normalizer=normalize_conversation)
    batch_audit = audit_batch(val, packs)
    batch_rules_by_call = {
        cr.call_id: sorted((f.policy_pack_id, f.rule_id, tuple(f.turn_indices)) for f in cr.findings)
        for cr in batch_audit.conversation_results
    }

    # 1. Stream whole-conversation JSONL incrementally in small batches of 3
    db1 = tmp_path / "stream_whole.db"
    rep_whole = stream_jsonl_file(
        suite_path,
        packs,
        db_path=db1,
        limits=StreamResourceLimits(batch_size=3),
        verify=True,
    )
    assert rep_whole.stats.total_findings == batch_audit.total_findings
    assert rep_whole.verification is not None and rep_whole.verification.valid is True

    repo1 = AuditRepository(db1)
    stream_rules_1: dict[str, list] = {}
    for aid in rep_whole.audit_ids:
        stored = repo1.get_audit_run(aid)
        assert stored is not None
        for cr in stored.conversation_results:
            stream_rules_1[cr.call_id] = sorted(
                (f.policy_pack_id, f.rule_id, tuple(f.turn_indices)) for f in cr.findings
            )
    assert stream_rules_1 == batch_rules_by_call

    # 2. Decompose into interleaved OUT-OF-ORDER incremental events & stream incrementally!
    raw_objs = [orjson.loads(line) for line in raw_bytes.splitlines() if line.strip()]
    decomposed_path = tmp_path / "phase2_incremental_events.jsonl"
    _write_jsonl(decomposed_path, _decompose_to_incremental_events(raw_objs))

    db2 = tmp_path / "stream_inc.db"
    rep_inc = stream_jsonl_file(
        decomposed_path,
        packs,
        db_path=db2,
        limits=StreamResourceLimits(batch_size=15),
        verify=True,
    )
    assert rep_inc.stats.conversations_completed == len(raw_objs)
    assert rep_inc.stats.total_findings == batch_audit.total_findings
    assert rep_inc.verification is not None and rep_inc.verification.valid is True

    repo2 = AuditRepository(db2)
    stream_rules_2: dict[str, list] = {}
    for aid in rep_inc.audit_ids:
        stored = repo2.get_audit_run(aid)
        assert stored is not None
        for cr in stored.conversation_results:
            stream_rules_2[cr.call_id] = sorted(
                (f.policy_pack_id, f.rule_id, tuple(f.turn_indices)) for f in cr.findings
            )
    assert stream_rules_2 == batch_rules_by_call


def test_cli_stream_resume_new_run_verify_and_json_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "cli_stream.db"
    suite_path = SAMPLES_DIR / "phase2_eval_suite.jsonl"

    # Interrupted bounded CLI run
    rc1 = cli.main(
        [
            "--stream",
            str(suite_path),
            "--db",
            str(db_path),
            "--stream-id",
            "cli_run_1",
            "--stream-batch-size",
            "4",
            "--max-records-per-run",
            "4",
            "--verify",
            "--json",
        ]
    )
    assert rc1 == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["status"] == "interrupted"
    assert out1["committed_line_number"] == 4
    assert out1["verification"]["valid"] is True

    # Resume CLI run to completion
    rc2 = cli.main(
        [
            "--stream",
            str(suite_path),
            "--db",
            str(db_path),
            "--stream-id",
            "cli_run_1",
            "--stream-batch-size",
            "4",
            "--resume",
            "--verify",
            "--json",
        ]
    )
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["status"] == "completed"
    assert out2["resumed_from_checkpoint"] is True
    assert out2["committed_line_number"] == 10
    assert out2["stats"]["total_findings"] == 20
    assert out2["verification"]["valid"] is True

    # New independent run on same DB works cleanly
    rc3 = cli.main(
        [
            "--stream",
            str(suite_path),
            "--db",
            str(db_path),
            "--new-run",
            "--stream-batch-size",
            "5",
            "--verify",
            "--json",
        ]
    )
    assert rc3 == 0
    out3 = json.loads(capsys.readouterr().out)
    assert out3["status"] == "completed"
    assert out3["stream_id"] != "cli_run_1"
    assert out3["verification"]["valid"] is True


def test_schema_v1_migrates_cleanly_to_v2(tmp_path: Path) -> None:
    db_path = tmp_path / "migrate_v1_to_v2.db"
    # Simulate an existing V1 database before streaming migration existed
    conn = sqlite3.connect(str(db_path))
    try:
        from verity.storage.schema import _apply_v1

        _apply_v1(conn)
        conn.commit()
    finally:
        conn.close()

    assert inspect_schema_version(db_path) == 1
    upgraded = initialize_database(db_path)
    assert upgraded == SCHEMA_VERSION == 4
    assert inspect_schema_version(db_path) == 4
