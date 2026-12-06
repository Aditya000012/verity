"""Concurrency, locking, CLI history/verification, and Streamlit persistence tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
import time

import orjson
import pytest
from streamlit.testing.v1 import AppTest

from verity.cli import main
from verity.detection import audit_batch
from verity.ingestion import validate_and_ingest_bytes
from verity.normalization import normalize_conversation
from verity.policies import PolicyRegistry
from verity.storage import (
    AuditRepository,
    StorageError,
    append_audit_event,
    initialize_database,
    open_connection,
)

PACKS_DIR = Path(__file__).resolve().parent.parent / "policies" / "packs"
EVAL_SUITE_PATH = Path(__file__).resolve().parent.parent / "data" / "samples" / "phase2_eval_suite.jsonl"
APP_PATH = Path(__file__).resolve().parent.parent / "src" / "verity" / "dashboard" / "app.py"


def _make_single_audit(call_id: str, text: str = "Hello, this is a recorded call."):
    packs = PolicyRegistry(PACKS_DIR).resolve_packs(["baseline_safety_v1"])
    raw = json.dumps(
        {
            "schema_version": "1.0",
            "call_id": call_id,
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-06T00:00:00Z",
            "turns": [{"turn_index": 0, "speaker": "agent", "text": text}],
        }
    ).encode("utf-8")
    val = validate_and_ingest_bytes(raw, source_name=f"{call_id}.json", normalizer=normalize_conversation)
    return audit_batch(val, packs)


def test_concurrent_appends_and_reads_produce_valid_chain(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent_events.db"
    initialize_database(db_path)

    def worker(idx: int) -> str:
        rec, created = append_audit_event(
            db_path,
            event_id=f"evt_conc_{idx}",
            event_type="CONCURRENT_EVENT",
            occurred_at_utc=datetime(2026, 12, 6, 0, 0, idx % 60, tzinfo=timezone.utc),
            payload={"worker": idx},
        )
        assert created is True
        return rec.event_hash

    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(worker, i) for i in range(24)]
        # Perform concurrent read checks while writers execute.
        repo = AuditRepository(db_path)
        for _ in range(5):
            _ = repo.list_events(limit=50)
        hashes = [f.result() for f in futures]

    assert len(set(hashes)) == 24
    ver = AuditRepository(db_path).verify_audit_log()
    assert ver.valid is True
    assert ver.events_checked == 24


def test_concurrent_audit_persistence_and_idempotent_replays(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent_audits.db"
    repo = AuditRepository(db_path)
    repo.ensure_initialized()

    audits = [_make_single_audit(f"call_conc_{i}") for i in range(6)]
    shared_audit = audits[0]

    def persist_one(item):
        return repo.save_batch_audit(item)

    with ThreadPoolExecutor(max_workers=6) as pool:
        # Persist distinct audits and simultaneous duplicate replay of shared_audit.
        tasks = [pool.submit(persist_one, a) for a in audits] + [
            pool.submit(persist_one, shared_audit) for _ in range(3)
        ]
        outcomes = [t.result() for t in tasks]

    assert any(o.status == "persisted" for o in outcomes)
    assert len(repo.list_audit_runs()) == 6
    ver = repo.verify_audit_log()
    assert ver.valid is True
    assert ver.events_checked == 12  # 2 events (ingest + audit) * 6 distinct batches


def test_sqlite_busy_lock_fails_cleanly_without_partial_writes(tmp_path: Path) -> None:
    db_path = tmp_path / "locked.db"
    initialize_database(db_path)

    lock_acquired = threading.Event()
    release_lock = threading.Event()

    def hold_write_lock() -> None:
        conn = open_connection(db_path, busy_timeout_ms=100)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO ingestion_batches (
                    batch_id, source_name, source_format, file_sha256, utf8_valid,
                    ingested_at_utc, total_records, accepted_count, rejected_count,
                    rejected_summary_json, content_digest
                ) VALUES ('lock_holder', 'x.json', 'json', ?, 1, '2026-12-06T00:00:00+00:00', 0, 0, 0, '[]', '0');
                """,
                ("0" * 64,),
            )
            lock_acquired.set()
            release_lock.wait(timeout=3.0)
            conn.execute("ROLLBACK;")
        finally:
            conn.close()

    holder = threading.Thread(target=hold_write_lock)
    holder.start()
    assert lock_acquired.wait(timeout=2.0)

    # Attempting immediate write with tiny busy_timeout fails cleanly with StorageError.
    from verity.storage.database import write_transaction

    try:
        with pytest.raises(StorageError, match="write lock"):
            with write_transaction(db_path, busy_timeout_ms=20, max_retries=1):
                pass
    finally:
        release_lock.set()
        holder.join(timeout=2.0)

    # Ensure database remains intact and uncorrupted.
    assert AuditRepository(db_path).verify_audit_log().valid is True


def test_cli_audit_history_show_and_verify_log_end_to_end(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "cli_e2e.db"

    # 1. Run audit persisting to db_path
    code = main(["--audit", str(EVAL_SUITE_PATH), "--db", str(db_path), "--json"])
    out = capsys.readouterr().out
    assert code == 0
    payload = orjson.loads(out)
    assert payload["persistence"]["persisted"] is True
    assert payload["persistence"]["status"] == "persisted"
    audit_id = payload["audit_id"]

    # 2. List history
    code_hist = main(["--history", "--db", str(db_path), "--json"])
    hist_out = capsys.readouterr().out
    assert code_hist == 0
    hist_data = orjson.loads(hist_out)
    assert len(hist_data["runs"]) == 1
    assert hist_data["runs"][0]["audit_id"] == audit_id

    # 3. Show stored audit
    code_show = main(["--show-audit", audit_id, "--db", str(db_path), "--json"])
    show_out = capsys.readouterr().out
    assert code_show == 0
    show_data = orjson.loads(show_out)
    assert show_data["record"]["summary"]["audit_id"] == audit_id
    assert show_data["record"]["summary"]["total_findings"] == 20

    # 4. Verify valid log
    code_ver = main(["--verify-log", "--db", str(db_path), "--json"])
    ver_out = capsys.readouterr().out
    assert code_ver == 0
    ver_data = orjson.loads(ver_out)
    assert ver_data["verification"]["valid"] is True
    assert ver_data["verification"]["events_checked"] == 2

    # 5. Tamper with audit_events and verify CLI returns nonzero (3)
    conn = open_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
        conn.execute("UPDATE audit_events SET event_type = 'CORRUPTED' WHERE seq_id = 1;")
        conn.execute("COMMIT;")
    finally:
        conn.close()

    code_corrupt = main(["--verify-log", "--db", str(db_path), "--json"])
    corrupt_out = capsys.readouterr().out
    assert code_corrupt == 3
    corrupt_data = orjson.loads(corrupt_out)
    assert corrupt_data["verification"]["valid"] is False
    assert corrupt_data["verification"]["failure_category"] == "HASH_MISMATCH"


def test_streamlit_history_and_log_verification_workflow(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "ui_history.db"
    monkeypatch.setenv("VERITY_DB_PATH", str(db_path))

    at = AppTest.from_file(str(APP_PATH), default_timeout=20)
    at.run()
    assert not at.exception

    # Enter Enterprise Workspace from Landing Page
    at.button(key="landing_open_platform_btn").click().run()
    assert not at.exception

    # Load phase2_eval_suite.jsonl and run policy audit (persisted by default)
    at.sidebar.selectbox[0].select("phase2_eval_suite.jsonl")
    at.sidebar.button[0].click()
    at.run()
    at.sidebar.button[1].click()
    at.run()
    assert not at.exception

    # Verify DB now holds 1 persisted audit run and valid chain
    repo = AuditRepository(db_path)
    runs = repo.list_audit_runs()
    assert len(runs) == 1
    assert repo.verify_audit_log().valid is True

    # Trigger Verify Audit Log Integrity button in History tab
    verify_buttons = [b for b in at.button if b.label == "Verify Audit Log Integrity"]
    assert len(verify_buttons) == 1
    verify_buttons[0].click()
    at.run()
    assert not at.exception
    assert any("Chain VALID" in s.value for s in at.success)


def test_concurrent_initialization_conflicting_requests_and_readonly_noncreation(
    tmp_path: Path, capsys
) -> None:
    from verity.storage import SCHEMA_VERSION, StorageConflictError

    # 1. Simultaneous initialization on brand new DB converges cleanly without errors.
    init_db = tmp_path / "race_init.db"
    with ThreadPoolExecutor(max_workers=6) as pool:
        versions = [pool.submit(initialize_database, init_db) for _ in range(8)]
        assert all(v.result() == SCHEMA_VERSION for v in versions)

    # 2. Concurrent conflicting writes under the same audit_id: one succeeds, conflict raises StorageConflictError.
    conc_db = tmp_path / "race_conflict.db"
    repo = AuditRepository(conc_db)
    base_audit = _make_single_audit("call_race_conflict", "Recorded notice.")
    alt_audit = base_audit.model_copy(
        update={
            "policy_packs_used": [
                {
                    "pack_id": "conflicting_pack",
                    "version": "2.0.0",
                    "domain": "*",
                    "jurisdiction": "JURISDICTION_INDEPENDENT",
                }
            ]
        }
    )

    def submit(item):
        try:
            return ("ok", repo.save_batch_audit(item).status)
        except StorageConflictError:
            return ("conflict", None)

    with ThreadPoolExecutor(max_workers=4) as pool:
        res_a = pool.submit(submit, base_audit)
        res_b = pool.submit(submit, alt_audit)
        outcomes = [res_a.result(), res_b.result()]

    assert ("conflict", None) in outcomes
    assert any(kind == "ok" for kind, _ in outcomes)
    assert repo.verify_audit_log().valid is True

    # 3. Read-only CLI commands never create a missing database file.
    missing_db = tmp_path / "ro_missing.db"
    assert main(["--history", "--db", str(missing_db), "--json"]) == 0
    _ = capsys.readouterr()
    assert main(["--show-audit", "audit_missing", "--db", str(missing_db), "--json"]) == 1
    _ = capsys.readouterr()
    assert main(["--verify-log", "--db", str(missing_db), "--json"]) == 1
    _ = capsys.readouterr()
    assert not missing_db.exists()
