"""Tests for SQLite schema, migrations, foreign keys, transactions, and AuditRepository."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3

import pytest

from verity.config import DEFAULT_DB_PATH, Settings
from verity.detection import audit_batch
from verity.ingestion import validate_and_ingest_bytes
from verity.normalization import normalize_conversation
from verity.policies import PolicyPack, PolicyRegistry, RuleType
from verity.storage import (
    SCHEMA_VERSION,
    AuditRepository,
    StorageConflictError,
    StorageSchemaError,
    initialize_database,
    inspect_schema_version,
    open_connection,
    write_transaction,
)

PACKS_DIR = Path(__file__).resolve().parent.parent / "policies" / "packs"
SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"


def _make_batch_audit(
    raw_bytes: bytes,
    *,
    source_name: str = "test.jsonl",
    pack_ids: list[str] | None = None,
    evaluators=None,
):
    packs = PolicyRegistry(PACKS_DIR).resolve_packs(pack_ids)
    val = validate_and_ingest_bytes(
        raw_bytes, source_name=source_name, normalizer=normalize_conversation
    )
    return audit_batch(val, packs, evaluators=evaluators)


def test_schema_initialization_idempotency_and_migration_guard(tmp_path: Path) -> None:
    db_path = tmp_path / "init_test.db"

    v1 = initialize_database(db_path)
    assert v1 == SCHEMA_VERSION
    assert inspect_schema_version(db_path) == SCHEMA_VERSION

    # Repeated initialization is safe and idempotent.
    v2 = initialize_database(db_path)
    assert v2 == SCHEMA_VERSION

    # Future unknown schema version fails closed.
    with write_transaction(db_path) as conn:
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at_utc) VALUES (?, ?, ?);",
            (99, "future_schema", "2026-12-06T00:00:00+00:00"),
        )
    with pytest.raises(StorageSchemaError, match="newer than supported"):
        initialize_database(db_path)


def test_foreign_keys_enforced_on_every_connection(tmp_path: Path) -> None:
    db_path = tmp_path / "fk_test.db"
    initialize_database(db_path)

    conn = open_connection(db_path)
    try:
        fk_enabled = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        assert fk_enabled == 1
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO audit_runs (
                    audit_id, batch_id, evaluated_at_utc, policy_packs_json,
                    total_conversations, clean_count, violating_count, error_count,
                    total_findings, total_evaluation_errors, overall_status, content_digest
                ) VALUES (?, ?, ?, ?, 0, 0, 0, 0, 0, 0, 'clean', '0');
                """,
                ("aud_orphan", "nonexistent_batch", "2026-12-06T00:00:00+00:00", "[]"),
            )
    finally:
        conn.close()


def test_persist_and_reconstruct_clean_violating_rejected_and_eval_error_audits(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "persist.db"
    repo = AuditRepository(db_path)

    # 1. Clean + violating + multi-pack evaluation suite
    eval_bytes = (SAMPLES_DIR / "phase2_eval_suite.jsonl").read_bytes()
    eval_audit = _make_batch_audit(eval_bytes, source_name="phase2_eval_suite.jsonl")
    outcome = repo.save_batch_audit(eval_audit)
    assert outcome.status == "persisted"
    assert outcome.events_appended == 2

    reconstructed = repo.get_audit_run(eval_audit.audit_id)
    assert reconstructed is not None
    assert reconstructed.summary.total_conversations == 10
    assert reconstructed.summary.clean_count == 3
    assert reconstructed.summary.violating_count == 7
    assert reconstructed.summary.total_findings == eval_audit.total_findings
    assert reconstructed.summary.policy_packs_used == eval_audit.policy_packs_used

    orig_findings = {
        f.finding_id: f
        for cr in eval_audit.conversation_results
        for f in cr.findings
    }
    loaded_findings = {
        f.finding_id: f
        for cr in reconstructed.conversation_results
        for f in cr.findings
    }
    assert set(loaded_findings) == set(orig_findings)
    for fid, orig_f in orig_findings.items():
        assert loaded_findings[fid].model_dump(mode="json") == orig_f.model_dump(mode="json")

    # 2. Mixed batch with rejected records
    mixed_bytes = (SAMPLES_DIR / "mixed_eval_batch.jsonl").read_bytes()
    mixed_audit = _make_batch_audit(mixed_bytes, source_name="mixed_eval_batch.jsonl")
    repo.save_batch_audit(mixed_audit)
    loaded_mixed = repo.get_audit_run(mixed_audit.audit_id)
    assert loaded_mixed is not None
    assert loaded_mixed.batch is not None
    assert loaded_mixed.batch.accepted_count == 2
    assert loaded_mixed.batch.rejected_count == 7
    assert len(loaded_mixed.batch.rejected_records) == 7

    # 3. Evaluation error run preserves error status (never marked clean)
    from verity.detection.evaluator import DEFAULT_RULE_EVALUATORS

    broken_evals = dict(DEFAULT_RULE_EVALUATORS)
    broken_evals[RuleType.REQUIRED_DISCLOSURE] = lambda *_a, **_k: (_ for _ in ()).throw(
        RuntimeError("Injected eval error")
    )
    err_call = json.dumps(
        {
            "schema_version": "1.0",
            "call_id": "call_err_persist",
            "domain": "collections",
            "jurisdiction": "IN-DEMO",
            "agent_id": "a1",
            "started_at": "2026-12-06T00:00:00Z",
            "turns": [{"turn_index": 0, "speaker": "agent", "text": "Hello."}],
        }
    ).encode("utf-8")
    err_audit = _make_batch_audit(
        err_call,
        source_name="err.json",
        pack_ids=["fintech_collections_in_v1"],
        evaluators=broken_evals,
    )
    repo.save_batch_audit(err_audit)
    loaded_err = repo.get_audit_run(err_audit.audit_id)
    assert loaded_err is not None
    assert loaded_err.summary.overall_status == "evaluation_error"
    assert loaded_err.summary.total_evaluation_errors == 1
    assert loaded_err.conversation_results[0].evaluation_errors[0].error_type == "RuntimeError"

    runs = repo.list_audit_runs()
    assert len(runs) == 3
    assert repo.verify_audit_log().valid is True


def test_idempotency_and_conflicting_duplicate_rejection(tmp_path: Path) -> None:
    db_path = tmp_path / "idempotent.db"
    repo = AuditRepository(db_path)

    raw = (SAMPLES_DIR / "valid_conversations.jsonl").read_bytes()
    audit = _make_batch_audit(raw, source_name="valid_conversations.jsonl")

    first = repo.save_batch_audit(audit)
    assert first.status == "persisted"
    assert first.events_appended == 2

    # Exact replay must be idempotent without duplicating events or rows.
    second = repo.save_batch_audit(audit)
    assert second.status == "already_exists"
    assert second.events_appended == 0
    assert second.latest_chain_hash == first.latest_chain_hash
    assert len(repo.list_audit_runs()) == 1
    assert len(repo.list_events()) == 2

    # Conflicting content under same audit_id must raise StorageConflictError and not overwrite.
    conflicting = audit.model_copy(
        update={
            "policy_packs_used": [
                {
                    "pack_id": "tampered_pack",
                    "version": "9.9.9",
                    "domain": "*",
                    "jurisdiction": "JURISDICTION_INDEPENDENT",
                }
            ]
        }
    )
    with pytest.raises(StorageConflictError, match="Conflicting content"):
        repo.save_batch_audit(conflicting)

    reloaded = repo.get_audit_run(audit.audit_id)
    assert reloaded is not None
    assert reloaded.summary.policy_packs_used == audit.policy_packs_used


def test_injected_failure_rolls_back_entire_persistence_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "rollback.db"
    repo = AuditRepository(db_path)
    repo.ensure_initialized()

    raw = (SAMPLES_DIR / "phase2_eval_suite.jsonl").read_bytes()
    audit = _make_batch_audit(raw, source_name="phase2_eval_suite.jsonl")

    def explode_on_audit_event(*_args, **kwargs):
        if kwargs.get("event_type") == "AUDIT_RUN_COMPLETED":
            raise RuntimeError("Simulated disk/commit failure mid-transaction")
        from verity.storage.audit_log import append_audit_event_in_tx as real_append

        return real_append(*_args, **kwargs)

    monkeypatch.setattr("verity.storage.repository.append_audit_event_in_tx", explode_on_audit_event)

    with pytest.raises(RuntimeError, match="Simulated disk/commit failure"):
        repo.save_batch_audit(audit)

    # Zero partial rows may remain in any table.
    conn = open_connection(db_path, read_only=True)
    try:
        for table in (
            "ingestion_batches",
            "audit_runs",
            "conversation_audit_results",
            "findings",
            "evidence_references",
            "audit_events",
        ):
            cnt = conn.execute(f"SELECT COUNT(*) FROM {table};").fetchone()[0]
            assert cnt == 0, f"Table {table} leaked {cnt} partial row(s) after rollback"
    finally:
        conn.close()


def test_default_db_path_is_cwd_independent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VERITY_DB_PATH", raising=False)
    monkeypatch.chdir(tmp_path)
    settings = Settings()
    assert settings.db_path == DEFAULT_DB_PATH
    assert settings.db_path.is_absolute()


def test_foreign_keys_restrict_prevents_silent_cascade_deletion_and_retains_evidence(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "fk_restrict.db"
    repo = AuditRepository(db_path)
    eval_audit = _make_batch_audit(
        (SAMPLES_DIR / "phase2_eval_suite.jsonl").read_bytes(),
        source_name="phase2_eval_suite.jsonl",
    )
    repo.save_batch_audit(eval_audit)

    conn = open_connection(db_path)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "DELETE FROM conversation_audit_results WHERE audit_id = ?;",
                (eval_audit.audit_id,),
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "DELETE FROM findings WHERE audit_id = ?;",
                (eval_audit.audit_id,),
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "DELETE FROM audit_runs WHERE audit_id = ?;",
                (eval_audit.audit_id,),
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "DELETE FROM ingestion_batches WHERE batch_id = ?;",
                (eval_audit.validation_result.batch_id,),
            )
    finally:
        conn.close()

    reloaded = repo.get_audit_run(eval_audit.audit_id)
    assert reloaded is not None
    assert [c.model_dump(mode="json") for c in reloaded.conversation_results] == [
        c.model_dump(mode="json") for c in eval_audit.conversation_results
    ]
    assert reloaded.batch is not None
    for rej in reloaded.batch.rejected_records:
        assert "exact_record_text" not in rej
        assert "re_serialized_json" not in rej


def test_migration_rollback_and_inconsistent_migration_records_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Database with existing tables but missing schema_migrations must fail clearly.
    db_missing_mig = tmp_path / "missing_mig.db"
    raw_conn = open_connection(db_missing_mig)
    raw_conn.execute("CREATE TABLE audit_runs (audit_id TEXT PRIMARY KEY);")
    raw_conn.close()
    with pytest.raises(StorageSchemaError, match="without a valid schema_migrations record"):
        initialize_database(db_missing_mig)

    # 2. Database claiming version=1 but missing trigger/table must fail clearly.
    db_broken = tmp_path / "broken_v1.db"
    initialize_database(db_broken)
    with write_transaction(db_broken) as conn:
        conn.execute("DROP TRIGGER trg_audit_events_no_delete;")
    with pytest.raises(StorageSchemaError, match="missing append-only triggers"):
        initialize_database(db_broken)

    # 3. Failed migration rolls back atomically, leaving prior valid DB usable.
    import verity.storage.schema as schema_mod

    db_rollback = tmp_path / "mig_rollback.db"
    initialize_database(db_rollback)
    with write_transaction(db_rollback) as conn:
        conn.execute("DELETE FROM schema_migrations;")

    def failing_apply(_conn: sqlite3.Connection) -> None:
        _conn.execute("CREATE TABLE temp_mig_partial (id INTEGER PRIMARY KEY);")
        raise RuntimeError("boom during migration")

    monkeypatch.setattr(schema_mod, "_apply_v1", failing_apply)
    with pytest.raises(RuntimeError, match="boom during migration"):
        with write_transaction(db_rollback) as conn:
            schema_mod._apply_v1(conn)

    ro_conn = open_connection(db_rollback, read_only=True)
    try:
        partial = ro_conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='temp_mig_partial';"
        ).fetchone()
        assert partial is None
    finally:
        ro_conn.close()


def test_partial_idempotency_states_and_batch_reuse_and_special_uri_path(tmp_path: Path) -> None:
    # Special characters in path (#, space) must work with read-only SQLite URI connections.
    special_dir = tmp_path / "dir #1 % test"
    db_path = special_dir / "partial.db"
    repo = AuditRepository(db_path)

    raw = (SAMPLES_DIR / "valid_conversations.jsonl").read_bytes()
    packs_base = PolicyRegistry(PACKS_DIR).resolve_packs(["baseline_safety_v1"])
    packs_fin = PolicyRegistry(PACKS_DIR).resolve_packs(["fintech_collections_in_v1"])
    val = validate_and_ingest_bytes(raw, source_name="valid_conversations.jsonl", normalizer=normalize_conversation)

    # First audit persists batch + run #1 (2 events).
    audit_1 = audit_batch(val, packs_base)
    out_1 = repo.save_batch_audit(audit_1)
    assert out_1.status == "persisted"
    assert out_1.events_appended == 2

    # Same batch_id re-audited under a different policy pack persists run #2 and appends only 1 event.
    audit_2 = audit_batch(val, packs_fin)
    out_2 = repo.save_batch_audit(audit_2)
    assert out_2.status == "persisted"
    assert out_2.events_appended == 1
    assert len(repo.list_audit_runs()) == 2
    assert repo.verify_audit_log().valid is True

    # Same batch_id with conflicting source_name must fail closed.
    bad_val = val.model_copy(update={"source_name": "spoofed_source.jsonl"})
    bad_audit = audit_batch(bad_val, packs_base)
    with pytest.raises(StorageConflictError, match="Conflicting content for existing batch_id"):
        repo.save_batch_audit(bad_audit)

    # Partial state: audit_events missing evt_audit for audit_1 must NOT return already_exists.
    with write_transaction(db_path) as conn:
        conn.execute("DROP TRIGGER trg_audit_events_no_delete;")
        conn.execute("DELETE FROM audit_events WHERE event_id = ?;", (f"evt_audit_{audit_1.audit_id}",))
        conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
            BEFORE DELETE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'audit_events is append-only; deletions are prohibited.');
            END;
            """
        )
    with pytest.raises(StorageConflictError, match="Inconsistent audit_events state"):
        repo.save_batch_audit(audit_1)


def test_transaction_failure_at_intermediate_findings_stage_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "stage_fail.db"
    repo = AuditRepository(db_path)
    repo.ensure_initialized()
    audit = _make_batch_audit(
        (SAMPLES_DIR / "phase2_eval_suite.jsonl").read_bytes(),
        source_name="phase2_eval_suite.jsonl",
    )

    from verity.storage import repository as repo_mod

    real_write_tx = repo_mod.write_transaction

    class _FailOnFindingsConn:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner

        def executemany(self, sql: str, seq):
            if "INSERT INTO findings" in sql:
                raise sqlite3.OperationalError("simulated disk full during findings insert")
            return self._inner.executemany(sql, seq)

        def __getattr__(self, name: str):
            return getattr(self._inner, name)

    from contextlib import contextmanager

    @contextmanager
    def wrapped_tx(path: Path):
        with real_write_tx(path) as conn:
            yield _FailOnFindingsConn(conn)

    monkeypatch.setattr(repo_mod, "write_transaction", wrapped_tx)
    with pytest.raises(Exception, match="simulated disk full"):
        repo.save_batch_audit(audit)

    assert repo.list_audit_runs() == []
    assert repo.list_events() == []
    assert repo.verify_audit_log().valid is True
