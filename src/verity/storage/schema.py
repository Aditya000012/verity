"""SQLite schema definitions, indexes, tamper-evident triggers, and versioned migrations."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from verity.storage.database import open_connection, run_with_write_retry, write_transaction
from verity.storage.models import StorageSchemaError

SCHEMA_VERSION = 1

_MIGRATION_V1_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at_utc TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS ingestion_batches (
        batch_id TEXT PRIMARY KEY,
        source_name TEXT NOT NULL,
        source_format TEXT NOT NULL CHECK (source_format IN ('json', 'jsonl')),
        file_sha256 TEXT NOT NULL,
        utf8_valid INTEGER,
        ingested_at_utc TEXT NOT NULL,
        total_records INTEGER NOT NULL CHECK (total_records >= 0),
        accepted_count INTEGER NOT NULL CHECK (accepted_count >= 0),
        rejected_count INTEGER NOT NULL CHECK (rejected_count >= 0),
        rejected_summary_json TEXT NOT NULL,
        content_digest TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_runs (
        audit_id TEXT PRIMARY KEY,
        batch_id TEXT REFERENCES ingestion_batches(batch_id) ON DELETE RESTRICT,
        evaluated_at_utc TEXT NOT NULL,
        policy_packs_json TEXT NOT NULL,
        total_conversations INTEGER NOT NULL CHECK (total_conversations >= 0),
        clean_count INTEGER NOT NULL CHECK (clean_count >= 0),
        violating_count INTEGER NOT NULL CHECK (violating_count >= 0),
        error_count INTEGER NOT NULL CHECK (error_count >= 0),
        total_findings INTEGER NOT NULL CHECK (total_findings >= 0),
        total_evaluation_errors INTEGER NOT NULL CHECK (total_evaluation_errors >= 0),
        overall_status TEXT NOT NULL CHECK (
            overall_status IN ('clean', 'violations_detected', 'evaluation_error', 'violations_and_errors')
        ),
        content_digest TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS conversation_audit_results (
        audit_id TEXT NOT NULL REFERENCES audit_runs(audit_id) ON DELETE RESTRICT,
        call_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        jurisdiction TEXT NOT NULL,
        status TEXT NOT NULL CHECK (
            status IN ('clean', 'violations_detected', 'evaluation_error', 'violations_and_errors')
        ),
        evaluated_packs_json TEXT NOT NULL,
        evaluation_errors_json TEXT NOT NULL,
        PRIMARY KEY (audit_id, call_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS findings (
        audit_id TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        call_id TEXT NOT NULL,
        policy_pack_id TEXT NOT NULL,
        policy_pack_version TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        rule_version TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        status TEXT NOT NULL,
        title TEXT NOT NULL,
        explanation TEXT NOT NULL,
        turn_indices_json TEXT NOT NULL,
        event_ids_json TEXT NOT NULL,
        excerpts_json TEXT NOT NULL,
        evaluated_at_utc TEXT NOT NULL,
        evaluation_metadata_json TEXT NOT NULL,
        content_digest TEXT NOT NULL,
        PRIMARY KEY (audit_id, finding_id),
        FOREIGN KEY (audit_id, call_id)
            REFERENCES conversation_audit_results(audit_id, call_id)
            ON DELETE RESTRICT
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS evidence_references (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        audit_id TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        ref_index INTEGER NOT NULL CHECK (ref_index >= 0),
        source_type TEXT NOT NULL,
        turn_index INTEGER,
        event_id TEXT,
        field_path TEXT,
        excerpt TEXT,
        FOREIGN KEY (audit_id, finding_id)
            REFERENCES findings(audit_id, finding_id)
            ON DELETE RESTRICT,
        UNIQUE (audit_id, finding_id, ref_index)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_events (
        seq_id INTEGER PRIMARY KEY,
        event_id TEXT NOT NULL UNIQUE,
        hash_version TEXT NOT NULL,
        event_type TEXT NOT NULL,
        occurred_at_utc TEXT NOT NULL,
        batch_id TEXT REFERENCES ingestion_batches(batch_id) ON DELETE RESTRICT,
        audit_id TEXT REFERENCES audit_runs(audit_id) ON DELETE RESTRICT,
        payload_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL
    );
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
    BEFORE UPDATE ON audit_events
    BEGIN
        SELECT RAISE(ABORT, 'audit_events is append-only; updates are prohibited.');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
    BEFORE DELETE ON audit_events
    BEGIN
        SELECT RAISE(ABORT, 'audit_events is append-only; deletions are prohibited.');
    END;
    """,
    "CREATE INDEX IF NOT EXISTS idx_audit_runs_evaluated_at ON audit_runs(evaluated_at_utc DESC);",
    "CREATE INDEX IF NOT EXISTS idx_audit_runs_batch_id ON audit_runs(batch_id);",
    "CREATE INDEX IF NOT EXISTS idx_conv_results_call_id ON conversation_audit_results(call_id);",
    "CREATE INDEX IF NOT EXISTS idx_findings_call_id ON findings(call_id);",
    "CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);",
    "CREATE INDEX IF NOT EXISTS idx_findings_rule_id ON findings(rule_id);",
    "CREATE INDEX IF NOT EXISTS idx_evidence_audit_finding ON evidence_references(audit_id, finding_id);",
    "CREATE INDEX IF NOT EXISTS idx_audit_events_audit_id ON audit_events(audit_id);",
    "CREATE INDEX IF NOT EXISTS idx_audit_events_batch_id ON audit_events(batch_id);",
)


_REQUIRED_V1_TABLES: frozenset[str] = frozenset(
    {
        "schema_migrations",
        "ingestion_batches",
        "audit_runs",
        "conversation_audit_results",
        "findings",
        "evidence_references",
        "audit_events",
    }
)
_REQUIRED_V1_TRIGGERS: frozenset[str] = frozenset(
    {
        "trg_audit_events_no_update",
        "trg_audit_events_no_delete",
    }
)


def _list_schema_objects(conn: sqlite3.Connection, obj_type: str) -> set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = ? AND name NOT LIKE 'sqlite_%';",
        (obj_type,),
    ).fetchall()
    return {str(r["name"]) for r in rows}


def _apply_v1(conn: sqlite3.Connection) -> None:
    for stmt in _MIGRATION_V1_STATEMENTS:
        conn.execute(stmt)
    now_utc = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO schema_migrations (version, name, applied_at_utc) VALUES (?, ?, ?);",
        (1, "initial_verity_storage_and_hash_chain", now_utc),
    )


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Return the highest applied migration version, or 0 if uninitialized."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations';"
    ).fetchone()
    if row is None:
        return 0
    ver_row = conn.execute("SELECT COALESCE(MAX(version), 0) AS ver FROM schema_migrations;").fetchone()
    return int(ver_row["ver"]) if ver_row is not None else 0


def initialize_database(db_path: Path) -> int:
    """Idempotently initialize or migrate the SQLite database up to SCHEMA_VERSION."""

    def _init_tx() -> int:
        with write_transaction(db_path) as conn:
            current = get_schema_version(conn)
            if current > SCHEMA_VERSION:
                raise StorageSchemaError(
                    f"Database schema version {current} is newer than supported version {SCHEMA_VERSION}."
                )
            existing_tables = _list_schema_objects(conn, "table")
            if current == 0:
                non_migration_tables = existing_tables - {"schema_migrations"}
                if non_migration_tables:
                    raise StorageSchemaError(
                        "Existing database contains tables without a valid schema_migrations record: "
                        + ", ".join(sorted(non_migration_tables))
                    )
                _apply_v1(conn)
                return 1

            missing_tables = _REQUIRED_V1_TABLES - existing_tables
            if missing_tables:
                raise StorageSchemaError(
                    "Inconsistent database schema: missing required tables: "
                    + ", ".join(sorted(missing_tables))
                )
            existing_triggers = _list_schema_objects(conn, "trigger")
            missing_triggers = _REQUIRED_V1_TRIGGERS - existing_triggers
            if missing_triggers:
                raise StorageSchemaError(
                    "Inconsistent database schema: missing append-only triggers: "
                    + ", ".join(sorted(missing_triggers))
                )
            return current

    return run_with_write_retry(_init_tx)


def inspect_schema_version(db_path: Path) -> int:
    """Read schema version from an existing database without modifying it."""
    conn = open_connection(db_path, read_only=True)
    try:
        return get_schema_version(conn)
    except sqlite3.Error as exc:
        raise StorageSchemaError(f"Failed to inspect schema version for {db_path}: {exc}") from exc
    finally:
        conn.close()
