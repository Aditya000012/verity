"""SQLite schema definitions, indexes, tamper-evident triggers, and versioned migrations."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from verity.storage.database import open_connection, run_with_write_retry, write_transaction
from verity.storage.models import StorageSchemaError

SCHEMA_VERSION = 4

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

_MIGRATION_V2_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS stream_checkpoints (
        stream_id TEXT PRIMARY KEY,
        source_name TEXT NOT NULL,
        source_path TEXT,
        input_mode TEXT NOT NULL CHECK (input_mode IN ('file', 'programmatic')),
        status TEXT NOT NULL CHECK (status IN ('in_progress', 'completed', 'interrupted', 'failed')),
        last_committed_byte_offset INTEGER NOT NULL CHECK (last_committed_byte_offset >= 0),
        last_committed_line_number INTEGER NOT NULL CHECK (last_committed_line_number >= 0),
        committed_prefix_sha256 TEXT NOT NULL,
        file_size_at_commit INTEGER NOT NULL CHECK (file_size_at_commit >= 0),
        chunks_committed INTEGER NOT NULL CHECK (chunks_committed >= 0),
        fence_epoch INTEGER NOT NULL CHECK (fence_epoch >= 0),
        owner_token TEXT,
        lease_expires_at_utc TEXT,
        last_batch_id TEXT REFERENCES ingestion_batches(batch_id) ON DELETE RESTRICT,
        last_audit_id TEXT REFERENCES audit_runs(audit_id) ON DELETE RESTRICT,
        stats_json TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS stream_active_conversations (
        stream_id TEXT NOT NULL REFERENCES stream_checkpoints(stream_id) ON DELETE CASCADE,
        call_id TEXT NOT NULL,
        state_json TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL,
        PRIMARY KEY (stream_id, call_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS stream_seen_events (
        stream_id TEXT NOT NULL REFERENCES stream_checkpoints(stream_id) ON DELETE CASCADE,
        call_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        event_kind TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        first_line_number INTEGER,
        committed_chunk INTEGER NOT NULL CHECK (committed_chunk >= 0),
        PRIMARY KEY (stream_id, call_id, event_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS stream_closed_calls (
        stream_id TEXT NOT NULL REFERENCES stream_checkpoints(stream_id) ON DELETE CASCADE,
        call_id TEXT NOT NULL,
        closed_chunk INTEGER NOT NULL CHECK (closed_chunk >= 0),
        PRIMARY KEY (stream_id, call_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_stream_checkpoints_source_path ON stream_checkpoints(source_path, updated_at_utc DESC);",
    "CREATE INDEX IF NOT EXISTS idx_stream_seen_events_lookup ON stream_seen_events(stream_id, call_id, event_id);",
    "CREATE INDEX IF NOT EXISTS idx_stream_closed_calls_lookup ON stream_closed_calls(stream_id, call_id);",
)

_REQUIRED_V2_TABLES: frozenset[str] = frozenset(
    {
        "stream_checkpoints",
        "stream_active_conversations",
        "stream_seen_events",
        "stream_closed_calls",
    }
)

_MIGRATION_V3_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS audit_lifecycle_runs (
        submission_id TEXT PRIMARY KEY,
        request_fingerprint TEXT NOT NULL,
        source_name TEXT NOT NULL,
        state TEXT NOT NULL CHECK (
            state IN (
                'received', 'validating', 'accepted', 'processing', 'evaluated',
                'persisting', 'completed', 'completed_with_errors',
                'failed', 'interrupted', 'recoverable'
            )
        ),
        batch_id TEXT REFERENCES ingestion_batches(batch_id) ON DELETE RESTRICT,
        audit_id TEXT REFERENCES audit_runs(audit_id) ON DELETE RESTRICT,
        stream_id TEXT REFERENCES stream_checkpoints(stream_id) ON DELETE RESTRICT,
        attempt_count INTEGER NOT NULL CHECK (attempt_count >= 1),
        fence_epoch INTEGER NOT NULL CHECK (fence_epoch >= 1),
        owner_token TEXT,
        lease_expires_at_utc TEXT,
        error_category TEXT,
        error_message TEXT,
        history_json TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_lifecycle_fingerprint ON audit_lifecycle_runs(request_fingerprint);",
    "CREATE INDEX IF NOT EXISTS idx_lifecycle_state_updated ON audit_lifecycle_runs(state, updated_at_utc DESC);",
    "CREATE INDEX IF NOT EXISTS idx_lifecycle_audit_id ON audit_lifecycle_runs(audit_id);",
)

_REQUIRED_V3_TABLES: frozenset[str] = frozenset(
    set(_REQUIRED_V2_TABLES) | {"audit_lifecycle_runs"}
)

_MIGRATION_V4_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS ingress_queue (
        queue_id INTEGER PRIMARY KEY AUTOINCREMENT,
        stream_id TEXT NOT NULL,
        call_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        source_channel TEXT NOT NULL,
        contract_version TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        raw_event_json TEXT NOT NULL,
        provenance_tier TEXT NOT NULL,
        status TEXT NOT NULL CHECK (
            status IN ('pending', 'processing', 'retry_wait', 'processed', 'quarantined', 'dead_letter')
        ),
        attempts INTEGER NOT NULL CHECK (attempts >= 0),
        max_attempts INTEGER NOT NULL CHECK (max_attempts >= 1),
        next_attempt_at_utc TEXT NOT NULL,
        lease_owner_token TEXT,
        lease_expires_at_utc TEXT,
        last_error_category TEXT,
        last_error_message TEXT,
        received_at_utc TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL,
        audit_id TEXT REFERENCES audit_runs(audit_id) ON DELETE RESTRICT,
        UNIQUE (stream_id, call_id, event_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS call_trace_lifecycle (
        call_id TEXT PRIMARY KEY,
        stream_id TEXT NOT NULL,
        source_channel TEXT NOT NULL,
        current_stage TEXT NOT NULL CHECK (
            current_stage IN (
                'received', 'provenance_validated', 'event_persisted',
                'reconstructing', 'applicability_resolved', 'evaluating',
                'findings_generated', 'persisted', 'completed',
                'completed_with_errors', 'rejected', 'failed',
                'incomplete_open', 'recovered'
            )
        ),
        terminal_status TEXT,
        received_at_utc TEXT NOT NULL,
        completed_at_utc TEXT,
        first_event_id TEXT,
        last_event_id TEXT,
        event_ids_json TEXT NOT NULL,
        retry_count INTEGER NOT NULL CHECK (retry_count >= 0),
        duplicate_count INTEGER NOT NULL CHECK (duplicate_count >= 0),
        conflicting_duplicate_count INTEGER NOT NULL CHECK (conflicting_duplicate_count >= 0),
        provenance_tier TEXT NOT NULL,
        applicable_packs_json TEXT NOT NULL,
        inapplicable_packs_json TEXT NOT NULL,
        batch_id TEXT REFERENCES ingestion_batches(batch_id) ON DELETE RESTRICT,
        audit_id TEXT REFERENCES audit_runs(audit_id) ON DELETE RESTRICT,
        finding_ids_json TEXT NOT NULL,
        failure_category TEXT,
        failure_reason TEXT,
        stage_history_json TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS worker_state (
        worker_id TEXT PRIMARY KEY,
        stream_id TEXT NOT NULL,
        status TEXT NOT NULL CHECK (
            status IN ('starting', 'running', 'stopping', 'stopped', 'recovering', 'failed', 'degraded')
        ),
        owner_token TEXT,
        heartbeat_at_utc TEXT NOT NULL,
        last_checkpoint_at_utc TEXT,
        batches_committed INTEGER NOT NULL CHECK (batches_committed >= 0),
        events_processed INTEGER NOT NULL CHECK (events_processed >= 0),
        calls_completed INTEGER NOT NULL CHECK (calls_completed >= 0),
        retries_total INTEGER NOT NULL CHECK (retries_total >= 0),
        failures_total INTEGER NOT NULL CHECK (failures_total >= 0),
        last_error TEXT,
        started_at_utc TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_ingress_status_due ON ingress_queue(stream_id, status, next_attempt_at_utc, queue_id);",
    "CREATE INDEX IF NOT EXISTS idx_ingress_call ON ingress_queue(call_id, queue_id);",
    "CREATE INDEX IF NOT EXISTS idx_call_trace_stage ON call_trace_lifecycle(current_stage, updated_at_utc DESC);",
    "CREATE INDEX IF NOT EXISTS idx_call_trace_audit ON call_trace_lifecycle(audit_id);",
    "CREATE INDEX IF NOT EXISTS idx_worker_state_updated ON worker_state(updated_at_utc DESC);",
)

_REQUIRED_V4_TABLES: frozenset[str] = frozenset(
    set(_REQUIRED_V3_TABLES) | {"ingress_queue", "call_trace_lifecycle", "worker_state"}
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


def _apply_v2(conn: sqlite3.Connection) -> None:
    for stmt in _MIGRATION_V2_STATEMENTS:
        conn.execute(stmt)
    now_utc = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO schema_migrations (version, name, applied_at_utc) VALUES (?, ?, ?);",
        (2, "streaming_checkpoints_and_recovery", now_utc),
    )


def _apply_v3(conn: sqlite3.Connection) -> None:
    for stmt in _MIGRATION_V3_STATEMENTS:
        conn.execute(stmt)
    now_utc = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO schema_migrations (version, name, applied_at_utc) VALUES (?, ?, ?);",
        (3, "audit_lifecycle_state_and_idempotency", now_utc),
    )


def _apply_v4(conn: sqlite3.Connection) -> None:
    for stmt in _MIGRATION_V4_STATEMENTS:
        conn.execute(stmt)
    now_utc = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO schema_migrations (version, name, applied_at_utc) VALUES (?, ?, ?);",
        (4, "durable_ingress_queue_call_traceability_and_worker_state", now_utc),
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
                _apply_v2(conn)
                _apply_v3(conn)
                _apply_v4(conn)
                return SCHEMA_VERSION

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
            if current == 1:
                _apply_v2(conn)
                _apply_v3(conn)
                _apply_v4(conn)
                return SCHEMA_VERSION
            if current == 2:
                missing_v2 = _REQUIRED_V2_TABLES - existing_tables
                if missing_v2:
                    raise StorageSchemaError(
                        "Inconsistent database schema: missing required streaming tables: "
                        + ", ".join(sorted(missing_v2))
                    )
                _apply_v3(conn)
                _apply_v4(conn)
                return SCHEMA_VERSION
            if current == 3:
                missing_v3 = _REQUIRED_V3_TABLES - existing_tables
                if missing_v3:
                    raise StorageSchemaError(
                        "Inconsistent database schema: missing required lifecycle/streaming tables: "
                        + ", ".join(sorted(missing_v3))
                    )
                _apply_v4(conn)
                return SCHEMA_VERSION

            missing_v4 = _REQUIRED_V4_TABLES - existing_tables
            if missing_v4:
                raise StorageSchemaError(
                    "Inconsistent database schema: missing required queue/traceability tables: "
                    + ", ".join(sorted(missing_v4))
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
