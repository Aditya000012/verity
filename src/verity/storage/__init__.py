"""SQLite WAL persistence and tamper-evident hash-chained audit history."""

from verity.storage.audit_log import (
    GENESIS_HASH,
    HASH_FORMAT_VERSION,
    append_audit_event,
    append_audit_event_in_tx,
    canonicalize_json,
    compute_event_hash,
    list_audit_events,
)
from verity.storage.database import open_connection, write_transaction
from verity.storage.models import (
    AuditEventRecord,
    ChainVerificationResult,
    PersistAuditOutcome,
    StorageConflictError,
    StorageError,
    StorageSchemaError,
    StoredAuditRecord,
    StoredAuditRunSummary,
    StoredBatchSummary,
)
from verity.storage.repository import AuditRepository
from verity.storage.schema import SCHEMA_VERSION, initialize_database, inspect_schema_version
from verity.storage.verification import verify_audit_chain, verify_audit_chain_conn

__all__ = [
    "AuditEventRecord",
    "AuditRepository",
    "ChainVerificationResult",
    "GENESIS_HASH",
    "HASH_FORMAT_VERSION",
    "PersistAuditOutcome",
    "SCHEMA_VERSION",
    "StorageConflictError",
    "StorageError",
    "StorageSchemaError",
    "StoredAuditRecord",
    "StoredAuditRunSummary",
    "StoredBatchSummary",
    "append_audit_event",
    "append_audit_event_in_tx",
    "canonicalize_json",
    "compute_event_hash",
    "initialize_database",
    "inspect_schema_version",
    "list_audit_events",
    "open_connection",
    "verify_audit_chain",
    "verify_audit_chain_conn",
    "write_transaction",
]
