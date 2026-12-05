"""Storage domain models for persisted audit runs, events, and chain verification."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from verity.detection.models import (
    ConversationAuditResult,
    EvidenceReference,
    Finding,
    PackEvaluationSummary,
    RuleExecutionError,
)


class StorageError(RuntimeError):
    """Base error for persistence, schema, or transactional failures."""


class StorageConflictError(StorageError):
    """Raised when a duplicate identifier conflicts with existing stored content."""


class StorageSchemaError(StorageError):
    """Raised when database schema initialization or migration fails."""


class ChainVerificationResult(BaseModel):
    """Structured result of independent SHA-256 audit hash-chain verification."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    events_checked: int = Field(ge=0)
    first_failing_seq_id: int | None = Field(default=None, ge=1)
    failure_category: str | None = None
    message: str
    tip_hash: str
    hash_version: str


class AuditEventRecord(BaseModel):
    """Single canonical, hash-chained audit history event."""

    model_config = ConfigDict(extra="forbid")

    seq_id: int = Field(ge=1)
    event_id: str
    hash_version: str
    event_type: str
    occurred_at_utc: datetime
    batch_id: str | None = None
    audit_id: str | None = None
    payload: dict[str, Any]
    prev_hash: str
    event_hash: str


class StoredBatchSummary(BaseModel):
    """Persisted Phase 1 ingestion batch summary (without retaining full raw files)."""

    model_config = ConfigDict(extra="forbid")

    batch_id: str
    source_name: str
    source_format: Literal["json", "jsonl"]
    file_sha256: str
    utf8_valid: bool | None = None
    ingested_at_utc: datetime
    total_records: int = Field(ge=0)
    accepted_count: int = Field(ge=0)
    rejected_count: int = Field(ge=0)
    rejected_records: list[dict[str, Any]] = Field(default_factory=list)


class StoredAuditRunSummary(BaseModel):
    """Lightweight audit run summary for history listing."""

    model_config = ConfigDict(extra="forbid")

    audit_id: str
    batch_id: str | None = None
    evaluated_at_utc: datetime
    policy_packs_used: list[dict[str, str]]
    total_conversations: int = Field(ge=0)
    clean_count: int = Field(ge=0)
    violating_count: int = Field(ge=0)
    error_count: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    total_evaluation_errors: int = Field(ge=0)
    overall_status: Literal[
        "clean",
        "violations_detected",
        "evaluation_error",
        "violations_and_errors",
    ]
    source_name: str | None = None
    accepted_count: int | None = None
    rejected_count: int | None = None


class StoredAuditRecord(BaseModel):
    """Complete reconstructed audit run loaded from persistent SQLite storage."""

    model_config = ConfigDict(extra="forbid")

    summary: StoredAuditRunSummary
    batch: StoredBatchSummary | None = None
    conversation_results: list[ConversationAuditResult] = Field(default_factory=list)


class PersistAuditOutcome(BaseModel):
    """Result returned after transactional audit persistence."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["persisted", "already_exists"]
    audit_id: str
    batch_id: str
    events_appended: int = Field(ge=0)
    latest_chain_hash: str
