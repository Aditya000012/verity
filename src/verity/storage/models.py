"""Storage domain models for persisted audit runs, events, and chain verification."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from verity.detection.models import (
    ConversationAuditResult,
    EvidenceReference,
    Finding,
    PackEvaluationSummary,
    RuleExecutionError,
)


class AuditLifecycleState(StrEnum):
    """Explicit persisted lifecycle states for audit submission & recovery orchestration."""

    RECEIVED = "received"
    VALIDATING = "validating"
    ACCEPTED = "accepted"
    PROCESSING = "processing"
    EVALUATED = "evaluated"
    PERSISTING = "persisting"
    COMPLETED = "completed"
    COMPLETED_WITH_ERRORS = "completed_with_errors"
    FAILED = "failed"
    INTERRUPTED = "interrupted"
    RECOVERABLE = "recoverable"


TERMINAL_LIFECYCLE_STATES: frozenset[AuditLifecycleState] = frozenset(
    {
        AuditLifecycleState.COMPLETED,
        AuditLifecycleState.COMPLETED_WITH_ERRORS,
        AuditLifecycleState.FAILED,
    }
)

ALLOWED_LIFECYCLE_TRANSITIONS: dict[AuditLifecycleState, frozenset[AuditLifecycleState]] = {
    AuditLifecycleState.RECEIVED: frozenset(
        {
            AuditLifecycleState.VALIDATING,
            AuditLifecycleState.INTERRUPTED,
            AuditLifecycleState.FAILED,
        }
    ),
    AuditLifecycleState.VALIDATING: frozenset(
        {
            AuditLifecycleState.ACCEPTED,
            AuditLifecycleState.FAILED,
            AuditLifecycleState.INTERRUPTED,
            AuditLifecycleState.RECOVERABLE,
        }
    ),
    AuditLifecycleState.ACCEPTED: frozenset(
        {
            AuditLifecycleState.PROCESSING,
            AuditLifecycleState.FAILED,
            AuditLifecycleState.INTERRUPTED,
            AuditLifecycleState.RECOVERABLE,
        }
    ),
    AuditLifecycleState.PROCESSING: frozenset(
        {
            AuditLifecycleState.EVALUATED,
            AuditLifecycleState.FAILED,
            AuditLifecycleState.INTERRUPTED,
            AuditLifecycleState.RECOVERABLE,
        }
    ),
    AuditLifecycleState.EVALUATED: frozenset(
        {
            AuditLifecycleState.PERSISTING,
            AuditLifecycleState.FAILED,
            AuditLifecycleState.INTERRUPTED,
            AuditLifecycleState.RECOVERABLE,
        }
    ),
    AuditLifecycleState.PERSISTING: frozenset(
        {
            AuditLifecycleState.COMPLETED,
            AuditLifecycleState.COMPLETED_WITH_ERRORS,
            AuditLifecycleState.FAILED,
            AuditLifecycleState.RECOVERABLE,
        }
    ),
    AuditLifecycleState.INTERRUPTED: frozenset(
        {
            AuditLifecycleState.RECOVERABLE,
            AuditLifecycleState.PROCESSING,
            AuditLifecycleState.FAILED,
        }
    ),
    AuditLifecycleState.RECOVERABLE: frozenset(
        {
            AuditLifecycleState.VALIDATING,
            AuditLifecycleState.PROCESSING,
            AuditLifecycleState.FAILED,
        }
    ),
    AuditLifecycleState.COMPLETED: frozenset(),
    AuditLifecycleState.COMPLETED_WITH_ERRORS: frozenset(),
    AuditLifecycleState.FAILED: frozenset(),
}


def validate_lifecycle_transition(
    current: AuditLifecycleState, target: AuditLifecycleState
) -> None:
    """Validate an audit lifecycle state transition fail-closed."""
    allowed = ALLOWED_LIFECYCLE_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        raise InvalidLifecycleTransitionError(
            f"Illegal audit lifecycle transition {current.value!r} -> {target.value!r}."
        )


class StorageError(RuntimeError):
    """Base error for persistence, schema, or transactional failures."""


class StorageConflictError(StorageError):
    """Raised when a duplicate identifier conflicts with existing stored content."""


class InvalidLifecycleTransitionError(StorageConflictError):
    """Raised when an invalid or impossible audit lifecycle transition is attempted."""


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
    trust_boundary_note: str = (
        "Local SQLite hash chaining is tamper-evident, not privileged-admin immutable; "
        "external WORM or KMS-signed anchoring is required for root-level immutability."
    )
    verified_subsystems: list[str] = Field(default_factory=list)


class LifecycleTransitionEntry(BaseModel):
    """Single audited step in an audit submission lifecycle history."""

    model_config = ConfigDict(extra="forbid")

    from_state: AuditLifecycleState | None = None
    to_state: AuditLifecycleState
    at_utc: datetime
    note: str | None = None


class AuditLifecycleRecord(BaseModel):
    """Persisted operational lifecycle, idempotency lease, and recovery state."""

    model_config = ConfigDict(extra="forbid")

    submission_id: str
    request_fingerprint: str
    source_name: str
    state: AuditLifecycleState
    batch_id: str | None = None
    audit_id: str | None = None
    stream_id: str | None = None
    attempt_count: int = Field(ge=1)
    fence_epoch: int = Field(ge=1)
    owner_token: str | None = None
    lease_expires_at_utc: datetime | None = None
    error_category: str | None = None
    error_message: str | None = None
    history: list[LifecycleTransitionEntry] = Field(default_factory=list)
    created_at_utc: datetime
    updated_at_utc: datetime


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


class CallTraceStage(StrEnum):
    """Explicit 10-step call-to-audit lifecycle stages (terminal and non-terminal)."""

    RECEIVED = "received"
    PROVENANCE_VALIDATED = "provenance_validated"
    EVENT_PERSISTED = "event_persisted"
    RECONSTRUCTING = "reconstructing"
    APPLICABILITY_RESOLVED = "applicability_resolved"
    EVALUATING = "evaluating"
    FINDINGS_GENERATED = "findings_generated"
    PERSISTED = "persisted"
    COMPLETED = "completed"
    COMPLETED_WITH_ERRORS = "completed_with_errors"
    REJECTED = "rejected"
    FAILED = "failed"
    INCOMPLETE_OPEN = "incomplete_open"
    RECOVERED = "recovered"


TERMINAL_CALL_TRACE_STAGES: frozenset[CallTraceStage] = frozenset(
    {
        CallTraceStage.COMPLETED,
        CallTraceStage.COMPLETED_WITH_ERRORS,
        CallTraceStage.REJECTED,
        CallTraceStage.FAILED,
    }
)


class CallTraceStep(BaseModel):
    """Timestamped transition step within a call's audit trace."""

    model_config = ConfigDict(extra="forbid")

    stage: CallTraceStage
    at_utc: datetime
    event_id: str | None = None
    note: str | None = None


class CallTraceRecord(BaseModel):
    """Complete per-call traceability ledger linking receipt, validation, findings, and audit."""

    model_config = ConfigDict(extra="forbid")

    call_id: str
    stream_id: str
    source_channel: str
    current_stage: CallTraceStage
    terminal_status: str | None = None
    received_at_utc: datetime
    completed_at_utc: datetime | None = None
    first_event_id: str | None = None
    last_event_id: str | None = None
    event_ids: list[str] = Field(default_factory=list)
    retry_count: int = Field(default=0, ge=0)
    duplicate_count: int = Field(default=0, ge=0)
    conflicting_duplicate_count: int = Field(default=0, ge=0)
    provenance_tier: str
    applicable_packs: list[str] = Field(default_factory=list)
    inapplicable_packs: list[str] = Field(default_factory=list)
    batch_id: str | None = None
    audit_id: str | None = None
    finding_ids: list[str] = Field(default_factory=list)
    failure_category: str | None = None
    failure_reason: str | None = None
    stage_history: list[CallTraceStep] = Field(default_factory=list)
    updated_at_utc: datetime


IngressEventStatus = Literal[
    "pending",
    "processing",
    "retry_wait",
    "processed",
    "quarantined",
    "dead_letter",
]

WorkerStatus = Literal[
    "starting",
    "running",
    "stopping",
    "stopped",
    "recovering",
    "failed",
    "degraded",
    "not_started",
]


class IngressQueueItem(BaseModel):
    """Single durably spooled voice event claimed from SQLite ingress_queue."""

    model_config = ConfigDict(extra="forbid")

    queue_id: int = Field(ge=1)
    stream_id: str
    call_id: str
    event_id: str
    source_channel: str
    contract_version: str
    payload_sha256: str
    raw_event_json: str
    provenance_tier: str
    status: IngressEventStatus
    attempts: int = Field(ge=0)
    max_attempts: int = Field(ge=1)
    next_attempt_at_utc: datetime
    received_at_utc: datetime
    updated_at_utc: datetime


class EnqueueIngressOutcome(BaseModel):
    """Result returned strictly after durable SQLite spooling succeeds."""

    model_config = ConfigDict(extra="forbid")

    disposition: Literal["accepted_new", "duplicate_idempotent", "conflicting_duplicate"]
    queue_id: int | None = None
    stream_id: str
    call_id: str
    event_id: str
    provenance_tier: str
    payload_sha256: str
    pending_backlog: int = Field(ge=0)
    message: str


class WorkerStateRecord(BaseModel):
    """Persisted continuous worker lifecycle state and counters."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str
    stream_id: str
    status: WorkerStatus
    owner_token: str | None = None
    heartbeat_at_utc: datetime
    last_checkpoint_at_utc: datetime | None = None
    batches_committed: int = Field(ge=0)
    events_processed: int = Field(ge=0)
    calls_completed: int = Field(ge=0)
    retries_total: int = Field(ge=0)
    failures_total: int = Field(ge=0)
    last_error: str | None = None
    started_at_utc: datetime
    updated_at_utc: datetime


class OperationalMetricsSnapshot(BaseModel):
    """Honest operational telemetry derived strictly from persisted SQLite and live worker state."""

    model_config = ConfigDict(extra="forbid")

    measured_at_utc: datetime
    db_path: str
    db_size_bytes: int = Field(ge=0)
    accepted_calls: int = Field(ge=0)
    rejected_calls: int = Field(ge=0)
    completed_calls: int = Field(ge=0)
    failed_calls: int = Field(ge=0)
    processing_failures: int = Field(ge=0)
    pending_backlog: int = Field(ge=0)
    retry_wait_events: int = Field(ge=0)
    dead_letter_events: int = Field(ge=0)
    retry_counts: int = Field(ge=0)
    duplicate_events: int = Field(ge=0)
    conflicting_duplicates: int = Field(ge=0)
    incomplete_calls: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    total_audit_runs: int = Field(ge=0)
    evaluation_throughput_cps: float = Field(ge=0.0)
    end_to_end_latency_ms: dict[str, float | int | None]
    worker_status: WorkerStatus
    worker_id: str | None = None
    worker_heartbeat_at_utc: datetime | None = None
    last_successful_checkpoint: dict[str, Any] | None = None
    audit_integrity_status: dict[str, Any]
