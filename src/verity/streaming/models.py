"""Data models, error contracts, and resource limits for continuous streaming ingestion."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from verity.ingestion.models import (
    SUPPORTED_SCHEMA_VERSIONS,
    EffectiveProvenance,
    IngestionLimits,
    ProvenanceClaim,
    RecordEvidence,
    RejectedRecord,
    StructuredEvent,
    TranscriptTurn,
    UntrustedClaimWarning,
    parse_aware_iso_datetime,
)
from verity.storage.models import ChainVerificationResult


class StreamError(RuntimeError):
    """Base error for stream-level failures (non-record-isolated failures)."""

    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category
        self.message = message


class StreamCheckpointError(StreamError):
    """Raised when stream checkpoint state conflicts with SQLite ledger or source file."""


class StreamConcurrencyError(StreamError):
    """Raised when another active worker holds the stream lease or advanced the checkpoint."""


class StreamBackpressureError(StreamError):
    """Raised fail-closed when bounded memory/backpressure limits prevent safe buffering."""


class StreamRecordKind(StrEnum):
    """Canonical record kinds accepted from a JSONL stream or event producer."""

    CONVERSATION_STARTED = "conversation_started"
    TRANSCRIPT_TURN = "transcript_turn"
    STRUCTURED_EVENT = "structured_event"
    CONVERSATION_COMPLETED = "conversation_completed"
    CONVERSATION_FAILED = "conversation_failed"
    CONVERSATION_RECORD = "conversation_record"


class IncompleteConversationPolicy(StrEnum):
    """Explicit handling policy for conversations still open when a stream ends/flushes."""

    KEEP_OPEN = "keep_open"
    FAIL_QUARANTINE = "fail_quarantine"
    FAIL_STREAM = "fail_stream"


class StreamErrorCategory(StrEnum):
    """Structured error classifications separating record-level vs stream-level failures."""

    # Record-level / conversation-level isolated errors
    MALFORMED_JSON = "MALFORMED_JSON"
    INVALID_UTF8 = "INVALID_UTF8"
    RECORD_TOO_LARGE = "RECORD_TOO_LARGE"
    MISSING_IDENTIFIER = "MISSING_IDENTIFIER"
    UNSUPPORTED_SCHEMA_VERSION = "UNSUPPORTED_SCHEMA_VERSION"
    DUPLICATE_EVENT_RETRANSMISSION = "DUPLICATE_EVENT_RETRANSMISSION"
    CONFLICTING_DUPLICATE_EVENT = "CONFLICTING_DUPLICATE_EVENT"
    INVALID_TIMESTAMP = "INVALID_TIMESTAMP"
    OUT_OF_ORDER_UNSAFE = "OUT_OF_ORDER_UNSAFE"
    INVALID_PROVENANCE = "INVALID_PROVENANCE"
    CONVERSATION_SIZE_LIMIT_EXCEEDED = "CONVERSATION_SIZE_LIMIT_EXCEEDED"
    INVALID_CONVERSATION_STATE = "INVALID_CONVERSATION_STATE"
    CONVERSATION_FAILED = "CONVERSATION_FAILED"
    INCOMPLETE_CONVERSATION = "INCOMPLETE_CONVERSATION"
    SCHEMA_VALIDATION_ERROR = "SCHEMA_VALIDATION_ERROR"
    NORMALIZATION_FAILED = "NORMALIZATION_FAILED"

    # Stream-level / persistence / backpressure errors
    STREAM_INTERRUPTED = "STREAM_INTERRUPTED"
    INPUT_CHANGED_ON_RESUME = "INPUT_CHANGED_ON_RESUME"
    CHECKPOINT_INCONSISTENCY = "CHECKPOINT_INCONSISTENCY"
    CONCURRENT_STREAM_ACTIVE = "CONCURRENT_STREAM_ACTIVE"
    BACKPRESSURE_LIMIT_EXCEEDED = "BACKPRESSURE_LIMIT_EXCEEDED"
    TIME_LIMIT_EXCEEDED = "TIME_LIMIT_EXCEEDED"
    DATABASE_BUSY = "DATABASE_BUSY"
    TRANSACTION_FAILED = "TRANSACTION_FAILED"


class StreamResourceLimits(BaseModel):
    """Configurable backpressure and bounded-memory settings for stream processing."""

    model_config = ConfigDict(extra="forbid")

    batch_size: int = Field(default=100, ge=1)
    max_pending_events: int = Field(default=1000, ge=1)
    max_active_conversations: int = Field(default=500, ge=1)
    max_conversation_size: int = Field(default=2000, ge=1)
    max_record_bytes: int = Field(default=256 * 1024, ge=1)
    max_records_per_run: int | None = Field(default=None, ge=1)
    max_processing_seconds: float | None = Field(default=None, gt=0.0)
    max_retained_issues: int = Field(default=500, ge=1)
    lease_ttl_seconds: float = Field(default=30.0, gt=0.0)
    ingestion_limits: IngestionLimits = Field(default_factory=IngestionLimits)


class StreamEventEnvelope(BaseModel):
    """Validated incoming streaming event carrying immutable ingestion boundary provenance."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str
    stream_record_kind: StreamRecordKind
    call_id: str = Field(min_length=1, max_length=128)
    event_id: str = Field(min_length=1, max_length=128)
    sequence_no: int | None = Field(default=None, ge=0)
    occurred_at: datetime | None = None
    line_number: int | None = Field(default=None, ge=1)
    byte_offset_end: int | None = Field(default=None, ge=0)
    payload: dict[str, Any] = Field(default_factory=dict)
    claimed_provenance: ProvenanceClaim | None = None
    effective_provenance: EffectiveProvenance
    record_evidence: RecordEvidence

    @field_validator("schema_version")
    @classmethod
    def _validate_schema_version(cls, value: str) -> str:
        if value not in SUPPORTED_SCHEMA_VERSIONS:
            supported = ", ".join(sorted(SUPPORTED_SCHEMA_VERSIONS))
            raise ValueError(
                f"Unsupported schema_version {value!r}. Supported versions: {supported}."
            )
        return value

    @field_validator("occurred_at", mode="before")
    @classmethod
    def _validate_occurred_at(cls, value: Any) -> datetime | None:
        if value is None:
            return None
        return parse_aware_iso_datetime(value, "stream_event.occurred_at")


class ConversationAssemblyState(BaseModel):
    """Serializable per-conversation reconstruction state persisted cleanly across checkpoints."""

    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(min_length=1, max_length=128)
    schema_version: str | None = None
    domain: str = "general"
    jurisdiction: str = "UNSPECIFIED"
    agent_id: str | None = None
    started_at: datetime | None = None
    caller_timezone: str | None = None
    started_event_id: str | None = None
    started_line_number: int | None = None
    untrusted_metadata: dict[str, Any] = Field(default_factory=dict)
    initial_warnings: list[UntrustedClaimWarning] = Field(default_factory=list)
    turns_by_index: dict[int, TranscriptTurn] = Field(default_factory=dict)
    turn_event_ids: dict[int, str] = Field(default_factory=dict)
    structured_events_by_id: dict[str, StructuredEvent] = Field(default_factory=dict)
    seen_event_digests: dict[str, str] = Field(default_factory=dict)
    completion_event_id: str | None = None
    completed_at: datetime | None = None
    expected_turn_count: int | None = Field(default=None, ge=1)
    final_turn_index: int | None = Field(default=None, ge=0)
    first_seen_line: int | None = None
    last_seen_line: int | None = None
    last_record_evidence: RecordEvidence | None = None

    def item_count(self) -> int:
        return len(self.turns_by_index) + len(self.structured_events_by_id)


class StreamRecordIssue(BaseModel):
    """Structured record-level or conversation-level diagnostic isolated from healthy calls."""

    model_config = ConfigDict(extra="forbid")

    line_number: int | None = Field(default=None, ge=1)
    byte_offset: int | None = Field(default=None, ge=0)
    call_id_hint: str | None = None
    event_id_hint: str | None = None
    category: StreamErrorCategory
    message: str
    fatal_to_conversation: bool = False
    record_evidence: RecordEvidence | None = None


class StreamProcessingStats(BaseModel):
    """Cumulative and bounded counters for continuous stream execution."""

    model_config = ConfigDict(extra="forbid")

    lines_read: int = 0
    blank_lines_skipped: int = 0
    events_ingested: int = 0
    conversations_completed: int = 0
    conversations_incomplete: int = 0
    incomplete_quarantined: int = 0
    duplicate_retransmissions: int = 0
    conflicting_duplicates: int = 0
    record_errors: int = 0
    out_of_order_events_reordered: int = 0
    rejected_conversations: int = 0
    audits_committed: int = 0
    total_findings: int = 0
    total_evaluation_errors: int = 0
    chunks_committed: int = 0
    peak_active_conversations: int = 0
    peak_pending_events: int = 0


class StreamCheckpoint(BaseModel):
    """Durable SQLite-backed processing boundary for a continuous stream."""

    model_config = ConfigDict(extra="forbid")

    stream_id: str = Field(min_length=1, max_length=128)
    source_name: str = Field(min_length=1)
    source_path: str | None = None
    input_mode: Literal["file", "programmatic"]
    status: Literal["in_progress", "completed", "interrupted", "failed"]
    last_committed_byte_offset: int = Field(ge=0)
    last_committed_line_number: int = Field(ge=0)
    committed_prefix_sha256: str = Field(min_length=64, max_length=64)
    file_size_at_commit: int = Field(ge=0)
    chunks_committed: int = Field(ge=0)
    fence_epoch: int = Field(ge=0)
    owner_token: str | None = None
    lease_expires_at_utc: datetime | None = None
    last_batch_id: str | None = None
    last_audit_id: str | None = None
    stats: StreamProcessingStats = Field(default_factory=StreamProcessingStats)
    updated_at_utc: datetime


class StreamProcessingReport(BaseModel):
    """Structured final report returned by CLI or programmatic stream processing."""

    model_config = ConfigDict(extra="forbid")

    stream_id: str
    source_name: str
    input_mode: Literal["file", "programmatic"]
    status: Literal["completed", "already_completed", "interrupted", "failed"]
    resumed_from_checkpoint: bool
    resumed_byte_offset: int = Field(ge=0)
    resumed_line_number: int = Field(ge=0)
    committed_byte_offset: int = Field(ge=0)
    committed_line_number: int = Field(ge=0)
    committed_prefix_sha256: str
    batches_committed: int = Field(ge=0)
    audit_ids: list[str] = Field(default_factory=list)
    batch_ids: list[str] = Field(default_factory=list)
    stats: StreamProcessingStats
    incomplete_call_ids: list[str] = Field(default_factory=list)
    issues_truncated: int = 0
    issues: list[StreamRecordIssue] = Field(default_factory=list)
    rejected_records_summary: list[RejectedRecord] = Field(default_factory=list)
    verification: ChainVerificationResult | None = None
    stream_error: str | None = None
    stream_error_category: StreamErrorCategory | None = None
