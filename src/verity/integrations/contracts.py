"""Versioned provider-neutral voice event contract and provenance enforcement."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from verity.ingestion.models import (
    SUPPORTED_SCHEMA_VERSIONS,
    EffectiveProvenance,
    ProvenanceClaim,
    TrustTier,
    parse_aware_iso_datetime,
)
from verity.ingestion.trusted_boundary import (
    DEFAULT_TRUSTED_BOUNDARY,
    TrustedEventIngestionInterface,
    build_untrusted_upload_provenance,
)
from verity.streaming.models import StreamRecordKind

VOICE_EVENT_CONTRACT_VERSION = "verity-voice-event/v1.0"
SUPPORTED_VOICE_CONTRACT_VERSIONS: frozenset[str] = frozenset({VOICE_EVENT_CONTRACT_VERSION})


def normalize_speaker_role(raw_role: str) -> Literal["agent", "user", "system"]:
    """Map provider role labels cleanly into canonical VERITY speaker roles."""
    cleaned = raw_role.strip().lower()
    if cleaned in {"agent", "assistant", "bot", "ai", "representative", "rep"}:
        return "agent"
    if cleaned in {"user", "customer", "caller", "borrower", "client", "human"}:
        return "user"
    if cleaned in {"system", "tool", "platform", "orchestrator"}:
        return "system"
    raise ValueError(
        f"Unsupported speaker/role {raw_role!r}; expected agent/customer/user/system."
    )


class VoiceEventContract(BaseModel):
    """Canonical, versioned provider-neutral event contract for voice-agent platforms."""

    model_config = ConfigDict(extra="forbid")

    contract_version: str = Field(default=VOICE_EVENT_CONTRACT_VERSION)
    schema_version: str = Field(default="1.0")
    event_kind: StreamRecordKind
    call_id: str = Field(min_length=1, max_length=128)
    event_id: str = Field(min_length=1, max_length=128)
    sequence_no: int | None = Field(default=None, ge=0)
    occurred_at: datetime | None = None
    source_platform: str = Field(default="generic_voice_agent", min_length=1, max_length=64)

    # Conversation lifecycle attributes (started/completed/failed)
    domain: str | None = None
    jurisdiction: str | None = None
    agent_id: str | None = None
    started_at: datetime | None = None
    caller_timezone: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    expected_turn_count: int | None = Field(default=None, ge=1)
    final_turn_index: int | None = Field(default=None, ge=0)
    failure_code: str | None = None
    failure_reason: str | None = None

    # Turn attributes (transcript_turn)
    turn_index: int | None = Field(default=None, ge=0)
    speaker: str | None = None
    text: str | None = None
    timestamp_offset_ms: int | None = Field(default=None, ge=0)
    asr_confidence: float | None = Field(default=None, ge=0.0, le=1.0)

    # Structured runtime telemetry attributes (structured_event)
    event_type: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    provenance: ProvenanceClaim | None = None

    # Full-conversation batch-style envelope (conversation_record)
    turns: list[dict[str, Any]] | None = None
    structured_events: list[dict[str, Any]] | None = None

    @field_validator("contract_version")
    @classmethod
    def _check_contract_version(cls, value: str) -> str:
        if value not in SUPPORTED_VOICE_CONTRACT_VERSIONS:
            supported = ", ".join(sorted(SUPPORTED_VOICE_CONTRACT_VERSIONS))
            raise ValueError(
                f"Unsupported contract_version {value!r}; supported: {supported}."
            )
        return value

    @field_validator("schema_version")
    @classmethod
    def _check_schema_version(cls, value: str) -> str:
        if value not in SUPPORTED_SCHEMA_VERSIONS:
            raise ValueError(f"Unsupported schema_version {value!r}.")
        return value

    @field_validator("occurred_at", "started_at", mode="before")
    @classmethod
    def _check_dates(cls, value: Any, info) -> datetime | None:
        if value is None:
            return None
        return parse_aware_iso_datetime(value, f"voice_event.{info.field_name}")

    @model_validator(mode="after")
    def _validate_kind_requirements(self) -> "VoiceEventContract":
        if self.event_kind == StreamRecordKind.CONVERSATION_STARTED:
            if not self.agent_id or not self.agent_id.strip():
                raise ValueError("conversation_started requires non-empty agent_id.")
            if self.started_at is None:
                raise ValueError("conversation_started requires timezone-aware started_at.")
        elif self.event_kind == StreamRecordKind.TRANSCRIPT_TURN:
            if self.turn_index is None:
                raise ValueError("transcript_turn requires integer turn_index >= 0.")
            if not self.speaker or not self.speaker.strip():
                raise ValueError("transcript_turn requires non-empty speaker/role.")
            normalize_speaker_role(self.speaker)
            if self.text is None:
                raise ValueError("transcript_turn requires text string.")
        elif self.event_kind == StreamRecordKind.STRUCTURED_EVENT:
            if not self.event_type or not self.event_type.strip():
                raise ValueError("structured_event requires non-empty event_type.")
        elif self.event_kind == StreamRecordKind.CONVERSATION_RECORD:
            if not self.turns or not self.agent_id or self.started_at is None:
                raise ValueError(
                    "conversation_record requires agent_id, started_at, and non-empty turns."
                )
        return self

    def enforce_boundary_provenance(
        self,
        *,
        boundary_id: str,
        trusted_interface: TrustedEventIngestionInterface = DEFAULT_TRUSTED_BOUNDARY,
    ) -> EffectiveProvenance:
        """Assign fail-closed effective provenance; external payloads never self-elevate."""
        if trusted_interface.is_trusted_ingestion_enabled():
            # Reserved for real authenticated runtime verification outside JSON payloads.
            return build_untrusted_upload_provenance(boundary_id)
        return build_untrusted_upload_provenance(boundary_id)

    def to_stream_frame_dict(
        self,
        *,
        claimed_header_claims: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Serialize into the canonical JSON object expected by ConversationReconstructor."""
        base: dict[str, Any] = {
            "schema_version": self.schema_version,
            "event_kind": self.event_kind.value,
            "call_id": self.call_id,
            "event_id": self.event_id,
        }
        if self.sequence_no is not None:
            base["sequence_no"] = self.sequence_no
        if self.occurred_at is not None:
            base["occurred_at"] = self.occurred_at.isoformat()

        meta = dict(self.metadata)
        meta.setdefault("source_platform", self.source_platform)
        meta.setdefault("contract_version", self.contract_version)
        if claimed_header_claims:
            meta["_untrusted_header_claims"] = dict(claimed_header_claims)

        if self.event_kind == StreamRecordKind.CONVERSATION_STARTED:
            base["agent_id"] = self.agent_id
            base["started_at"] = self.started_at.isoformat() if self.started_at else None
            if self.domain:
                base["domain"] = self.domain
            if self.jurisdiction:
                base["jurisdiction"] = self.jurisdiction
            if self.caller_timezone:
                base["caller_timezone"] = self.caller_timezone
            base["untrusted_metadata"] = meta
        elif self.event_kind == StreamRecordKind.TRANSCRIPT_TURN:
            assert self.speaker is not None
            turn_obj: dict[str, Any] = {
                "turn_index": self.turn_index,
                "speaker": normalize_speaker_role(self.speaker),
                "text": self.text,
            }
            if self.timestamp_offset_ms is not None:
                turn_obj["timestamp_offset_ms"] = self.timestamp_offset_ms
            if self.occurred_at is not None:
                turn_obj["occurred_at"] = self.occurred_at.isoformat()
            if self.asr_confidence is not None:
                turn_obj["asr_confidence"] = self.asr_confidence
            base["turn"] = turn_obj
        elif self.event_kind == StreamRecordKind.STRUCTURED_EVENT:
            base["event_type"] = self.event_type
            if self.turn_index is not None:
                base["turn_index"] = self.turn_index
            base["payload"] = dict(self.payload)
            if self.provenance is not None:
                base["provenance"] = self.provenance.model_dump(mode="json")
        elif self.event_kind == StreamRecordKind.CONVERSATION_COMPLETED:
            if self.expected_turn_count is not None:
                base["expected_turn_count"] = self.expected_turn_count
            if self.final_turn_index is not None:
                base["final_turn_index"] = self.final_turn_index
        elif self.event_kind == StreamRecordKind.CONVERSATION_FAILED:
            if self.failure_code:
                base["failure_code"] = self.failure_code
            if self.failure_reason:
                base["failure_reason"] = self.failure_reason
        elif self.event_kind == StreamRecordKind.CONVERSATION_RECORD:
            base["domain"] = self.domain or "general"
            base["jurisdiction"] = self.jurisdiction or "UNSPECIFIED"
            base["agent_id"] = self.agent_id
            base["started_at"] = self.started_at.isoformat() if self.started_at else None
            if self.caller_timezone:
                base["caller_timezone"] = self.caller_timezone
            base["turns"] = list(self.turns or [])
            base["structured_events"] = list(self.structured_events or [])
            base["untrusted_metadata"] = meta

        return base
