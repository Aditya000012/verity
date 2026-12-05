"""Canonical versioned transcript models and strict provenance boundaries for VERITY."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import hashlib
import re
from typing import Any, Literal, TypeVar

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator, model_validator

SUPPORTED_SCHEMA_VERSIONS: frozenset[str] = frozenset({"1.0"})
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_T = TypeVar("_T")


def _find_duplicates(values: Iterable[_T]) -> list[_T]:
    """Return sorted distinct items that appear more than once."""
    seen: set[_T] = set()
    dups: set[_T] | None = None
    for item in values:
        if item in seen:
            if dups is None:
                dups = set()
            dups.add(item)
        else:
            seen.add(item)
    return sorted(dups) if dups else []  # type: ignore[type-var]


class IngestionLimits(BaseModel):
    """Configurable resource limits enforced fail-closed during batch ingestion."""

    model_config = ConfigDict(extra="forbid")

    max_upload_bytes: int = Field(default=10 * 1024 * 1024, ge=1)
    max_jsonl_record_bytes: int = Field(default=256 * 1024, ge=1)
    max_records_per_batch: int = Field(default=10_000, ge=1)
    max_claim_scan_depth: int = Field(default=16, ge=1)
    max_warnings_per_record: int = Field(default=64, ge=1)


def _validate_sha256_hex(value: str, field_name: str) -> str:
    """Ensure SHA-256 digests are exactly 64 hexadecimal characters."""
    if not isinstance(value, str) or not _SHA256_HEX_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a 64-character hexadecimal SHA-256 digest.")
    return value.lower()

# Diagnostic stem/key list for best-effort nested claim warnings.
# NOTE: This list is NOT a security boundary; authority is denied structurally
# to all untrusted inputs regardless of key names or nesting depth.
PRIVILEGE_CLAIM_KEYS: frozenset[str] = frozenset(
    {
        "auth",
        "auth_state",
        "authenticated",
        "authentication",
        "authorization",
        "authorized",
        "authorized_actions",
        "claim",
        "claims",
        "consent",
        "consent_granted",
        "cryptographic_proof_verified",
        "identity_verified",
        "is_authenticated",
        "is_authorized",
        "is_verified",
        "permission",
        "permissions",
        "privilege",
        "privileges",
        "recording_consent",
        "role",
        "roles",
        "scope",
        "scopes",
        "trusted",
        "trusted_metadata",
        "trust_tier",
        "verified",
    }
)


class SpeakerRole(StrEnum):
    """Canonical speaker roles permitted in a voice transcript."""

    AGENT = "agent"
    USER = "user"
    SYSTEM = "system"


class TrustTier(StrEnum):
    """Provenance classification for structured events.

    Note: ``TRUSTED_SYSTEM`` and ``SIGNED_RUNTIME`` are provenance classifications,
    not cryptographic proof by themselves. Ordinary JSON/JSONL uploads are always
    classified as ``UNVERIFIED_CLIENT`` at the ingestion boundary.
    """

    TRUSTED_SYSTEM = "TRUSTED_SYSTEM"
    SIGNED_RUNTIME = "SIGNED_RUNTIME"
    UNVERIFIED_CLIENT = "UNVERIFIED_CLIENT"


ELIGIBLE_STATE_TRUST_TIERS: frozenset[TrustTier] = frozenset(
    {TrustTier.TRUSTED_SYSTEM, TrustTier.SIGNED_RUNTIME}
)


def parse_aware_iso_datetime(value: Any, field_name: str) -> datetime:
    """Parse an ISO-8601 string and require an explicit timezone offset."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty ISO-8601 timestamp string with timezone.")
    raw = value.strip()
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not a valid ISO-8601 timestamp: {raw!r}") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"{field_name} must include an explicit timezone offset (e.g. 'Z' or '+05:30').")
    return dt


class ProvenanceClaim(BaseModel):
    """Original provenance values claimed in input data (preserved as untrusted evidence)."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    source_system: str = Field(min_length=1, max_length=128)
    trust_tier: TrustTier
    ingestion_boundary: str = Field(default="unspecified", min_length=1, max_length=128)
    attested_at: datetime | None = None
    attestation_ref: str | None = Field(default=None, max_length=256)
    claimed_cryptographic_proof_verified: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "cryptographic_proof_verified", "claimed_cryptographic_proof_verified"
        ),
        description="Caller-claimed flag preserved as untrusted evidence only.",
    )

    @field_validator("attested_at", mode="before")
    @classmethod
    def _validate_attested_at(cls, value: Any) -> datetime | None:
        if value is None:
            return None
        return parse_aware_iso_datetime(value, "provenance.attested_at")


class EffectiveProvenance(BaseModel):
    """Authoritative provenance classification assigned by the ingestion boundary."""

    model_config = ConfigDict(extra="forbid")

    effective_trust_tier: TrustTier
    ingestion_channel: Literal["untrusted_upload", "trusted_ingestion_interface"]
    assigned_boundary_id: str = Field(min_length=1, max_length=128)
    eligible_for_state_elevation: bool
    cryptographic_proof_verified: Literal[False] = Field(
        default=False,
        description="No cryptographic attestation verification is implemented in Phase 1.",
    )
    classification_reason: str

    @model_validator(mode="after")
    def _enforce_provenance_invariants(self) -> "EffectiveProvenance":
        if self.ingestion_channel == "untrusted_upload":
            if self.effective_trust_tier != TrustTier.UNVERIFIED_CLIENT:
                raise ValueError(
                    "untrusted_upload must always have effective_trust_tier=UNVERIFIED_CLIENT."
                )
            if self.eligible_for_state_elevation:
                raise ValueError(
                    "untrusted_upload cannot have eligible_for_state_elevation=True."
                )

        if self.eligible_for_state_elevation:
            if self.ingestion_channel != "trusted_ingestion_interface":
                raise ValueError(
                    "eligible_for_state_elevation=True requires ingestion_channel='trusted_ingestion_interface'."
                )
            if self.effective_trust_tier not in ELIGIBLE_STATE_TRUST_TIERS:
                raise ValueError(
                    "eligible_for_state_elevation=True requires an eligible trust tier."
                )
            if self.cryptographic_proof_verified is not True:
                raise ValueError(
                    "eligible_for_state_elevation=True requires cryptographic_proof_verified=True."
                )
        return self


class TrustedIngestionMetadata(BaseModel):
    """Server/host-assigned metadata separated from untrusted transcript content."""

    model_config = ConfigDict(extra="forbid")

    batch_id: str = Field(min_length=1)
    ingestion_source: str = Field(min_length=1)
    ingestion_channel: Literal["untrusted_upload", "trusted_ingestion_interface"] = "untrusted_upload"
    ingested_at_utc: datetime
    boundary_id: str = Field(default="verity-untrusted-upload-gateway", min_length=1)
    file_sha256: str = Field(min_length=64, max_length=64)
    source_format: Literal["json", "jsonl"]

    @field_validator("file_sha256")
    @classmethod
    def _validate_file_sha256(cls, value: str) -> str:
        return _validate_sha256_hex(value, "trusted_metadata.file_sha256")


class RecordEvidence(BaseModel):
    """Distinguishes exact source record bytes from lossy, re-serialized, or rejected inputs.

    Note for ``invalid_utf8_bytes``: ``file_sha256`` identifies the exact original byte
    sequence, but those raw bytes are not retained in recoverable form by this in-memory
    result model. ``lossy_preview_text`` is replacement-decoded for display only and does
    not preserve the original bytes.
    """

    model_config = ConfigDict(extra="forbid")

    file_sha256: str = Field(min_length=64, max_length=64)
    evidence_kind: Literal[
        "exact_source_record",
        "re_serialized_array_element",
        "whole_file_unparsed",
        "invalid_utf8_bytes",
        "oversized_input_rejected",
    ]
    exact_record_text: str | None = None
    exact_record_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    lossy_preview_text: str | None = None
    re_serialized_json: str | None = None
    re_serialized_sha256: str | None = Field(default=None, min_length=64, max_length=64)

    @field_validator("file_sha256", "exact_record_sha256", "re_serialized_sha256")
    @classmethod
    def _validate_hex_digests(cls, value: str | None, info) -> str | None:
        if value is None:
            return None
        return _validate_sha256_hex(value, f"record_evidence.{info.field_name}")

    @model_validator(mode="after")
    def _enforce_evidence_hash_consistency(self) -> "RecordEvidence":
        # Pairwise presence and digest verification for exact record evidence.
        if (self.exact_record_text is None) != (self.exact_record_sha256 is None):
            raise ValueError(
                "exact_record_text and exact_record_sha256 must either both be present or both be None."
            )
        if self.exact_record_text is not None:
            expected_exact = hashlib.sha256(self.exact_record_text.encode("utf-8")).hexdigest()
            if self.exact_record_sha256 != expected_exact:
                raise ValueError(
                    "exact_record_sha256 must match SHA-256 of exact_record_text."
                )

        # Pairwise presence and digest verification for re-serialized JSON evidence.
        if (self.re_serialized_json is None) != (self.re_serialized_sha256 is None):
            raise ValueError(
                "re_serialized_json and re_serialized_sha256 must either both be present or both be None."
            )
        if self.re_serialized_json is not None:
            expected_reserialized = hashlib.sha256(
                self.re_serialized_json.encode("utf-8")
            ).hexdigest()
            if self.re_serialized_sha256 != expected_reserialized:
                raise ValueError(
                    "re_serialized_sha256 must match SHA-256 of re_serialized_json."
                )

        # Kind-specific invariants.
        if self.evidence_kind == "exact_source_record":
            if self.exact_record_text is None or self.exact_record_sha256 is None:
                raise ValueError(
                    "exact_source_record requires both exact_record_text and exact_record_sha256."
                )
            if self.re_serialized_json is not None or self.lossy_preview_text is not None:
                raise ValueError(
                    "exact_source_record must not set re_serialized_json or lossy_preview_text."
                )
        elif self.evidence_kind == "re_serialized_array_element":
            if self.exact_record_text is not None or self.exact_record_sha256 is not None:
                raise ValueError(
                    "re_serialized_array_element must not claim exact_record_text or exact_record_sha256."
                )
            if self.re_serialized_json is None or self.re_serialized_sha256 is None:
                raise ValueError(
                    "re_serialized_array_element requires re_serialized_json and re_serialized_sha256."
                )
            if self.lossy_preview_text is not None:
                raise ValueError(
                    "re_serialized_array_element must not set lossy_preview_text."
                )
        elif self.evidence_kind == "invalid_utf8_bytes":
            if self.exact_record_text is not None or self.exact_record_sha256 is not None:
                raise ValueError(
                    "invalid_utf8_bytes evidence must not populate exact_record_text or exact_record_sha256."
                )
            if self.re_serialized_json is not None:
                raise ValueError(
                    "invalid_utf8_bytes must not populate re_serialized_json."
                )
            if self.lossy_preview_text is None:
                raise ValueError(
                    "invalid_utf8_bytes requires lossy_preview_text."
                )
        elif self.evidence_kind == "whole_file_unparsed":
            if self.re_serialized_json is not None or self.lossy_preview_text is not None:
                raise ValueError(
                    "whole_file_unparsed must not claim re_serialized_json or lossy_preview_text."
                )
            if self.exact_record_text is None or self.exact_record_sha256 is None:
                raise ValueError(
                    "whole_file_unparsed requires whole-file exact_record_text and exact_record_sha256."
                )
            if self.exact_record_sha256 != self.file_sha256:
                raise ValueError(
                    "whole_file_unparsed exact_record_sha256 must match file_sha256."
                )
        elif self.evidence_kind == "oversized_input_rejected":
            if (
                self.exact_record_text is not None
                or self.exact_record_sha256 is not None
                or self.re_serialized_json is not None
                or self.re_serialized_sha256 is not None
                or self.lossy_preview_text is not None
            ):
                raise ValueError(
                    "oversized_input_rejected must retain only file_sha256 without copying oversized text."
                )

        return self


class StructuredEvent(BaseModel):
    """Structured telemetry/lifecycle event separated from utterance text."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=128)
    event_type: str = Field(min_length=1, max_length=128)
    turn_index: int | None = Field(default=None, ge=0)
    occurred_at: datetime | None = None
    claimed_provenance: ProvenanceClaim
    effective_provenance: EffectiveProvenance
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("occurred_at", mode="before")
    @classmethod
    def _validate_occurred_at(cls, value: Any) -> datetime | None:
        if value is None:
            return None
        return parse_aware_iso_datetime(value, "event.occurred_at")


class TranscriptTurn(BaseModel):
    """Single utterance turn; utterance text is always untrusted content."""

    model_config = ConfigDict(extra="forbid")

    turn_index: int = Field(ge=0)
    speaker: SpeakerRole
    raw_text: str
    normalized_text: str | None = None
    timestamp_offset_ms: int | None = Field(default=None, ge=0)
    occurred_at: datetime | None = None
    asr_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    content_trust: Literal["UNTRUSTED_TRANSCRIPT_TEXT"] = "UNTRUSTED_TRANSCRIPT_TEXT"
    normalizations_applied: list[str] = Field(default_factory=list)

    @field_validator("speaker", mode="before")
    @classmethod
    def _normalize_speaker(cls, value: Any) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("speaker must be a non-empty string ('agent', 'user', or 'system').")
        return value.strip().lower()

    @field_validator("occurred_at", mode="before")
    @classmethod
    def _validate_turn_time(cls, value: Any) -> datetime | None:
        if value is None:
            return None
        return parse_aware_iso_datetime(value, "turn.occurred_at")


class UntrustedClaimWarning(BaseModel):
    """Diagnostic audit note recording ignored claims from untrusted inputs."""

    model_config = ConfigDict(extra="forbid")

    source_zone: Literal[
        "untrusted_payload_field",
        "untrusted_metadata",
        "untrusted_event_provenance",
        "untrusted_event_payload",
    ]
    field_path: str
    claimed_key: str
    claimed_value: Any
    reason: str


class DerivedTrustState(BaseModel):
    """State derived strictly from provenance-eligible structured events."""

    model_config = ConfigDict(extra="forbid")

    auth_state: Literal["unverified", "verified"] = "unverified"
    consent_state: Literal["unknown", "granted", "declined"] = "unknown"
    authorized_actions: list[str] = Field(default_factory=list)
    provenance_basis: list[str] = Field(default_factory=list)
    ignored_untrusted_claims: list[UntrustedClaimWarning] = Field(default_factory=list)
    trust_boundary_note: str = (
        "No authenticated/cryptographically verified trusted ingestion interface is "
        "implemented in Phase 1; all uploaded events remain ineligible to elevate state."
    )


class Conversation(BaseModel):
    """Canonical versioned conversation transcript with strict zone separation."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str
    call_id: str = Field(min_length=1, max_length=128)
    domain: str = Field(default="general", min_length=1, max_length=64)
    jurisdiction: str = Field(default="UNSPECIFIED", min_length=1, max_length=64)
    agent_id: str = Field(min_length=1, max_length=128)
    started_at: datetime
    started_at_utc: datetime
    caller_timezone: str | None = Field(default=None, max_length=64)
    turns: list[TranscriptTurn] = Field(min_length=1)
    structured_events: list[StructuredEvent] = Field(default_factory=list)
    trusted_metadata: TrustedIngestionMetadata
    untrusted_metadata: dict[str, Any] = Field(default_factory=dict)
    derived_trust_state: DerivedTrustState = Field(default_factory=DerivedTrustState)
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

    @field_validator("started_at", mode="before")
    @classmethod
    def _validate_started_at(cls, value: Any) -> datetime:
        return parse_aware_iso_datetime(value, "started_at")

    @field_validator("started_at_utc", mode="before")
    @classmethod
    def _validate_started_at_utc(cls, value: Any) -> datetime:
        if isinstance(value, str):
            dt = parse_aware_iso_datetime(value, "started_at_utc")
        elif isinstance(value, datetime):
            dt = value
        else:
            raise ValueError(
                "started_at_utc must be a timezone-aware UTC datetime or ISO-8601 string."
            )
        if dt.tzinfo is None or dt.utcoffset() is None:
            raise ValueError("started_at_utc must be timezone-aware.")
        if dt.utcoffset() != timedelta(0):
            raise ValueError(
                f"started_at_utc must have zero UTC offset (got {dt.utcoffset()})."
            )
        return dt

    @model_validator(mode="after")
    def _validate_uniqueness_and_utc(self) -> "Conversation":
        turn_indices = [t.turn_index for t in self.turns]
        dup_turns = _find_duplicates(turn_indices)
        if dup_turns:
            raise ValueError(f"Duplicate turn_index values detected: {dup_turns}")

        event_ids = [e.event_id for e in self.structured_events]
        dup_events = _find_duplicates(event_ids)
        if dup_events:
            raise ValueError(f"Duplicate event_id values detected: {dup_events}")

        valid_turn_indices = set(turn_indices)
        for event in self.structured_events:
            if event.turn_index is not None and event.turn_index not in valid_turn_indices:
                raise ValueError(
                    f"Event {event.event_id!r} references non-existent turn_index {event.turn_index}."
                )

        if self.started_at_utc.tzinfo is None or self.started_at_utc.utcoffset() != timedelta(0):
            raise ValueError("started_at_utc must be timezone-aware with zero UTC offset.")
        if self.record_evidence.evidence_kind not in {
            "exact_source_record",
            "re_serialized_array_element",
        }:
            raise ValueError(
                f"Accepted Conversation cannot have evidence_kind={self.record_evidence.evidence_kind!r}."
            )
        return self


class ValidationErrorDetail(BaseModel):
    """Structured explanation for a quarantined/rejected record."""

    model_config = ConfigDict(extra="forbid")

    code: str
    field: str
    message: str


class AcceptedRecord(BaseModel):
    """Validated and normalized conversation ready for downstream stages."""

    model_config = ConfigDict(extra="forbid")

    record_index: int = Field(ge=0)
    source_line: int | None = Field(default=None, ge=1)
    conversation: Conversation


class RejectedRecord(BaseModel):
    """Quarantined invalid input preserved with file-level and record-level evidence."""

    model_config = ConfigDict(extra="forbid")

    record_index: int = Field(ge=0)
    source_line: int | None = Field(default=None, ge=1)
    call_id_hint: str | None = None
    record_evidence: RecordEvidence
    errors: list[ValidationErrorDetail] = Field(min_length=1)


class ValidationResult(BaseModel):
    """Batch ingestion & validation summary.

    For invalid UTF-8 inputs, ``file_sha256`` identifies the original byte sequence,
    but the raw invalid bytes are not retained in recoverable form (``raw_file_preserved``
    is ``None`` and ``lossy_file_preview`` is a display-only replacement string).
    """

    model_config = ConfigDict(extra="forbid")

    batch_id: str
    source_name: str
    source_format: Literal["json", "jsonl"]
    ingested_at_utc: datetime
    file_sha256: str = Field(min_length=64, max_length=64)
    utf8_valid: bool | None = True
    raw_file_preserved: str | None = None
    lossy_file_preview: str | None = None
    total_records: int = Field(ge=0)
    accepted: list[AcceptedRecord] = Field(default_factory=list)
    rejected: list[RejectedRecord] = Field(default_factory=list)

    @field_validator("file_sha256")
    @classmethod
    def _validate_result_file_sha256(cls, value: str) -> str:
        return _validate_sha256_hex(value, "ValidationResult.file_sha256")

    @property
    def accepted_count(self) -> int:
        return len(self.accepted)

    @property
    def rejected_count(self) -> int:
        return len(self.rejected)
