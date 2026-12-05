"""Transcript ingestion, provenance boundary, and quarantine handling."""

from verity.ingestion.models import (
    SUPPORTED_SCHEMA_VERSIONS,
    AcceptedRecord,
    Conversation,
    DerivedTrustState,
    EffectiveProvenance,
    IngestionLimits,
    ProvenanceClaim,
    RecordEvidence,
    RejectedRecord,
    SpeakerRole,
    StructuredEvent,
    TranscriptTurn,
    TrustedIngestionMetadata,
    TrustTier,
    UntrustedClaimWarning,
    ValidationErrorDetail,
    ValidationResult,
)
from verity.ingestion.trusted_boundary import (
    TrustedEventIngestionInterface,
    UnimplementedTrustedEventInterface,
)
from verity.ingestion.validator import validate_and_ingest_bytes

__all__ = [
    "SUPPORTED_SCHEMA_VERSIONS",
    "AcceptedRecord",
    "Conversation",
    "DerivedTrustState",
    "EffectiveProvenance",
    "IngestionLimits",
    "ProvenanceClaim",
    "RecordEvidence",
    "RejectedRecord",
    "SpeakerRole",
    "StructuredEvent",
    "TranscriptTurn",
    "TrustedEventIngestionInterface",
    "TrustedIngestionMetadata",
    "TrustTier",
    "UnimplementedTrustedEventInterface",
    "UntrustedClaimWarning",
    "ValidationErrorDetail",
    "ValidationResult",
    "validate_and_ingest_bytes",
]
