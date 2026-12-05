"""Boundary separation between untrusted uploads and trusted runtime ingestion."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Sequence

from verity.ingestion.models import EffectiveProvenance, StructuredEvent, TrustTier


def build_untrusted_upload_provenance(boundary_id: str) -> EffectiveProvenance:
    """Assign unconditional untrusted provenance to events from ordinary JSON/JSONL uploads."""
    return EffectiveProvenance(
        effective_trust_tier=TrustTier.UNVERIFIED_CLIENT,
        ingestion_channel="untrusted_upload",
        assigned_boundary_id=boundary_id,
        eligible_for_state_elevation=False,
        cryptographic_proof_verified=False,
        classification_reason=(
            "Event arrived via untrusted JSON/JSONL upload; claimed provenance fields are "
            "preserved as untrusted evidence only and cannot establish auth, consent, or authorization."
        ),
    )


class TrustedEventIngestionInterface(ABC):
    """Interface reserved for an authenticated, non-upload runtime event channel.

    A genuine trusted interface requires transport/cryptographic authentication outside
    transcript JSON payloads (for example, mTLS service identity or verified signed webhooks)
    and must never accept caller-supplied booleans or strings as proof of trust.
    """

    @abstractmethod
    def is_trusted_ingestion_enabled(self) -> bool:
        """Return True only when an authenticated, cryptographically verified channel is active."""

    @abstractmethod
    def ingest_authenticated_events(self, call_id: str) -> Sequence[StructuredEvent]:
        """Retrieve events attested by an authenticated runtime channel."""


class UnimplementedTrustedEventInterface(TrustedEventIngestionInterface):
    """Phase 1 default: no authenticated trusted runtime channel is implemented yet."""

    def is_trusted_ingestion_enabled(self) -> bool:
        return False

    def ingest_authenticated_events(self, call_id: str) -> Sequence[StructuredEvent]:
        raise NotImplementedError(
            "No authenticated or cryptographically verified trusted ingestion interface is "
            "implemented in Phase 1; all uploaded events remain untrusted."
        )


DEFAULT_TRUSTED_BOUNDARY: TrustedEventIngestionInterface = UnimplementedTrustedEventInterface()
