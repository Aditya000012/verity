"""Provider-neutral voice agent event contracts, adapters, HTTP boundary, and producer."""

from verity.integrations.adapters import (
    ADAPTER_REGISTRY,
    AdapterValidationError,
    CanonicalVoiceEventAdapter,
    LocalWebhookTelephonyAdapter,
    SimulatedVoiceProducer,
    VoiceIngestionGateway,
    VoicePlatformAdapter,
    build_sample_voice_call_events,
)
from verity.integrations.contracts import (
    SUPPORTED_VOICE_CONTRACT_VERSIONS,
    VOICE_EVENT_CONTRACT_VERSION,
    VoiceEventContract,
    normalize_speaker_role,
)
from verity.integrations.http_server import VerityIngestionHTTPServer

__all__ = [
    "ADAPTER_REGISTRY",
    "AdapterValidationError",
    "CanonicalVoiceEventAdapter",
    "LocalWebhookTelephonyAdapter",
    "SUPPORTED_VOICE_CONTRACT_VERSIONS",
    "SimulatedVoiceProducer",
    "VOICE_EVENT_CONTRACT_VERSION",
    "VerityIngestionHTTPServer",
    "VoiceEventContract",
    "VoiceIngestionGateway",
    "VoicePlatformAdapter",
    "build_sample_voice_call_events",
    "normalize_speaker_role",
]
