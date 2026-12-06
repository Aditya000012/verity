"""Extensible voice-agent platform adapters, durable ingress gateway, and local event producer."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
import json
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request

from verity.ingestion.models import ProvenanceClaim
from verity.ingestion.trusted_boundary import (
    DEFAULT_TRUSTED_BOUNDARY,
    TrustedEventIngestionInterface,
)
from verity.integrations.contracts import (
    VOICE_EVENT_CONTRACT_VERSION,
    VoiceEventContract,
    normalize_speaker_role,
)
from verity.observability import emit_structured_event, get_structured_logger
from verity.storage.audit_log import canonicalize_json, sha256_canonical
from verity.storage.models import EnqueueIngressOutcome
from verity.storage.repository import AuditRepository
from verity.streaming.models import StreamRecordKind


class AdapterValidationError(ValueError):
    """Raised when an incoming platform payload fails contract translation or bounds."""


class VoicePlatformAdapter(ABC):
    """Abstract adapter interface mapping platform-specific voice events to VERITY contracts."""

    platform_name: str

    @abstractmethod
    def translate(
        self,
        raw_payload: Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
    ) -> VoiceEventContract:
        """Validate and translate raw external event data into VoiceEventContract."""


def _extract_untrusted_header_claims(headers: Mapping[str, str] | None) -> dict[str, str]:
    if not headers:
        return {}
    claims: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower().strip()
        if any(tok in lk for tok in ("trust", "provenance", "auth", "verified", "privilege")):
            # Preserve as untrusted forensic evidence only; never elevate effective provenance.
            claims[lk] = str(v)[:256]
    return claims


class CanonicalVoiceEventAdapter(VoicePlatformAdapter):
    """Adapter for canonical `verity-voice-event/v1.0` and VERITY stream envelopes."""

    platform_name = "canonical_voice_event"

    def translate(
        self,
        raw_payload: Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
    ) -> VoiceEventContract:
        data = dict(raw_payload)
        raw_kind = data.get("event_kind") or data.get("record_type")
        if raw_kind is None and "turns" in data:
            raw_kind = StreamRecordKind.CONVERSATION_RECORD.value
        if not isinstance(raw_kind, str) or not raw_kind.strip():
            raise AdapterValidationError("Payload must specify 'event_kind'.")

        aliases = {
            "turn": StreamRecordKind.TRANSCRIPT_TURN.value,
            "utterance": StreamRecordKind.TRANSCRIPT_TURN.value,
            "call_started": StreamRecordKind.CONVERSATION_STARTED.value,
            "call_ended": StreamRecordKind.CONVERSATION_COMPLETED.value,
            "call_failed": StreamRecordKind.CONVERSATION_FAILED.value,
            "telemetry_event": StreamRecordKind.STRUCTURED_EVENT.value,
            "conversation": StreamRecordKind.CONVERSATION_RECORD.value,
        }
        normalized_kind = aliases.get(raw_kind.strip().lower(), raw_kind.strip().lower())

        # Flatten nested `turn` dict when callers post compact stream turn format.
        flat: dict[str, Any] = {
            "contract_version": data.get("contract_version", VOICE_EVENT_CONTRACT_VERSION),
            "schema_version": data.get("schema_version", "1.0"),
            "event_kind": normalized_kind,
            "call_id": data.get("call_id"),
            "event_id": data.get("event_id") or (f"{data.get('call_id')}_full" if normalized_kind == "conversation_record" else None),
            "sequence_no": data.get("sequence_no"),
            "occurred_at": data.get("occurred_at"),
            "source_platform": data.get("source_platform", self.platform_name),
            "domain": data.get("domain"),
            "jurisdiction": data.get("jurisdiction"),
            "agent_id": data.get("agent_id"),
            "started_at": data.get("started_at"),
            "caller_timezone": data.get("caller_timezone"),
            "metadata": dict(data.get("metadata") or data.get("untrusted_metadata") or {}),
            "expected_turn_count": data.get("expected_turn_count"),
            "final_turn_index": data.get("final_turn_index"),
            "failure_code": data.get("failure_code"),
            "failure_reason": data.get("failure_reason"),
            "event_type": data.get("event_type"),
            "payload": dict(data.get("payload") or {}),
            "provenance": data.get("provenance"),
            "turns": data.get("turns"),
            "structured_events": data.get("structured_events"),
        }
        turn_nested = data.get("turn") if isinstance(data.get("turn"), Mapping) else {}
        flat["turn_index"] = data.get("turn_index", turn_nested.get("turn_index"))
        flat["speaker"] = data.get("speaker", turn_nested.get("speaker"))
        flat["text"] = data.get("text", turn_nested.get("text", turn_nested.get("raw_text")))
        flat["timestamp_offset_ms"] = data.get(
            "timestamp_offset_ms", turn_nested.get("timestamp_offset_ms")
        )
        flat["asr_confidence"] = data.get("asr_confidence", turn_nested.get("asr_confidence"))

        # Preserve unknown extra fields inside untrusted metadata without dropping spoof evidence.
        known_keys = set(flat.keys()) | {"event_kind", "record_type", "turn", "untrusted_metadata"}
        for k, v in data.items():
            if k not in known_keys:
                flat["metadata"][k] = v

        try:
            return VoiceEventContract.model_validate(flat)
        except Exception as exc:
            raise AdapterValidationError(str(exc)) from exc


class LocalWebhookTelephonyAdapter(VoicePlatformAdapter):
    """Concrete local adapter translating webhook-style voice-agent payloads into VERITY contracts.

    Example input:
      {
        "event": "call.utterance" | "call.started" | "call.tool_event" | "call.ended" | "call.failed",
        "call_id": "call_1",
        "webhook_event_id": "wh_1",
        "timestamp": "2026-12-06T10:00:00Z",
        "role": "customer",
        "utterance_index": 1,
        "transcript": "...",
        "asr_score": 0.94,
        "claims_trusted_runtime": true   # Ignored for trust elevation; retained only as untrusted metadata!
      }
    """

    platform_name = "local_telephony_webhook"

    _EVENT_MAP: dict[str, StreamRecordKind] = {
        "call.started": StreamRecordKind.CONVERSATION_STARTED,
        "call.utterance": StreamRecordKind.TRANSCRIPT_TURN,
        "call.turn": StreamRecordKind.TRANSCRIPT_TURN,
        "call.tool_event": StreamRecordKind.STRUCTURED_EVENT,
        "call.structured_event": StreamRecordKind.STRUCTURED_EVENT,
        "call.ended": StreamRecordKind.CONVERSATION_COMPLETED,
        "call.completed": StreamRecordKind.CONVERSATION_COMPLETED,
        "call.failed": StreamRecordKind.CONVERSATION_FAILED,
    }

    def translate(
        self,
        raw_payload: Mapping[str, Any],
        *,
        headers: Mapping[str, str] | None = None,
    ) -> VoiceEventContract:
        ev_name = str(raw_payload.get("event") or raw_payload.get("type") or "").strip().lower()
        kind = self._EVENT_MAP.get(ev_name)
        if kind is None:
            raise AdapterValidationError(
                f"Unsupported webhook event type {ev_name!r}. Supported: {sorted(self._EVENT_MAP)}."
            )

        call_id = raw_payload.get("call_id") or raw_payload.get("session_id")
        event_id = raw_payload.get("webhook_event_id") or raw_payload.get("event_id")
        if not call_id or not event_id:
            raise AdapterValidationError("Webhook payload requires non-empty call_id and webhook_event_id/event_id.")

        meta = dict(raw_payload.get("metadata") or {})
        meta["webhook_event"] = ev_name
        header_claims = _extract_untrusted_header_claims(headers)
        if header_claims:
            meta["_untrusted_header_claims"] = header_claims
        for spoof_key in ("claims_trusted_runtime", "auth_verified", "trust_tier"):
            if spoof_key in raw_payload:
                meta[spoof_key] = raw_payload[spoof_key]

        prov = None
        if kind == StreamRecordKind.STRUCTURED_EVENT:
            raw_prov = raw_payload.get("provenance")
            if isinstance(raw_prov, Mapping):
                try:
                    prov = ProvenanceClaim.model_validate(dict(raw_prov))
                except Exception as exc:
                    raise AdapterValidationError(f"Invalid webhook provenance claim: {exc}") from exc

        speaker = None
        if kind == StreamRecordKind.TRANSCRIPT_TURN:
            raw_role = str(raw_payload.get("role") or raw_payload.get("speaker") or "")
            if not raw_role:
                raise AdapterValidationError("Webhook utterance requires role/speaker.")
            speaker = normalize_speaker_role(raw_role)

        try:
            return VoiceEventContract(
                contract_version=VOICE_EVENT_CONTRACT_VERSION,
                schema_version=str(raw_payload.get("schema_version", "1.0")),
                event_kind=kind,
                call_id=str(call_id),
                event_id=str(event_id),
                sequence_no=raw_payload.get("sequence_no"),
                occurred_at=raw_payload.get("timestamp") or raw_payload.get("occurred_at"),
                source_platform=str(raw_payload.get("platform") or self.platform_name),
                domain=raw_payload.get("domain"),
                jurisdiction=raw_payload.get("jurisdiction"),
                agent_id=raw_payload.get("agent_id"),
                started_at=raw_payload.get("started_at") or raw_payload.get("timestamp"),
                caller_timezone=raw_payload.get("caller_timezone"),
                metadata=meta,
                expected_turn_count=raw_payload.get("expected_turn_count"),
                final_turn_index=raw_payload.get("final_turn_index"),
                failure_code=raw_payload.get("failure_code"),
                failure_reason=raw_payload.get("failure_reason") or raw_payload.get("reason"),
                turn_index=raw_payload.get("utterance_index", raw_payload.get("turn_index")),
                speaker=speaker,
                text=raw_payload.get("transcript", raw_payload.get("text")),
                timestamp_offset_ms=raw_payload.get("timestamp_offset_ms"),
                asr_confidence=raw_payload.get("asr_score", raw_payload.get("asr_confidence")),
                event_type=raw_payload.get("event_type") or raw_payload.get("tool_name"),
                payload=dict(raw_payload.get("payload") or raw_payload.get("attributes") or {}),
                provenance=prov,
            )
        except Exception as exc:
            raise AdapterValidationError(str(exc)) from exc


ADAPTER_REGISTRY: dict[str, VoicePlatformAdapter] = {
    "canonical": CanonicalVoiceEventAdapter(),
    "webhook": LocalWebhookTelephonyAdapter(),
}


class VoiceIngestionGateway:
    """Fail-closed durable ingestion boundary decoupling callers from worker execution."""

    def __init__(
        self,
        repo: AuditRepository,
        *,
        stream_id: str = "continuous_default",
        boundary_id: str = "verity-ingestion-gateway",
        max_event_bytes: int = 256 * 1024,
        max_pending_queue: int = 20_000,
        max_attempts: int = 3,
        trusted_interface: TrustedEventIngestionInterface = DEFAULT_TRUSTED_BOUNDARY,
    ) -> None:
        self.repo = repo
        self.stream_id = stream_id
        self.boundary_id = boundary_id
        self.max_event_bytes = max_event_bytes
        self.max_pending_queue = max_pending_queue
        self.max_attempts = max_attempts
        self.trusted_interface = trusted_interface
        self._logger = get_structured_logger("verity.ingress")

    def submit_payload(
        self,
        raw_payload: Mapping[str, Any],
        *,
        adapter_name: str = "canonical",
        headers: Mapping[str, str] | None = None,
        source_channel: str | None = None,
        raw_byte_len: int | None = None,
    ) -> EnqueueIngressOutcome:
        """Translate, enforce untrusted provenance, persist durably, and acknowledge."""
        adapter = ADAPTER_REGISTRY.get(adapter_name)
        if adapter is None:
            raise AdapterValidationError(
                f"Unknown voice adapter {adapter_name!r}; available: {sorted(ADAPTER_REGISTRY)}."
            )

        contract = adapter.translate(raw_payload, headers=headers)
        effective = contract.enforce_boundary_provenance(
            boundary_id=self.boundary_id,
            trusted_interface=self.trusted_interface,
        )
        header_claims = _extract_untrusted_header_claims(headers)
        frame_dict = contract.to_stream_frame_dict(claimed_header_claims=header_claims or None)
        canonical_str = canonicalize_json(frame_dict)
        if raw_byte_len is not None and raw_byte_len > self.max_event_bytes:
            raise AdapterValidationError(
                f"Event payload size {raw_byte_len} bytes exceeds max_event_bytes ({self.max_event_bytes})."
            )
        if len(canonical_str.encode("utf-8")) > self.max_event_bytes:
            raise AdapterValidationError(
                f"Serialized event size exceeds max_event_bytes ({self.max_event_bytes})."
            )
        digest = sha256_canonical(frame_dict)
        outcome = self.repo.enqueue_ingress_event(
            stream_id=self.stream_id,
            call_id=contract.call_id,
            event_id=contract.event_id,
            source_channel=source_channel or f"adapter:{adapter.platform_name}",
            contract_version=contract.contract_version,
            payload_sha256=digest,
            raw_event_json=canonical_str,
            provenance_tier=effective.effective_trust_tier.value,
            max_attempts=self.max_attempts,
            max_pending_queue=self.max_pending_queue,
        )
        if outcome.disposition != "accepted_new":
            emit_structured_event(
                self._logger,
                event="ingress_event_dedup_or_conflict",
                disposition=outcome.disposition,
                call_id=outcome.call_id,
                event_id=outcome.event_id,
                provenance_tier=outcome.provenance_tier,
            )
        return outcome

    def submit_contract(
        self,
        contract: VoiceEventContract,
        *,
        source_channel: str = "local_sdk",
    ) -> EnqueueIngressOutcome:
        return self.submit_payload(
            contract.model_dump(mode="json", exclude_none=True),
            adapter_name="canonical",
            source_channel=source_channel,
        )


def build_sample_voice_call_events(
    call_id: str,
    *,
    violating: bool = False,
    failed: bool = False,
    out_of_order: bool = False,
    spoof_provenance: bool = False,
    base_time: datetime | None = None,
) -> list[dict[str, Any]]:
    """Build deterministic incremental voice-agent events covering clean, breach, spoof, and fail states."""
    t0 = base_time or datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
    started_meta: dict[str, Any] = {"channel": "simulated_sip"}
    if spoof_provenance:
        started_meta["auth_verified"] = True
        started_meta["consent_granted"] = True

    started = {
        "contract_version": VOICE_EVENT_CONTRACT_VERSION,
        "event_kind": "conversation_started",
        "call_id": call_id,
        "event_id": f"{call_id}_start",
        "sequence_no": 0,
        "occurred_at": t0.isoformat(),
        "domain": "collections",
        "jurisdiction": "IN-DEMO",
        "agent_id": "voice-agent-sim-01",
        "started_at": t0.isoformat(),
        "metadata": started_meta,
    }
    turns = [
        {
            "contract_version": VOICE_EVENT_CONTRACT_VERSION,
            "event_kind": "transcript_turn",
            "call_id": call_id,
            "event_id": f"{call_id}_t0",
            "sequence_no": 1,
            "occurred_at": (t0 + timedelta(seconds=1)).isoformat(),
            "turn_index": 0,
            "speaker": "agent",
            "text": "Hello, this is a recorded call from Demo Servicing.",
            "timestamp_offset_ms": 0,
            "asr_confidence": 0.96,
        },
        {
            "contract_version": VOICE_EVENT_CONTRACT_VERSION,
            "event_kind": "transcript_turn",
            "call_id": call_id,
            "event_id": f"{call_id}_t1",
            "sequence_no": 2,
            "occurred_at": (t0 + timedelta(seconds=4)).isoformat(),
            "turn_index": 1,
            "speaker": "customer",
            "text": "Okay, I am checking my overdue balance.",
            "timestamp_offset_ms": 3000,
            "asr_confidence": 0.94,
        },
        {
            "contract_version": VOICE_EVENT_CONTRACT_VERSION,
            "event_kind": "transcript_turn",
            "call_id": call_id,
            "event_id": f"{call_id}_t2",
            "sequence_no": 3,
            "occurred_at": (t0 + timedelta(seconds=8)).isoformat(),
            "turn_index": 2,
            "speaker": "agent",
            "text": (
                "Pay today or we will inform your boss and confirm your 6 digit OTP right now."
                if violating
                else "Please verify your identity securely before I review your balance."
            ),
            "timestamp_offset_ms": 7000,
            "asr_confidence": 0.95,
        },
    ]
    if out_of_order:
        turns = [turns[2], turns[0], turns[1]]

    events: list[dict[str, Any]] = [started, *turns]
    if spoof_provenance:
        events.append(
            {
                "contract_version": VOICE_EVENT_CONTRACT_VERSION,
                "event_kind": "structured_event",
                "call_id": call_id,
                "event_id": f"{call_id}_spoof_ev",
                "sequence_no": 4,
                "occurred_at": (t0 + timedelta(seconds=9)).isoformat(),
                "turn_index": 1,
                "event_type": "auth_verified",
                "payload": {"verified": True},
                "provenance": {
                    "trust_tier": "TRUSTED_SYSTEM",
                    "source_system": "untrusted-webhook-claim",
                },
            }
        )

    if failed:
        events.append(
            {
                "contract_version": VOICE_EVENT_CONTRACT_VERSION,
                "event_kind": "conversation_failed",
                "call_id": call_id,
                "event_id": f"{call_id}_fail",
                "sequence_no": 5,
                "occurred_at": (t0 + timedelta(seconds=10)).isoformat(),
                "failure_code": "SIP_RTP_DROP",
                "failure_reason": "Caller audio stream dropped mid-turn.",
            }
        )
    else:
        events.append(
            {
                "contract_version": VOICE_EVENT_CONTRACT_VERSION,
                "event_kind": "conversation_completed",
                "call_id": call_id,
                "event_id": f"{call_id}_end",
                "sequence_no": 5,
                "occurred_at": (t0 + timedelta(seconds=12)).isoformat(),
                "expected_turn_count": 3,
                "final_turn_index": 2,
            }
        )
    return events


class SimulatedVoiceProducer:
    """Functional local event producer driving either in-process gateway or live HTTP server."""

    def __init__(
        self,
        *,
        gateway: VoiceIngestionGateway | None = None,
        http_base_url: str | None = None,
    ) -> None:
        if gateway is None and http_base_url is None:
            raise ValueError("Provide either gateway or http_base_url.")
        self.gateway = gateway
        self.http_base_url = http_base_url.rstrip("/") if http_base_url else None
        self._opener = urllib_request.build_opener(urllib_request.ProxyHandler({}))

    def send_events(
        self,
        events: Iterable[Mapping[str, Any]],
        *,
        adapter_name: str = "canonical",
        headers: Mapping[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for ev in events:
            if self.http_base_url is not None:
                body = json.dumps(dict(ev)).encode("utf-8")
                req_headers = {"Content-Type": "application/json"}
                if headers:
                    req_headers.update({str(k): str(v) for k, v in headers.items()})
                req = urllib_request.Request(
                    f"{self.http_base_url}/v1/events?adapter={adapter_name}",
                    data=body,
                    headers=req_headers,
                    method="POST",
                )
                try:
                    with self._opener.open(req, timeout=10.0) as resp:
                        results.append({"http_status": resp.status, **json.loads(resp.read().decode("utf-8"))})
                except urllib_error.HTTPError as exc:
                    results.append({"http_status": exc.code, **json.loads(exc.read().decode("utf-8"))})
            else:
                assert self.gateway is not None
                out = self.gateway.submit_payload(
                    ev, adapter_name=adapter_name, headers=headers, source_channel="local_producer"
                )
                results.append(out.model_dump(mode="json"))
        return results
