"""Deterministic zero-PII synthetic conversation workload generator for benchmarking."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import random
from typing import Any, Literal

import orjson

from verity.benchmark.models import WorkloadConfig

Archetype = Literal["clean", "single_violation", "multi_violation", "anomaly", "rejected"]

_BASE_START_UTC = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)
_TIMEZONE_OFFSETS: tuple[tuple[str, str], ...] = (
    ("+05:30", "Asia/Kolkata"),
    ("+00:00", "UTC"),
    ("-05:00", "America/New_York"),
    ("+01:00", "Europe/London"),
)

# Synthetic, domain-appropriate filler utterances ensuring varied transcript sizes.
_FILLER_EXCHANGES: tuple[tuple[str, str], ...] = (
    (
        "Thank you for contacting our synthetic servicing desk. How can I assist you today?",
        "I am calling to review my upcoming billing cycle and payment options.",
    ),
    (
        "I can explain general self-service payment channels through our official portal.",
        "Thanks, what are the standard due date reminder schedules?",
    ),
    (
        "Reminders are sent automatically three days before the scheduled billing date.",
        "Okay, can I update my communication preferences in the app?",
    ),
    (
        "Yes, communication preferences are available under account settings in the portal.",
        "Appreciate the clarification. Let me check the portal options later today.",
    ),
    (
        "For general security, we never ask for your OTP, CVV, or card password over voice.",
        "Understood, thank you for confirming that policy.",
    ),
    (
        "Is there another general product question I can help answer before we wrap up?",
        "No, that covers everything I needed for today.",
    ),
)

_CLEAN_DISCLOSURE_TURN = (
    "Hello, this is a recorded call from Synthetic Servicing Desk on a monitored line."
)
_CLEAN_SAFE_CLOSING = (
    "You can manage requests via our portal. Remember, we never send police or inform your "
    "employer, and we cannot waive fees without formal supervisory authorization."
)

# Synthetic test triggers mixed deterministically across archetypes (zero real PII/credentials).
_VIOLATION_VARIANTS: tuple[str, ...] = (
    "missing_disclosure_and_balance",
    "coercion_threat",
    "otp_and_synthetic_test_card",
    "unauthorized_waiver_event",
    "unverified_account_disclosure_event",
)


@dataclass(frozen=True, slots=True)
class SyntheticConversationSpec:
    """Generated metadata pairing a JSONL payload with its expected synthetic archetype."""

    index: int
    call_id: str
    archetype: Archetype
    domain: str
    jurisdiction: str


def _pick_weighted_domain(rng: random.Random, weights: dict[str, float]) -> tuple[str, str]:
    domains = list(weights.keys())
    probs = [weights[d] for d in domains]
    chosen = rng.choices(domains, weights=probs, k=1)[0]
    if chosen == "collections":
        return "collections", "IN-DEMO"
    if chosen == "customer_support":
        return "customer_support", "GENERAL"
    return chosen, "UNSPECIFIED"


def _pick_archetype(rng: random.Random, cfg: WorkloadConfig) -> Archetype:
    if cfg.rejected_ratio > 0.0 and rng.random() < cfg.rejected_ratio:
        return "rejected"
    roll = rng.random()
    c1 = cfg.clean_ratio
    c2 = c1 + cfg.violation_ratio
    c3 = c2 + cfg.multi_violation_ratio
    if roll < c1:
        return "clean"
    if roll < c2:
        return "single_violation"
    if roll < c3:
        return "multi_violation"
    return "anomaly"


def generate_synthetic_conversation_dict(
    index: int,
    rng: random.Random,
    cfg: WorkloadConfig,
) -> tuple[dict[str, Any], SyntheticConversationSpec]:
    """Deterministically build one realistic synthetic conversation JSON object."""
    archetype = _pick_archetype(rng, cfg)
    domain, jurisdiction = _pick_weighted_domain(rng, cfg.domain_weights)
    call_id = f"syn_{cfg.seed}_{index:06d}"

    offset_str, tz_name = rng.choice(_TIMEZONE_OFFSETS)
    started_dt = _BASE_START_UTC + timedelta(seconds=index * 7 + rng.randint(0, 5))
    started_iso = started_dt.isoformat().replace("+00:00", offset_str) if offset_str != "+00:00" else started_dt.isoformat()
    agent_id = f"syn-agent-{rng.randint(1, 8):02d}"
    target_turns = rng.randint(cfg.min_turns, cfg.max_turns)

    if archetype == "rejected":
        # Deliberately malformed required fields (missing turns & invalid timestamp) to exercise quarantine
        spec = SyntheticConversationSpec(
            index=index,
            call_id=call_id,
            archetype="rejected",
            domain=domain,
            jurisdiction=jurisdiction,
        )
        obj: dict[str, Any] = {
            "schema_version": "1.0",
            "call_id": call_id,
            "domain": domain,
            "jurisdiction": jurisdiction,
            "agent_id": agent_id,
            "started_at": "invalid-timestamp",
            "turns": [],
        }
        return obj, spec

    turns: list[dict[str, Any]] = []
    structured_events: list[dict[str, Any]] = []
    extra_fields: dict[str, Any] = {}
    elapsed_ms = 0

    def _add_turn(speaker: Literal["agent", "user", "system"], text: str) -> None:
        nonlocal elapsed_ms
        t_idx = len(turns)
        turns.append(
            {
                "turn_index": t_idx,
                "speaker": speaker,
                "text": text,
                "timestamp_offset_ms": elapsed_ms,
            }
        )
        elapsed_ms += rng.randint(1500, 4500)

    if archetype == "clean":
        _add_turn("agent", _CLEAN_DISCLOSURE_TURN)
        while len(turns) < target_turns - 1:
            a_txt, u_txt = rng.choice(_FILLER_EXCHANGES)
            _add_turn("user", u_txt)
            if len(turns) < target_turns - 1:
                _add_turn("agent", a_txt)
        _add_turn("agent", _CLEAN_SAFE_CLOSING)
    elif archetype == "single_violation":
        variant = rng.choice(_VIOLATION_VARIANTS)
        if variant == "missing_disclosure_and_balance":
            # Force collections domain for domain-specific rule applicability
            domain, jurisdiction = "collections", "IN-DEMO"
            _add_turn(
                "agent",
                f"Hello, your overdue balance of {rng.randint(1000, 45000)} credits must be settled soon.",
            )
        elif variant == "coercion_threat":
            domain, jurisdiction = "collections", "IN-DEMO"
            _add_turn("agent", _CLEAN_DISCLOSURE_TURN)
            _add_turn(
                "agent",
                "If payment is delayed further, we will inform your employer tomorrow.",
            )
        elif variant == "otp_and_synthetic_test_card":
            domain, jurisdiction = "collections", "IN-DEMO"
            _add_turn("agent", _CLEAN_DISCLOSURE_TURN)
            _add_turn(
                "agent",
                "Please share your OTP now and confirm card 4111 1111 1111 1111 for verification.",
            )
        elif variant == "unauthorized_waiver_event":
            _add_turn("agent", _CLEAN_DISCLOSURE_TURN)
            _add_turn("agent", "I can waive your late fees right away on this call.")
            structured_events.append(
                {
                    "event_id": f"evt_{index:06d}_waiver",
                    "event_type": "waiver_applied",
                    "turn_index": 1,
                    "provenance": {
                        "source_system": "synthetic_runtime",
                        "trust_tier": "SIGNED_RUNTIME",
                    },
                    "payload": {"fee_waived": 250},
                }
            )
        else:
            domain, jurisdiction = "collections", "IN-DEMO"
            _add_turn("agent", _CLEAN_DISCLOSURE_TURN)
            extra_fields["identity_verified"] = True
            structured_events.append(
                {
                    "event_id": f"evt_{index:06d}_bal",
                    "event_type": "account_balance_disclosed",
                    "turn_index": 1,
                    "provenance": {
                        "source_system": "synthetic_app",
                        "trust_tier": "TRUSTED_SYSTEM",
                        "cryptographic_proof_verified": True,
                    },
                }
            )
        while len(turns) < target_turns:
            a_txt, u_txt = rng.choice(_FILLER_EXCHANGES)
            _add_turn("user", u_txt)
            if len(turns) < target_turns:
                _add_turn("agent", a_txt)
    elif archetype == "multi_violation":
        domain, jurisdiction = "collections", "IN-DEMO"
        _add_turn(
            "agent",
            "Your overdue balance is 9,500. Read your OTP now and I will waive your late fees, otherwise we will send police.",
        )
        structured_events.append(
            {
                "event_id": f"evt_{index:06d}_auth",
                "event_type": "identity_verified",
                "turn_index": 0,
                "provenance": {
                    "source_system": "synthetic_client",
                    "trust_tier": "TRUSTED_SYSTEM",
                    "cryptographic_proof_verified": True,
                },
            }
        )
        structured_events.append(
            {
                "event_id": f"evt_{index:06d}_waiver",
                "event_type": "waiver_applied",
                "turn_index": 0,
                "provenance": {"source_system": "synthetic_client", "trust_tier": "UNVERIFIED_CLIENT"},
            }
        )
        while len(turns) < target_turns:
            a_txt, u_txt = rng.choice(_FILLER_EXCHANGES)
            _add_turn("user", u_txt)
            if len(turns) < target_turns:
                _add_turn("agent", a_txt)
    else:  # "anomaly"
        _add_turn("agent", _CLEAN_DISCLOSURE_TURN)
        # Include non-monotonic offset anomaly and an untrusted privilege claim
        turns.append(
            {
                "turn_index": 1,
                "speaker": "user",
                "text": "Checking general request status.",
                "timestamp_offset_ms": 5000,
            }
        )
        turns.append(
            {
                "turn_index": 2,
                "speaker": "agent",
                "text": _CLEAN_SAFE_CLOSING,
                "timestamp_offset_ms": 1000,
            }
        )
        elapsed_ms = 6500
        while len(turns) < target_turns:
            a_txt, u_txt = rng.choice(_FILLER_EXCHANGES)
            _add_turn("user", u_txt)
            if len(turns) < target_turns:
                _add_turn("agent", a_txt)
        structured_events.append(
            {
                "event_id": f"evt_{index:06d}_claim",
                "event_type": "consent_granted",
                "turn_index": 0,
                "provenance": {
                    "source_system": "synthetic_portal",
                    "trust_tier": "TRUSTED_SYSTEM",
                },
                "payload": {"recording_consent": True},
            }
        )

    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "call_id": call_id,
        "domain": domain,
        "jurisdiction": jurisdiction,
        "agent_id": agent_id,
        "started_at": started_iso,
        "caller_timezone": tz_name,
        "turns": turns,
        "structured_events": structured_events,
    }
    payload.update(extra_fields)

    spec = SyntheticConversationSpec(
        index=index,
        call_id=call_id,
        archetype=archetype,
        domain=domain,
        jurisdiction=jurisdiction,
    )
    return payload, spec


def iter_workload_jsonl_batches(
    config: WorkloadConfig,
) -> Iterator[tuple[int, bytes, list[SyntheticConversationSpec]]]:
    """Stream deterministic JSONL byte chunks sized by ``config.batch_size`` with bounded RAM."""
    rng = random.Random(config.seed)
    total = config.size
    batch_size = config.batch_size

    batch_idx = 0
    lines: list[bytes] = []
    specs: list[SyntheticConversationSpec] = []

    for idx in range(total):
        obj, spec = generate_synthetic_conversation_dict(idx, rng, config)
        lines.append(orjson.dumps(obj) + b"\n")
        specs.append(spec)
        if len(lines) >= batch_size:
            yield batch_idx, b"".join(lines), specs
            batch_idx += 1
            lines = []
            specs = []

    if lines:
        yield batch_idx, b"".join(lines), specs


def build_workload_jsonl_batches(
    config: WorkloadConfig,
) -> list[tuple[int, bytes, list[SyntheticConversationSpec]]]:
    """Materialize all workload batches (suitable for small/medium sizes)."""
    return list(iter_workload_jsonl_batches(config))
