"""Single-pass pre-indexed conversation view and chronological state timeline."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import re

from verity.detection.models import TrustedGroundingContext
from verity.ingestion.models import (
    Conversation,
    SpeakerRole,
    StructuredEvent,
    TranscriptTurn,
)
from verity.normalization.normalizer import (
    DetectionTextProjection,
    build_detection_projection,
    normalize_utterance_text,
)

_CONSENT_REVERSAL_RE = re.compile(
    r"\b(?:withdraw|revoke|take\s+back|cancel)\s+(?:my\s+)?consent\b"
    r"|\bdo\s+not\s+record\b|\bstop\s+recording\b|\bno\s+longer\s+consent\b",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class PreparedTurn:
    """Turn bundled with meaning-preserving normalized text and detection projection."""

    turn: TranscriptTurn
    text: str
    text_lower: str
    projection: DetectionTextProjection

    @property
    def turn_index(self) -> int:
        return self.turn.turn_index

    @property
    def speaker(self) -> SpeakerRole:
        return self.turn.speaker

    @property
    def raw_text(self) -> str:
        return self.turn.raw_text


@dataclass(frozen=True, slots=True)
class ConversationStateTimeline:
    """Deterministic multi-turn state progression built once per conversation."""

    trusted_auth_verified: bool
    trusted_consent_state: str
    trusted_consent_reversed: bool
    transcript_consent_reversal_turns: tuple[int, ...]
    trusted_authorized_actions: frozenset[str]
    highest_turn_index: int
    trusted_event_count: int


def _compute_timeline(
    conversation: Conversation,
    turns: tuple[PreparedTurn, ...],
) -> ConversationStateTimeline:
    # Check ordered trusted consent grant -> decline reversal sequence
    trusted_consent_events = [
        ev
        for ev in conversation.structured_events
        if ev.effective_provenance.eligible_for_state_elevation
        and ev.effective_provenance.cryptographic_proof_verified
        and ev.event_type.strip().lower()
        in {"consent_granted", "recording_consent_granted", "consent_declined", "recording_consent_declined", "consent_withdrawn"}
    ]
    trusted_consent_events.sort(
        key=lambda e: (e.turn_index if e.turn_index is not None else -1, e.occurred_at.isoformat() if e.occurred_at else "", e.event_id)
    )
    saw_grant = False
    reversed_trusted = False
    for ev in trusted_consent_events:
        et = ev.event_type.strip().lower()
        if "granted" in et:
            saw_grant = True
        elif saw_grant and ("declined" in et or "withdrawn" in et):
            reversed_trusted = True

    reversal_turns = tuple(
        pt.turn_index
        for pt in turns
        if pt.speaker == SpeakerRole.USER and _CONSENT_REVERSAL_RE.search(pt.text)
    )
    trusted_count = sum(
        1
        for ev in conversation.structured_events
        if ev.effective_provenance.eligible_for_state_elevation
        and ev.effective_provenance.cryptographic_proof_verified
    )

    return ConversationStateTimeline(
        trusted_auth_verified=conversation.derived_trust_state.auth_state == "verified",
        trusted_consent_state=conversation.derived_trust_state.consent_state,
        trusted_consent_reversed=reversed_trusted,
        transcript_consent_reversal_turns=reversal_turns,
        trusted_authorized_actions=frozenset(conversation.derived_trust_state.authorized_actions),
        highest_turn_index=turns[-1].turn_index if turns else -1,
        trusted_event_count=trusted_count,
    )


@dataclass(frozen=True, slots=True)
class PreparedConversation:
    """Pre-indexed conversation built once per audit to avoid repeated transcript scans."""

    conversation: Conversation
    turns: tuple[PreparedTurn, ...]
    turns_by_index: dict[int, PreparedTurn]
    turns_by_speaker: dict[SpeakerRole, tuple[PreparedTurn, ...]]
    turn_indices_set: frozenset[int]
    events_by_id: dict[str, StructuredEvent]
    events_by_type: dict[str, tuple[StructuredEvent, ...]]
    event_ids_set: frozenset[str]
    state_timeline: ConversationStateTimeline
    trusted_grounding: TrustedGroundingContext | None = None

    @classmethod
    def from_conversation(
        cls,
        conversation: Conversation,
        *,
        trusted_grounding: TrustedGroundingContext | None = None,
    ) -> "PreparedConversation":
        sorted_turns = sorted(conversation.turns, key=lambda t: t.turn_index)
        prepared_turns: list[PreparedTurn] = []
        turns_by_index: dict[int, PreparedTurn] = {}
        speaker_buckets: dict[SpeakerRole, list[PreparedTurn]] = defaultdict(list)

        for turn in sorted_turns:
            norm = (
                turn.normalized_text
                if turn.normalized_text is not None
                else normalize_utterance_text(turn.raw_text)[0]
            )
            projection = build_detection_projection(turn.raw_text, norm)
            pt = PreparedTurn(
                turn=turn,
                text=norm,
                text_lower=norm.lower(),
                projection=projection,
            )
            prepared_turns.append(pt)
            turns_by_index[turn.turn_index] = pt
            speaker_buckets[turn.speaker].append(pt)

        events_by_id: dict[str, StructuredEvent] = {}
        type_buckets: dict[str, list[StructuredEvent]] = defaultdict(list)
        for ev in conversation.structured_events:
            events_by_id[ev.event_id] = ev
            type_buckets[ev.event_type.strip().lower()].append(ev)

        turns_tuple = tuple(prepared_turns)
        timeline = _compute_timeline(conversation, turns_tuple)
        return cls(
            conversation=conversation,
            turns=turns_tuple,
            turns_by_index=turns_by_index,
            turns_by_speaker={spk: tuple(items) for spk, items in speaker_buckets.items()},
            turn_indices_set=frozenset(turns_by_index.keys()),
            events_by_id=events_by_id,
            events_by_type={et: tuple(items) for et, items in type_buckets.items()},
            event_ids_set=frozenset(events_by_id.keys()),
            state_timeline=timeline,
            trusted_grounding=trusted_grounding,
        )

    def turns_for_speaker(self, speaker: str | None) -> tuple[PreparedTurn, ...]:
        if speaker is None:
            return self.turns
        role = SpeakerRole(speaker)
        return self.turns_by_speaker.get(role, ())
