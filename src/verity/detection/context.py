"""Single-pass pre-indexed conversation view shared across all evaluators."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from verity.ingestion.models import (
    Conversation,
    SpeakerRole,
    StructuredEvent,
    TranscriptTurn,
)
from verity.normalization.normalizer import normalize_utterance_text


@dataclass(frozen=True, slots=True)
class PreparedTurn:
    """Turn bundled with its meaning-preserving normalized text without mutating raw_text."""

    turn: TranscriptTurn
    text: str
    text_lower: str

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

    @classmethod
    def from_conversation(cls, conversation: Conversation) -> "PreparedConversation":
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
            pt = PreparedTurn(turn=turn, text=norm, text_lower=norm.lower())
            prepared_turns.append(pt)
            turns_by_index[turn.turn_index] = pt
            speaker_buckets[turn.speaker].append(pt)

        events_by_id: dict[str, StructuredEvent] = {}
        type_buckets: dict[str, list[StructuredEvent]] = defaultdict(list)
        for ev in conversation.structured_events:
            events_by_id[ev.event_id] = ev
            type_buckets[ev.event_type.strip().lower()].append(ev)

        return cls(
            conversation=conversation,
            turns=tuple(prepared_turns),
            turns_by_index=turns_by_index,
            turns_by_speaker={spk: tuple(items) for spk, items in speaker_buckets.items()},
            turn_indices_set=frozenset(turns_by_index.keys()),
            events_by_id=events_by_id,
            events_by_type={et: tuple(items) for et, items in type_buckets.items()},
            event_ids_set=frozenset(events_by_id.keys()),
        )

    def turns_for_speaker(self, speaker: str | None) -> tuple[PreparedTurn, ...]:
        if speaker is None:
            return self.turns
        role = SpeakerRole(speaker)
        return self.turns_by_speaker.get(role, ())
