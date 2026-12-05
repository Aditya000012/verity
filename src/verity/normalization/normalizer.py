"""Non-destructive transcript normalization preserving original raw_text verbatim."""

from __future__ import annotations

from datetime import timezone
import re
import unicodedata

from verity.ingestion.models import Conversation, TranscriptTurn

# Zero-width, BOM, and bidirectional control characters commonly abused or inserted in ASR/text.
_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_WHITESPACE_RE = re.compile(r"[ \t\r\n]+")

_TYPOGRAPHIC_TRANSLATION = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2013": "-",
        "\u2014": "-",
        "\u00a0": " ",
    }
)


def normalize_utterance_text(raw_text: str) -> tuple[str, list[str]]:
    """Return a meaning-preserving normalized shadow string and list of transforms applied.

    Never alters semantic tokens (e.g. does not rewrite words or numbers).
    """
    applied: list[str] = []
    current = raw_text

    nfkc = unicodedata.normalize("NFKC", current)
    if nfkc != current:
        applied.append("unicode_nfkc")
        current = nfkc

    stripped_invisible = _INVISIBLE_CHARS_RE.sub("", current)
    if stripped_invisible != current:
        applied.append("strip_invisible_chars")
        current = stripped_invisible

    punct_norm = current.translate(_TYPOGRAPHIC_TRANSLATION)
    if punct_norm != current:
        applied.append("normalize_punctuation")
        current = punct_norm

    ws_norm = _WHITESPACE_RE.sub(" ", current).strip()
    if ws_norm != current:
        applied.append("normalize_whitespace")
        current = ws_norm

    return current, applied


def normalize_turn(turn: TranscriptTurn) -> TranscriptTurn:
    """Populate normalized_text and normalizations_applied while preserving raw_text."""
    normalized_text, applied = normalize_utterance_text(turn.raw_text)
    payload = turn.model_dump(mode="json")
    payload["normalized_text"] = normalized_text
    payload["normalizations_applied"] = applied
    return TranscriptTurn.model_validate(payload)


def normalize_conversation(conversation: Conversation) -> Conversation:
    """Normalize turns and timestamps without mutating original raw_text or record_evidence."""
    normalized_turns = [
        normalize_turn(turn).model_dump(mode="json")
        for turn in sorted(conversation.turns, key=lambda t: t.turn_index)
    ]
    payload = conversation.model_dump(mode="json")
    payload["turns"] = normalized_turns
    payload["started_at_utc"] = conversation.started_at.astimezone(timezone.utc).isoformat()
    return Conversation.model_validate(payload)
