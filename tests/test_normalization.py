"""Non-destructive normalization tests verifying meaning and raw input preservation."""

from __future__ import annotations

import json

from verity.ingestion import validate_and_ingest_bytes
from verity.normalization import normalize_conversation, normalize_utterance_text


def test_normalize_utterance_text_preserves_meaning_and_flags_transforms() -> None:
    raw = "  I\u2019m checking\u200b your\u00a0order\u2014#9821\u200c4  \n  for   four days.  "
    norm, applied = normalize_utterance_text(raw)

    assert norm == "I'm checking your order-#98214 for four days."
    assert "strip_invisible_chars" in applied
    assert "normalize_punctuation" in applied
    assert "normalize_whitespace" in applied
    # Ensure words/numbers are never semantically rewritten.
    assert "four" in norm


def test_normalize_nfkc_compatibility_ligatures() -> None:
    raw = "\ufb01nance \uff11\uff12\uff13"
    norm, applied = normalize_utterance_text(raw)
    assert norm == "finance 123"
    assert "unicode_nfkc" in applied


def test_normalize_conversation_sorts_turns_and_preserves_raw_text() -> None:
    payload = {
        "schema_version": "1.0",
        "call_id": "call_norm_order",
        "agent_id": "agent-1",
        "started_at": "2026-12-05T10:00:00+05:30",
        "turns": [
            {"turn_index": 2, "speaker": "agent", "text": "  Second\u200b reply  "},
            {"turn_index": 0, "speaker": "user", "text": "First   message"},
        ],
    }
    raw_bytes = json.dumps(payload).encode("utf-8")
    res = validate_and_ingest_bytes(
        raw_bytes, source_name="order.json", normalizer=normalize_conversation
    )
    assert res.accepted_count == 1
    conv = res.accepted[0].conversation

    assert [t.turn_index for t in conv.turns] == [0, 2]
    assert conv.turns[0].raw_text == "First   message"
    assert conv.turns[0].normalized_text == "First message"
    assert conv.turns[1].raw_text == "  Second\u200b reply  "
    assert conv.turns[1].normalized_text == "Second reply"
    assert conv.record_evidence.evidence_kind == "exact_source_record"
    assert conv.record_evidence.exact_record_text == raw_bytes.decode("utf-8")
    assert res.raw_file_preserved == raw_bytes.decode("utf-8")
