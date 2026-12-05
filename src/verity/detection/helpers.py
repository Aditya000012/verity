"""Shared deterministic matching, negation-guard, Luhn, and Finding builder helpers."""

from __future__ import annotations

from datetime import datetime
from functools import lru_cache
import re
from typing import Any

from verity.detection.context import PreparedConversation, PreparedTurn
from verity.detection.models import (
    EvidenceReference,
    Finding,
    build_deterministic_finding_id,
)
from verity.policies.models import PolicyPack, PolicyRule

_CLAUSE_BREAK_RE = re.compile(
    r"(?:[.!?;,]|--+|—|\b(?:but|however|except|unless|actually)\b|"
    r"\bor\s+(?:we|i|you|they)(?:'ll|\s+(?:will|shall|can|may))\b)\s*"
)
_DIGIT_GROUP_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_NON_CARD_LABEL_RE = re.compile(
    r"\b(?:order|ticket|parcel|tracking|serial|reference|ref|invoice|case|shipment|meter)\b"
)
_CARD_CONTEXT_RE = re.compile(r"\b(?:card|pan|visa|mastercard|amex|debit|credit)\b")
DEFAULT_DISCLOSURE_NEGATION_GUARDS: tuple[str, ...] = (
    "not",
    "isn't",
    "aren't",
    "never",
    "no longer",
    "don't",
    "do not",
    "won't",
    "will not",
    "cannot",
)


@lru_cache(maxsize=512)
def compile_cached_regex(pattern: str) -> re.Pattern[str]:
    """Compile and cache case-insensitive regex patterns across conversations."""
    return re.compile(pattern, re.IGNORECASE)


@lru_cache(maxsize=512)
def compile_cached_phrase(phrase: str) -> re.Pattern[str]:
    """Compile and cache case-insensitive word-bounded phrase patterns."""
    return re.compile(rf"\b{re.escape(phrase)}\b", re.IGNORECASE)


def luhn_is_valid(raw_digits: str) -> bool:
    """Return True if extracted digits (13..19 length) pass the Luhn checksum."""
    digits = [int(ch) for ch in raw_digits if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    # Reject trivial repeated single digits like 0000000000000000.
    if len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def find_luhn_pan_spans(text: str) -> list[tuple[int, int, str]]:
    """Find (start, end, matched_text) spans for plausible Luhn-valid payment card numbers."""
    hits: list[tuple[int, int, str]] = []
    text_lower = text.lower()
    for match in _DIGIT_GROUP_RE.finditer(text):
        candidate = match.group(0).strip(" -")
        digits_only = "".join(ch for ch in candidate if ch.isdigit())
        # Filter out digits lacking standard ISO/IEC 7812 payment-card IIN leading digits (2..6)
        if not digits_only or digits_only[0] not in {"2", "3", "4", "5", "6"}:
            continue
        if not luhn_is_valid(digits_only):
            continue
        # Exempt ordinary order/ticket/serial/tracking IDs unless explicit card context precedes them
        prefix_start = max(0, match.start() - 48)
        clause_prefix = _CLAUSE_BREAK_RE.split(text_lower[prefix_start:match.start()])[-1]
        if _NON_CARD_LABEL_RE.search(clause_prefix) and not _CARD_CONTEXT_RE.search(clause_prefix):
            continue
        hits.append((match.start(), match.end(), candidate))
    return hits


def is_quoted_span(text: str, start: int, end: int) -> bool:
    """Return True if [start:end] falls strictly inside a balanced double-quoted segment."""
    if start < 0 or end > len(text) or start >= end or '"' not in text:
        return False
    open_idx: int | None = None
    for idx, ch in enumerate(text):
        if ch == '"':
            if open_idx is None:
                open_idx = idx
            else:
                if open_idx < start and end <= idx:
                    return True
                open_idx = None
    return False


def has_negation_guard(
    text_lower: str,
    match_start: int,
    guards: list[str],
    window_chars: int = 50,
) -> bool:
    """Return True if a negation/defensive guard precedes match_start within the same clause."""
    if not guards or window_chars <= 0 or match_start <= 0:
        return False
    # Look slightly beyond narrow fixed char window within the *same* unbroken clause
    # so longer same-clause negations work without crossing punctuation/contrast conjunctions.
    effective_window = max(window_chars, 96)
    window_start = max(0, match_start - effective_window)
    prefix = text_lower[window_start:match_start]
    # Restrict negation scope to the current clause so conditional or contrasting clauses
    # ("If you do not pay, we will send police" / "cannot now, however we will...") cannot suppress threats.
    parts = _CLAUSE_BREAK_RE.split(prefix)
    clause_prefix = parts[-1] if parts else prefix
    return any(compile_cached_phrase(g.lower()).search(clause_prefix) for g in guards)


def compile_rule_patterns(config: dict[str, Any]) -> list[re.Pattern[str]]:
    """Compile explicit phrases (word-bounded) and regex patterns using cached patterns."""
    compiled: list[re.Pattern[str]] = []
    for phrase in config.get("phrases", []):
        compiled.append(compile_cached_phrase(phrase))
    for pattern in config.get("patterns", []):
        compiled.append(compile_cached_regex(pattern))
    return compiled


def _snap_word_bounds(text: str, left: int, right: int, max_len: int) -> str:
    """Expand [left:right] to whole-word boundaries within max_len without adding ellipsis."""
    n = len(text)
    left = max(0, min(left, n))
    right = max(left, min(right, n))

    while left > 0 and not text[left - 1].isspace():
        left -= 1
    while right < n and not text[right].isspace():
        right += 1

    # Trim leading/trailing whitespace while keeping exact substring of text.
    while left < right and text[left].isspace():
        left += 1
    while right > left and text[right - 1].isspace():
        right -= 1

    if right - left > max_len:
        right = left + max_len
        while right > left and right < n and not text[right].isspace():
            right -= 1
        while right > left and text[right - 1].isspace():
            right -= 1

    return text[left:right]


def extract_excerpt(pt: PreparedTurn, start: int, end: int, pad: int = 24, max_len: int = 160) -> str:
    """Extract a bounded, word-aligned exact substring of PreparedTurn.raw_text."""
    raw = pt.raw_text
    if not raw:
        return ""

    if pt.text == raw:
        return _snap_word_bounds(raw, start - pad, end + pad, max_len)

    # Locate matched substring (or anchor token) inside original raw_text.
    matched = pt.text[start:end].strip()
    if matched:
        idx = raw.lower().find(matched.lower())
        if idx != -1:
            return _snap_word_bounds(raw, idx - pad, idx + len(matched) + pad, max_len)

        tokens = [tok for tok in re.split(r"\s+", matched) if tok]
        if tokens:
            anchor_idx = raw.lower().find(tokens[0].lower())
            if anchor_idx != -1:
                return _snap_word_bounds(raw, anchor_idx - pad, anchor_idx + max_len - pad, max_len)

    return _snap_word_bounds(raw, 0, min(len(raw), max_len), max_len)


def build_finding(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    *,
    title: str,
    explanation: str,
    evidence_references: list[EvidenceReference],
    evaluated_at_utc: datetime,
    evidence_key: str,
    evaluation_metadata: dict[str, Any] | None = None,
) -> Finding:
    """Construct a Finding strictly grounded in actual conversation turns and events."""
    turn_indices = sorted(
        {
            ref.turn_index
            for ref in evidence_references
            if ref.turn_index is not None and ref.turn_index in ctx.turn_indices_set
        }
    )
    event_ids = sorted(
        {
            ref.event_id
            for ref in evidence_references
            if ref.event_id is not None and ref.event_id in ctx.event_ids_set
        }
    )
    # Excerpts strictly contain exact transcript turn excerpts, never paraphrased state text.
    excerpts: list[str] = []
    seen_excerpts: set[str] = set()
    for ref in evidence_references:
        if ref.source_type == "turn" and ref.excerpt and ref.excerpt not in seen_excerpts:
            seen_excerpts.add(ref.excerpt)
            excerpts.append(ref.excerpt)

    finding_id = build_deterministic_finding_id(
        call_id=ctx.conversation.call_id,
        policy_pack_id=pack.pack_id,
        policy_pack_version=pack.version,
        rule_id=rule.rule_id,
        rule_version=rule.version,
        evidence_key=evidence_key,
    )

    metadata: dict[str, Any] = {
        "rule_type": rule.rule_type.value,
        "pack_classification": pack.policy_classification,
        "pack_domain": pack.domain,
        "pack_jurisdiction": pack.jurisdiction,
    }
    if evaluation_metadata:
        metadata.update(evaluation_metadata)

    return Finding(
        finding_id=finding_id,
        call_id=ctx.conversation.call_id,
        policy_pack_id=pack.pack_id,
        policy_pack_version=pack.version,
        rule_id=rule.rule_id,
        rule_version=rule.version,
        category=rule.category,
        severity=rule.severity,
        title=title,
        explanation=explanation,
        evidence_references=evidence_references,
        turn_indices=turn_indices,
        event_ids=event_ids,
        excerpts=excerpts,
        evaluated_at_utc=evaluated_at_utc,
        evaluation_metadata=metadata,
    )
