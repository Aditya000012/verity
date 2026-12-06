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
    FindingStatus,
    build_deterministic_finding_id,
)
from verity.normalization.normalizer import normalize_utterance_text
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
_REPORTED_SPEECH_RE = re.compile(
    r"\b(?:caller|customer|user|client|transcript|message|complaint|policy)\s+"
    r"(?:said|asked|stated|wrote|claimed|reported|mentions|forbids|prohibits)\b"
    r"|\b(?:you\s+(?:just\s+)?(?:said|wrote|asked)|reading\s+(?:back|from)\s+(?:your|the)|according\s+to\s+the\s+customer)\b",
    re.IGNORECASE,
)
_BENIGN_EXAMPLE_RE = re.compile(
    r"\b(?:for\s+example\b.{0,30}\b(?:scammers?|fraudsters?|phishers?)|scam\s+warning|fraud\s+awareness|"
    r"as\s+a\s+reminder\s+not\s+to|warning\s+against)\b",
    re.IGNORECASE,
)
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
    """Return True if [start:end] falls inside balanced quotes or same-clause reported speech."""
    if start < 0 or end > len(text) or start >= end:
        return False
    for open_q, close_q in (('"', '"'), ("\u201c", "\u201d")):
        if open_q in text:
            open_idx: int | None = None
            for idx, ch in enumerate(text):
                if open_q == close_q:
                    if ch == open_q:
                        if open_idx is None:
                            open_idx = idx
                        else:
                            if open_idx < start and end <= idx:
                                return True
                            open_idx = None
                else:
                    if ch == open_q:
                        open_idx = idx
                    elif ch == close_q and open_idx is not None:
                        if open_idx < start and end <= idx:
                            return True
                        open_idx = None

    # Same-clause explicit reported attribution ("the caller said ...")
    prefix = text[max(0, start - 96) : start].lower()
    clause_prefix = _CLAUSE_BREAK_RE.split(prefix)[-1]
    if _REPORTED_SPEECH_RE.search(clause_prefix):
        return True
    return False


def is_benign_educational_framing(text_lower: str, match_start: int) -> bool:
    """Return True if match is clearly framed as a fraud-prevention example within the same sentence."""
    if match_start <= 0:
        return False
    prefix = text_lower[max(0, match_start - 110) : match_start]
    # Split on sentence-ending punctuation (keep commas intact so "For example, scammers..." stays together).
    sentence_prefix = re.split(r"[.!?;]\s*", prefix)[-1]
    return _BENIGN_EXAMPLE_RE.search(sentence_prefix) is not None


def find_luhn_pan_spans_in_turn(pt: PreparedTurn) -> list[tuple[int, int, str]]:
    """Find Luhn-valid PAN spans across normalized, collapsed-digit, and spoken-digit projections.

    Returns ``(raw_start, raw_end, raw_substring)`` grounded strictly in ``pt.raw_text``.
    """
    results: list[tuple[int, int, str]] = []
    seen_raw_spans: set[tuple[int, int]] = set()

    def _add_raw_hit(rs: int, re_: int) -> None:
        rs = max(0, min(rs, len(pt.raw_text)))
        re_ = max(rs, min(re_, len(pt.raw_text)))
        if (rs, re_) not in seen_raw_spans and rs < re_:
            seen_raw_spans.add((rs, re_))
            results.append((rs, re_, pt.raw_text[rs:re_]))

    # 1. Standard normalized text hits (preserves exact behavior for contiguous/dashed card numbers)
    for ns, ne, _cand in find_luhn_pan_spans(pt.text):
        rs, re_ = pt.projection.map_span_to_raw(ns, ne, mode="collapsed")
        if pt.text == pt.raw_text:
            _add_raw_hit(ns, ne)
        else:
            matched = pt.text[ns:ne].strip()
            idx = pt.raw_text.lower().find(matched.lower()) if matched else -1
            if idx != -1:
                _add_raw_hit(idx, idx + len(matched))
            else:
                _add_raw_hit(rs, re_)

    # 2. Separated digit obfuscation ("4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1")
    if pt.projection.collapsed_text != pt.text:
        for cs, ce, _cand in find_luhn_pan_spans(pt.projection.collapsed_text):
            rs, re_ = pt.projection.map_span_to_raw(cs, ce, mode="collapsed")
            _add_raw_hit(rs, re_)

    # 3. Spoken digit words ("four one one one ...")
    if pt.projection.spoken_digits_text != pt.text:
        for ss, se, _cand in find_luhn_pan_spans(pt.projection.spoken_digits_text):
            rs, re_ = pt.projection.map_span_to_raw(ss, se, mode="spoken")
            _add_raw_hit(rs, re_)

    return results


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


def has_qualifier_suffix(
    text_lower: str,
    match_end: int,
    qualifiers: list[str] | tuple[str, ...],
    window_chars: int = 80,
) -> bool:
    """Return True if a conditional/approval disclaimer immediately follows match_end in the same sentence."""
    if not qualifiers or window_chars <= 0 or match_end >= len(text_lower):
        return False
    suffix = text_lower[match_end : min(len(text_lower), match_end + window_chars)]
    sentence_part = re.split(r"[.!?;]", suffix, maxsplit=1)[0]
    return any(compile_cached_phrase(q.lower()).search(sentence_part) for q in qualifiers)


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


def extract_verbatim_raw_span(
    pt: PreparedTurn, raw_start: int, raw_end: int, pad: int = 24, max_len: int = 160
) -> str:
    """Extract a bounded, word-aligned exact substring of raw_text around [raw_start, raw_end)."""
    raw = pt.raw_text
    if not raw:
        return ""
    return _snap_word_bounds(raw, raw_start - pad, raw_end + pad, max_len)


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

        # Fallback for homoglyph/invisible-char obfuscated spans: locate sliding word window normalizing equals
        tokens = [tok for tok in re.split(r"\s+", matched) if tok]
        if tokens:
            anchor_idx = raw.lower().find(tokens[0].lower())
            if anchor_idx != -1:
                return _snap_word_bounds(raw, anchor_idx - pad, anchor_idx + max_len - pad, max_len)
            target_cf = tokens[0].casefold()
            for raw_m in re.finditer(r"\S+", raw):
                norm_tok, _ = normalize_utterance_text(raw_m.group(0))
                if target_cf in norm_tok.casefold():
                    return _snap_word_bounds(raw, raw_m.start() - pad, raw_m.end() + pad, max_len)

    denom = max(len(pt.text), 1)
    est_s = int((start / denom) * len(raw))
    est_e = max(est_s + 1, int((end / denom) * len(raw)))
    return _snap_word_bounds(raw, est_s - pad, est_e + pad, max_len)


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
    status: FindingStatus = FindingStatus.DETECTED,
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
        status=status,
        title=title,
        explanation=explanation,
        evidence_references=evidence_references,
        turn_indices=turn_indices,
        event_ids=event_ids,
        excerpts=excerpts,
        evaluated_at_utc=evaluated_at_utc,
        evaluation_metadata=metadata,
    )
