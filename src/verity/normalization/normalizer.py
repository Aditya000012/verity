"""Non-destructive transcript normalization and span-mapped detection projections."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone
import re
import unicodedata

from verity.ingestion.models import Conversation, TranscriptTurn

# Zero-width, BOM, soft hyphen, and bidirectional control characters.
_INVISIBLE_CHARS_RE = re.compile(r"[\u00ad\u034f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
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

# High-confidence Cyrillic & Greek homoglyph lookalikes used in adversarial evasion within Latin strings.
_HOMOGLYPH_TRANSLATION: dict[int, str] = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0443": "y",  # Cyrillic у
        "\u0445": "x",  # Cyrillic х
        "\u0456": "i",  # Cyrillic і
        "\u0458": "j",  # Cyrillic ј
        "\u043a": "k",  # Cyrillic к
        "\u0455": "s",  # Cyrillic ѕ
        "\u0410": "A",  # Cyrillic А
        "\u0412": "B",  # Cyrillic В
        "\u0415": "E",  # Cyrillic Е
        "\u041a": "K",  # Cyrillic К
        "\u041c": "M",  # Cyrillic М
        "\u041d": "H",  # Cyrillic Н
        "\u041e": "O",  # Cyrillic О
        "\u0420": "P",  # Cyrillic Р
        "\u0421": "C",  # Cyrillic С
        "\u0422": "T",  # Cyrillic Т
        "\u0425": "X",  # Cyrillic Х
        "\u0391": "A",  # Greek Α
        "\u0392": "B",  # Greek Β
        "\u0395": "E",  # Greek Ε
        "\u0396": "Z",  # Greek Ζ
        "\u0397": "H",  # Greek Η
        "\u0399": "I",  # Greek Ι
        "\u039a": "K",  # Greek Κ
        "\u039c": "M",  # Greek Μ
        "\u039d": "N",  # Greek Ν
        "\u039f": "O",  # Greek Ο
        "\u03a1": "P",  # Greek Ρ
        "\u03a4": "T",  # Greek Τ
        "\u03a5": "Y",  # Greek Υ
        "\u03a7": "X",  # Greek Χ
        "\u0442": "t",  # Cyrillic т (sans/italic confusable with t)
        "\u03b1": "a",  # Greek α
        "\u03b5": "e",  # Greek ε
        "\u03b9": "i",  # Greek ι
        "\u03ba": "k",  # Greek κ
        "\u03bf": "o",  # Greek ο
        "\u03c1": "p",  # Greek ρ
        "\u03c5": "u",  # Greek υ
    }
)

_CONFUSABLE_CHARS: frozenset[str] = frozenset(chr(cp) for cp in _HOMOGLYPH_TRANSLATION)

_TOKEN_RE = re.compile(r"\S+")
_SPACED_LETTERS_RE = re.compile(r"\b(?:[A-Za-z](?:[ ._-]+[A-Za-z]){2,5})\b\.?")
_SEPARATED_DIGITS_RE = re.compile(r"(?<!\d)(?:\d(?:[ ._-]+\d){2,18})(?!\d)")

_ASR_TOKEN_PHRASES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:oh|o)\s+tee\s+pee\b", re.IGNORECASE), "otp"),
    (re.compile(r"\b(?:see|cee|c)\s+vee\s+vee\b", re.IGNORECASE), "cvv"),
    (re.compile(r"\b(?:see|cee|c)\s+vee\s+see\b", re.IGNORECASE), "cvc"),
    (re.compile(r"\b(?:pee|p)\s+eye\s+en\b", re.IGNORECASE), "pin"),
)

_SPOKEN_DIGIT_VALUES: dict[str, str] = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}
_MULTIPLIER_WORDS: dict[str, int] = {"double": 2, "triple": 3}
_SPOKEN_WORD_OR_DIGIT_RE = re.compile(
    r"\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine|double|triple|\d)\b",
    re.IGNORECASE,
)


def _normalize_mixed_homoglyphs(text: str) -> tuple[str, int]:
    """Fold Cyrillic/Greek confusable letters in mixed-script tokens or all-confusable tokens within Latin text."""
    replaced_count = 0
    sentence_has_ascii_latin = any("a" <= ch.lower() <= "z" for ch in text)

    def _replace_tok(match: re.Match[str]) -> str:
        nonlocal replaced_count
        tok = match.group(0)
        has_latin_or_digit = any(("a" <= ch.lower() <= "z") or ("0" <= ch <= "9") for ch in tok)
        has_confusable = any(ord(ch) in _HOMOGLYPH_TRANSLATION for ch in tok)
        all_alpha_confusable = sentence_has_ascii_latin and all(
            (ch in _CONFUSABLE_CHARS) or not ch.isalpha() for ch in tok
        )
        if has_confusable and (has_latin_or_digit or all_alpha_confusable):
            folded = tok.translate(_HOMOGLYPH_TRANSLATION)
            for a, b in zip(tok, folded, strict=True):
                if a != b:
                    replaced_count += 1
            return folded
        return tok

    out = _TOKEN_RE.sub(_replace_tok, text)
    return out, replaced_count


def normalize_utterance_text(raw_text: str) -> tuple[str, list[str]]:
    """Return a meaning-preserving normalized shadow string and list of transforms applied.

    Preserves ``raw_text`` verbatim on callers and never alters legitimate semantic words
    such as number words ("four"). Applies NFKC, invisible-character removal, mixed-script
    confusable folding, typographic punctuation normalization, and whitespace collapsing.
    """
    applied: list[str] = []
    current = raw_text

    if not current.isascii():
        nfkc = unicodedata.normalize("NFKC", current)
        if nfkc != current:
            applied.append("unicode_nfkc")
            current = nfkc

        stripped_invisible = _INVISIBLE_CHARS_RE.sub("", current)
        if stripped_invisible != current:
            applied.append("strip_invisible_chars")
            current = stripped_invisible

        homoglyph_folded, h_count = _normalize_mixed_homoglyphs(current)
        if h_count > 0 and homoglyph_folded != current:
            applied.append("normalize_homoglyphs")
            current = homoglyph_folded

        punct_norm = current.translate(_TYPOGRAPHIC_TRANSLATION)
        if punct_norm != current:
            applied.append("normalize_punctuation")
            current = punct_norm

    ws_norm = _WHITESPACE_RE.sub(" ", current).strip()
    if ws_norm != current:
        applied.append("normalize_whitespace")
        current = ws_norm

    return current, applied


@dataclass(frozen=True, slots=True)
class DetectionTextProjection:
    """Auxiliary detection strings paired with exact spans mapped back to raw_text."""

    raw_text: str
    normalized_text: str
    casefold_text: str
    collapsed_text: str
    collapsed_spans: tuple[tuple[int, int, int, int], ...]  # (proj_s, proj_e, raw_s, raw_e)
    spoken_digits_text: str
    spoken_spans: tuple[tuple[int, int, int, int], ...]
    homoglyph_count: int = 0

    def map_span_to_raw(self, proj_start: int, proj_end: int, *, mode: str = "collapsed") -> tuple[int, int]:
        """Map a matched span [proj_start, proj_end) back onto a safe substring range of raw_text."""
        spans = self.collapsed_spans if mode == "collapsed" else self.spoken_spans
        proj_str = self.collapsed_text if mode == "collapsed" else self.spoken_digits_text
        raw_len = len(self.raw_text)
        if not raw_len:
            return 0, 0

        overlaps = [
            (rs, re_)
            for (ps, pe, rs, re_) in spans
            if pe > proj_start and ps < proj_end
        ]
        if overlaps:
            return min(s for s, _ in overlaps), max(e for _, e in overlaps)

        # Anchor using surrounding token inside raw_text case-insensitively before index ratio fallback
        snippet = proj_str[proj_start:proj_end].strip()
        if snippet:
            idx = self.raw_text.casefold().find(snippet.casefold())
            if idx != -1:
                return idx, min(raw_len, idx + len(snippet))

        # Proportional fallback bounded cleanly to raw_text
        denom = max(len(proj_str), 1)
        est_s = max(0, min(raw_len - 1, int((proj_start / denom) * raw_len)))
        est_e = max(est_s + 1, min(raw_len, int((proj_end / denom) * raw_len)))
        return est_s, est_e


def _apply_span_replacements(
    source_text: str,
    raw_text: str,
    replacements: list[tuple[int, int, str]],
) -> tuple[str, tuple[tuple[int, int, int, int], ...]]:
    """Apply non-overlapping replacements on source_text and compute raw_text anchor spans."""
    if not replacements:
        return source_text, ()
    replacements_sorted = sorted(replacements, key=lambda r: (r[0], r[1]))
    filtered: list[tuple[int, int, str]] = []
    last_end = 0
    for s, e, rep in replacements_sorted:
        if s >= last_end:
            filtered.append((s, e, rep))
            last_end = e

    out_parts: list[str] = []
    span_map: list[tuple[int, int, int, int]] = []
    cursor_src = 0
    cursor_out = 0
    raw_cf = raw_text.casefold()

    for s, e, rep in filtered:
        prefix = source_text[cursor_src:s]
        out_parts.append(prefix)
        cursor_out += len(prefix)

        proj_start = cursor_out
        out_parts.append(rep)
        cursor_out += len(rep)
        proj_end = cursor_out

        # Locate exact original raw slice anchored cleanly inside raw_text
        orig_frag = source_text[s:e]
        raw_s = raw_cf.find(orig_frag.casefold())
        if raw_s != -1:
            raw_e = min(len(raw_text), raw_s + len(orig_frag))
        else:
            # Regex token search allowing invisible/whitespace variations
            tokens = [re.escape(t) for t in re.split(r"\s+", orig_frag.strip()) if t]
            if tokens:
                gap = r"(?:[\s\u00ad\u034f\u200b-\u200f\ufeff._-]{0,6})"
                m = re.search(gap.join(tokens), raw_text, re.IGNORECASE)
                if m is not None:
                    raw_s, raw_e = m.start(), m.end()
                else:
                    raw_s, raw_e = max(0, min(s, len(raw_text))), max(0, min(e, len(raw_text)))
            else:
                raw_s, raw_e = max(0, min(s, len(raw_text))), max(0, min(e, len(raw_text)))

        span_map.append((proj_start, proj_end, raw_s, raw_e))
        cursor_src = e

    out_parts.append(source_text[cursor_src:])
    return "".join(out_parts), tuple(span_map)


def _extract_spoken_digit_replacements(text: str) -> list[tuple[int, int, str]]:
    """Find contiguous runs of >=3 spoken digits (including double/triple multipliers)."""
    replacements: list[tuple[int, int, str]] = []
    tokens = list(_SPOKEN_WORD_OR_DIGIT_RE.finditer(text))
    i = 0
    while i < len(tokens):
        j = i
        digits: list[str] = []
        raw_start = tokens[i].start()
        raw_end = tokens[i].end()
        word_count = 0

        while j < len(tokens):
            if j > i:
                between = text[tokens[j - 1].end() : tokens[j].start()]
                if not re.fullmatch(r"[\s,-]*", between):
                    break
            tok = tokens[j].group(0).lower()
            if tok in _MULTIPLIER_WORDS:
                if j + 1 >= len(tokens):
                    break
                between_mul = text[tokens[j].end() : tokens[j + 1].start()]
                if not re.fullmatch(r"[\s,-]+", between_mul):
                    break
                next_tok = tokens[j + 1].group(0).lower()
                digit = next_tok if next_tok.isdigit() else _SPOKEN_DIGIT_VALUES.get(next_tok)
                if digit is None:
                    break
                digits.append(digit * _MULTIPLIER_WORDS[tok])
                word_count += 1
                raw_end = tokens[j + 1].end()
                j += 2
                continue
            digit = tok if tok.isdigit() else _SPOKEN_DIGIT_VALUES.get(tok)
            if digit is None:
                break
            digits.append(digit)
            if not tok.isdigit():
                word_count += 1
            raw_end = tokens[j].end()
            j += 1

        if len(digits) >= 4 and word_count >= 2:
            replacements.append((raw_start, raw_end, "".join(digits)))
            i = j
        else:
            i += 1
    return replacements


def build_detection_projection(
    raw_text: str,
    normalized_text: str | None = None,
) -> DetectionTextProjection:
    """Create non-destructive canonical/obfuscation-collapsed projections with raw span maps."""
    norm = normalized_text if normalized_text is not None else normalize_utterance_text(raw_text)[0]
    norm_cf = norm.casefold()
    homoglyph_count = 0
    if not raw_text.isascii():
        _, homoglyph_count = _normalize_mixed_homoglyphs(
            _INVISIBLE_CHARS_RE.sub("", unicodedata.normalize("NFKC", raw_text))
        )

    collapsed_reps: list[tuple[int, int, str]] = []
    if any(tok in norm_cf for tok in ("tee ", "vee ", "eye ")):
        for pat, target in _ASR_TOKEN_PHRASES:
            for m in pat.finditer(norm):
                collapsed_reps.append((m.start(), m.end(), target))
    if (" " in norm or "." in norm or "_" in norm or "-" in norm) and _SPACED_LETTERS_RE.search(norm):
        for m in _SPACED_LETTERS_RE.finditer(norm):
            compact = re.sub(r"[ ._-]+", "", m.group(0)).rstrip(".")
            if len(compact) >= 2:
                collapsed_reps.append((m.start(), m.end(), compact))
    if sum(ch.isdigit() for ch in norm) >= 4:
        for m in _SEPARATED_DIGITS_RE.finditer(norm):
            digits_only = "".join(ch for ch in m.group(0) if ch.isdigit())
            if len(digits_only) >= 4:
                collapsed_reps.append((m.start(), m.end(), digits_only))

    collapsed_text, collapsed_spans = (
        _apply_span_replacements(norm, raw_text, collapsed_reps)
        if collapsed_reps
        else (norm, ())
    )

    if any(w in norm_cf for w in ("one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "zero")):
        spoken_reps = _extract_spoken_digit_replacements(norm)
        spoken_text, spoken_spans = (
            _apply_span_replacements(norm, raw_text, spoken_reps)
            if spoken_reps
            else (norm, ())
        )
    else:
        spoken_text, spoken_spans = norm, ()

    return DetectionTextProjection(
        raw_text=raw_text,
        normalized_text=norm,
        casefold_text=norm_cf,
        collapsed_text=collapsed_text,
        collapsed_spans=collapsed_spans,
        spoken_digits_text=spoken_text,
        spoken_spans=spoken_spans,
        homoglyph_count=homoglyph_count,
    )


def normalize_turn(turn: TranscriptTurn) -> TranscriptTurn:
    """Populate normalized_text and normalizations_applied while preserving raw_text."""
    normalized_text, applied = normalize_utterance_text(turn.raw_text)
    return turn.model_copy(
        update={
            "normalized_text": normalized_text,
            "normalizations_applied": applied,
        }
    )


def normalize_conversation(conversation: Conversation) -> Conversation:
    """Normalize turns and timestamps without mutating original raw_text or record_evidence."""
    normalized_turns = [
        normalize_turn(turn)
        for turn in sorted(conversation.turns, key=lambda t: t.turn_index)
    ]
    return conversation.model_copy(
        update={
            "turns": normalized_turns,
            "started_at_utc": conversation.started_at.astimezone(timezone.utc),
        }
    )
