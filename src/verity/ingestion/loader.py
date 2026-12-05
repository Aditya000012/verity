"""Whole-file in-memory batch JSON and JSONL loader preserving file and record evidence."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any, Literal

import orjson

from verity.ingestion.models import IngestionLimits, RecordEvidence


@dataclass(frozen=True, slots=True)
class RawRecordEnvelope:
    """Single parsed-or-malformed record unit with explicit evidence metadata."""

    record_index: int
    source_line: int | None
    record_evidence: RecordEvidence
    parsed: Any | None
    parse_error: str | None = None
    limit_error: tuple[str, str] | None = None


@dataclass(frozen=True, slots=True)
class BatchLoadResult:
    """Whole-file in-memory batch decode result carrying exact file-level SHA-256."""

    source_format: Literal["json", "jsonl"]
    file_sha256: str
    utf8_valid: bool | None
    raw_file_text: str | None
    lossy_file_preview: str | None
    envelopes: list[RawRecordEnvelope]


def compute_sha256(raw_bytes: bytes) -> str:
    """Return hex SHA-256 digest of raw bytes."""
    return hashlib.sha256(raw_bytes).hexdigest()


def _split_jsonl_lines_keepends(raw_bytes: bytes) -> list[bytes]:
    """Split JSONL bytes on LF (0x0A), retaining each line's exact bytes and line terminator.

    Both ``\\n`` (LF) and ``\\r\\n`` (CRLF) terminators are preserved intact inside each
    returned line slice when present in the source bytes.
    """
    if not raw_bytes:
        return []
    parts = raw_bytes.split(b"\n")
    lines: list[bytes] = []
    for idx, chunk in enumerate(parts):
        if idx < len(parts) - 1:
            lines.append(chunk + b"\n")
        elif chunk:
            lines.append(chunk)
    return lines


def _infer_format_from_filename(filename: str | None) -> Literal["json", "jsonl"] | None:
    """Infer 'json' or 'jsonl' from filename extension (.json, .jsonl, .ndjson)."""
    if not filename:
        return None
    lower = filename.lower().strip()
    if lower.endswith(".jsonl") or lower.endswith(".ndjson"):
        return "jsonl"
    if lower.endswith(".json"):
        return "json"
    return None


def detect_source_format(filename: str | None, raw_text: str) -> Literal["json", "jsonl"]:
    """Infer 'json' or 'jsonl' from filename extension or payload shape."""
    ext_fmt = _infer_format_from_filename(filename)
    if ext_fmt is not None:
        return ext_fmt

    stripped = raw_text.lstrip()
    if stripped.startswith("["):
        return "json"
    if "\n" in stripped and stripped.startswith("{"):
        try:
            orjson.loads(raw_text)
            return "json"
        except orjson.JSONDecodeError:
            return "jsonl"
    return "json"


def load_batch_records(
    raw_bytes: bytes,
    source_format: str | None = None,
    filename: str | None = None,
    limits: IngestionLimits | None = None,
) -> BatchLoadResult:
    """Read an entire uploaded file into memory and build record envelopes in batch.

    Memory & Semantics:
    - This is a whole-file in-memory batch loader (not incremental streaming); all decoded
      text and envelopes for an accepted batch are held in memory.
    - Configurable fail-closed limits (``max_upload_bytes``, ``max_jsonl_record_bytes``,
      ``max_records_per_batch``) are checked before decoding/parsing oversized inputs,
      without silently truncating security-relevant data.
    - File-level ``file_sha256`` always hashes the exact input ``raw_bytes``.
    - For invalid UTF-8 inputs, ``file_sha256`` identifies the original byte sequence,
      but the raw invalid bytes are not retained in recoverable form by this in-memory
      result model; ``lossy_preview_text`` is a display-only replacement string and does
      not preserve the original bytes.
    - For JSONL, each record preserves and hashes the exact line bytes **including** its
      trailing line terminator (``\\n`` or ``\\r\\n``) when present.
    - For JSON arrays, individual element bytes cannot be recovered after parsing, so
      record evidence is marked ``re_serialized_array_element`` with
      ``exact_record_text=None`` and ``exact_record_sha256=None``.
    """
    if source_format is not None and source_format not in {"json", "jsonl"}:
        raise ValueError(f"Unsupported source_format {source_format!r}; expected 'json' or 'jsonl'.")

    active_limits = limits or IngestionLimits()
    file_sha256 = compute_sha256(raw_bytes)

    if len(raw_bytes) > active_limits.max_upload_bytes:
        fmt: Literal["json", "jsonl"] = (
            source_format  # type: ignore[assignment]
            if source_format in {"json", "jsonl"}
            else (_infer_format_from_filename(filename) or "json")
        )
        return BatchLoadResult(
            source_format=fmt,
            file_sha256=file_sha256,
            utf8_valid=None,
            raw_file_text=None,
            lossy_file_preview=None,
            envelopes=[
                RawRecordEnvelope(
                    record_index=0,
                    source_line=None,
                    record_evidence=RecordEvidence(
                        file_sha256=file_sha256,
                        evidence_kind="oversized_input_rejected",
                    ),
                    parsed=None,
                    limit_error=(
                        "UPLOAD_SIZE_LIMIT_EXCEEDED",
                        (
                            f"Upload size {len(raw_bytes)} bytes exceeds max_upload_bytes "
                            f"limit ({active_limits.max_upload_bytes} bytes)."
                        ),
                    ),
                )
            ],
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        fmt = (
            source_format  # type: ignore[assignment]
            if source_format in {"json", "jsonl"}
            else (_infer_format_from_filename(filename) or "json")
        )
        lossy_preview = raw_bytes.decode("utf-8", errors="replace")
        return BatchLoadResult(
            source_format=fmt,
            file_sha256=file_sha256,
            utf8_valid=False,
            raw_file_text=None,
            lossy_file_preview=lossy_preview,
            envelopes=[
                RawRecordEnvelope(
                    record_index=0,
                    source_line=1 if fmt == "jsonl" else None,
                    record_evidence=RecordEvidence(
                        file_sha256=file_sha256,
                        evidence_kind="invalid_utf8_bytes",
                        exact_record_text=None,
                        exact_record_sha256=None,
                        lossy_preview_text=lossy_preview,
                    ),
                    parsed=None,
                    parse_error=f"Invalid UTF-8 encoding: {exc}",
                )
            ],
        )

    resolved_format = source_format or detect_source_format(filename, text)
    if resolved_format not in {"json", "jsonl"}:
        raise ValueError(f"Unsupported source_format {resolved_format!r}; expected 'json' or 'jsonl'.")

    if resolved_format == "jsonl":
        non_empty_lines = [
            (line_no, line_bytes)
            for line_no, line_bytes in enumerate(_split_jsonl_lines_keepends(raw_bytes), start=1)
            if line_bytes.strip()
        ]
        if len(non_empty_lines) > active_limits.max_records_per_batch:
            return BatchLoadResult(
                source_format="jsonl",
                file_sha256=file_sha256,
                utf8_valid=True,
                raw_file_text=text,
                lossy_file_preview=None,
                envelopes=[
                    RawRecordEnvelope(
                        record_index=0,
                        source_line=None,
                        record_evidence=RecordEvidence(
                            file_sha256=file_sha256,
                            evidence_kind="whole_file_unparsed",
                            exact_record_text=text,
                            exact_record_sha256=file_sha256,
                        ),
                        parsed=None,
                        limit_error=(
                            "BATCH_RECORD_LIMIT_EXCEEDED",
                            (
                                f"Batch contains {len(non_empty_lines)} records, exceeding "
                                f"max_records_per_batch ({active_limits.max_records_per_batch})."
                            ),
                        ),
                    )
                ],
            )

        envelopes: list[RawRecordEnvelope] = []
        for record_idx, (line_no, line_bytes) in enumerate(non_empty_lines):
            if len(line_bytes) > active_limits.max_jsonl_record_bytes:
                envelopes.append(
                    RawRecordEnvelope(
                        record_index=record_idx,
                        source_line=line_no,
                        record_evidence=RecordEvidence(
                            file_sha256=file_sha256,
                            evidence_kind="oversized_input_rejected",
                        ),
                        parsed=None,
                        limit_error=(
                            "RECORD_SIZE_LIMIT_EXCEEDED",
                            (
                                f"JSONL record at line {line_no} is {len(line_bytes)} bytes, "
                                f"exceeding max_jsonl_record_bytes ({active_limits.max_jsonl_record_bytes} bytes)."
                            ),
                        ),
                    )
                )
                continue

            line_text = line_bytes.decode("utf-8")
            line_digest = compute_sha256(line_bytes)
            evidence = RecordEvidence(
                file_sha256=file_sha256,
                evidence_kind="exact_source_record",
                exact_record_text=line_text,
                exact_record_sha256=line_digest,
            )
            try:
                parsed = orjson.loads(line_bytes)
                envelopes.append(
                    RawRecordEnvelope(
                        record_index=record_idx,
                        source_line=line_no,
                        record_evidence=evidence,
                        parsed=parsed,
                    )
                )
            except orjson.JSONDecodeError as exc:
                envelopes.append(
                    RawRecordEnvelope(
                        record_index=record_idx,
                        source_line=line_no,
                        record_evidence=evidence,
                        parsed=None,
                        parse_error=str(exc),
                    )
                )
        return BatchLoadResult(
            source_format="jsonl",
            file_sha256=file_sha256,
            utf8_valid=True,
            raw_file_text=text,
            lossy_file_preview=None,
            envelopes=envelopes,
        )

    # Standard JSON mode: single object or JSON array of objects.
    stripped = text.strip()
    if not stripped:
        return BatchLoadResult(
            source_format="json",
            file_sha256=file_sha256,
            utf8_valid=True,
            raw_file_text=text,
            lossy_file_preview=None,
            envelopes=[
                RawRecordEnvelope(
                    record_index=0,
                    source_line=None,
                    record_evidence=RecordEvidence(
                        file_sha256=file_sha256,
                        evidence_kind="whole_file_unparsed",
                        exact_record_text=text,
                        exact_record_sha256=file_sha256,
                    ),
                    parsed=None,
                    parse_error="Empty JSON input.",
                )
            ],
        )

    try:
        parsed_root = orjson.loads(raw_bytes)
    except orjson.JSONDecodeError as exc:
        return BatchLoadResult(
            source_format="json",
            file_sha256=file_sha256,
            utf8_valid=True,
            raw_file_text=text,
            lossy_file_preview=None,
            envelopes=[
                RawRecordEnvelope(
                    record_index=0,
                    source_line=None,
                    record_evidence=RecordEvidence(
                        file_sha256=file_sha256,
                        evidence_kind="whole_file_unparsed",
                        exact_record_text=text,
                        exact_record_sha256=file_sha256,
                    ),
                    parsed=None,
                    parse_error=str(exc),
                )
            ],
        )

    if isinstance(parsed_root, list):
        if len(parsed_root) > active_limits.max_records_per_batch:
            return BatchLoadResult(
                source_format="json",
                file_sha256=file_sha256,
                utf8_valid=True,
                raw_file_text=text,
                lossy_file_preview=None,
                envelopes=[
                    RawRecordEnvelope(
                        record_index=0,
                        source_line=None,
                        record_evidence=RecordEvidence(
                            file_sha256=file_sha256,
                            evidence_kind="whole_file_unparsed",
                            exact_record_text=text,
                            exact_record_sha256=file_sha256,
                        ),
                        parsed=None,
                        limit_error=(
                            "BATCH_RECORD_LIMIT_EXCEEDED",
                            (
                                f"JSON array contains {len(parsed_root)} records, exceeding "
                                f"max_records_per_batch ({active_limits.max_records_per_batch})."
                            ),
                        ),
                    )
                ],
            )

        envelopes = []
        for idx, item in enumerate(parsed_root):
            reserialized_bytes = orjson.dumps(item)
            envelopes.append(
                RawRecordEnvelope(
                    record_index=idx,
                    source_line=None,
                    record_evidence=RecordEvidence(
                        file_sha256=file_sha256,
                        evidence_kind="re_serialized_array_element",
                        exact_record_text=None,
                        exact_record_sha256=None,
                        re_serialized_json=reserialized_bytes.decode("utf-8"),
                        re_serialized_sha256=compute_sha256(reserialized_bytes),
                    ),
                    parsed=item,
                )
            )
        return BatchLoadResult(
            source_format="json",
            file_sha256=file_sha256,
            utf8_valid=True,
            raw_file_text=text,
            lossy_file_preview=None,
            envelopes=envelopes,
        )

    return BatchLoadResult(
        source_format="json",
        file_sha256=file_sha256,
        utf8_valid=True,
        raw_file_text=text,
        lossy_file_preview=None,
        envelopes=[
            RawRecordEnvelope(
                record_index=0,
                source_line=None,
                record_evidence=RecordEvidence(
                    file_sha256=file_sha256,
                    evidence_kind="exact_source_record",
                    exact_record_text=text,
                    exact_record_sha256=file_sha256,
                ),
                parsed=parsed_root,
            )
        ],
    )
