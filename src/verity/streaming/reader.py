"""Bounded-memory incremental JSONL stream reader with deterministic byte-offset tracking."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
import hashlib
from pathlib import Path
from typing import Any, BinaryIO

import orjson

from verity.ingestion.models import RecordEvidence
from verity.streaming.models import StreamCheckpointError, StreamErrorCategory

_DRAIN_CHUNK_BYTES = 64 * 1024


def compute_prefix_sha256_bounded(
    source: Path | BinaryIO,
    byte_limit: int,
    *,
    chunk_size: int = _DRAIN_CHUNK_BYTES,
) -> str:
    """Hash bytes [0, byte_limit) using fixed constant-size chunks."""
    if byte_limit < 0:
        raise ValueError("byte_limit must be >= 0")
    hasher = hashlib.sha256()
    remaining = byte_limit

    if isinstance(source, Path):
        with source.open("rb") as fh:
            while remaining > 0:
                chunk = fh.read(min(chunk_size, remaining))
                if not chunk:
                    raise StreamCheckpointError(
                        StreamErrorCategory.INPUT_CHANGED_ON_RESUME.value,
                        (
                            f"Source file {source} is shorter than expected checkpoint offset "
                            f"{byte_limit} bytes."
                        ),
                    )
                hasher.update(chunk)
                remaining -= len(chunk)
    else:
        source.seek(0)
        while remaining > 0:
            chunk = source.read(min(chunk_size, remaining))
            if not chunk:
                raise StreamCheckpointError(
                    StreamErrorCategory.INPUT_CHANGED_ON_RESUME.value,
                    f"Input stream ended before expected checkpoint offset {byte_limit} bytes.",
                )
            hasher.update(chunk)
            remaining -= len(chunk)

    return hasher.hexdigest()


@dataclass(frozen=True, slots=True)
class StreamLineFrame:
    """Single JSONL record frame yielded by IncrementalJsonlReader."""

    line_number: int
    byte_offset_start: int
    byte_offset_end: int
    cumulative_prefix_sha256: str
    is_blank: bool
    is_eof_unterminated: bool
    record_evidence: RecordEvidence | None
    parsed: Any | None = None
    parse_error_category: StreamErrorCategory | None = None
    parse_error_message: str | None = None
    oversized_bytes: int | None = None


class IncrementalJsonlReader:
    """Read binary JSONL incrementally without loading whole files into memory.

    Every yielded non-blank frame maintains exact byte offsets and cumulative SHA-256
    prefix commitments so checkpoints can resume and detect prefix tampering in constant RAM.
    """

    def __init__(
        self,
        stream: BinaryIO,
        *,
        max_record_bytes: int = 256 * 1024,
        resume_byte_offset: int = 0,
        resume_line_number: int = 0,
        expected_prefix_sha256: str | None = None,
        defer_partial_eof: bool = False,
    ) -> None:
        if max_record_bytes < 1:
            raise ValueError("max_record_bytes must be >= 1")
        if resume_byte_offset < 0 or resume_line_number < 0:
            raise ValueError("resume offsets must be >= 0")

        self._stream = stream
        self._max_record_bytes = max_record_bytes
        self._byte_offset = resume_byte_offset
        self._line_number = resume_line_number
        self._defer_partial_eof = defer_partial_eof
        self._hasher = hashlib.sha256()

        self._prime_prefix(resume_byte_offset, expected_prefix_sha256)

    def _prime_prefix(self, resume_byte_offset: int, expected_prefix_sha256: str | None) -> None:
        self._stream.seek(0)
        remaining = resume_byte_offset
        while remaining > 0:
            chunk = self._stream.read(min(_DRAIN_CHUNK_BYTES, remaining))
            if not chunk:
                raise StreamCheckpointError(
                    StreamErrorCategory.INPUT_CHANGED_ON_RESUME.value,
                    (
                        f"Stream truncated on resume: current length is less than checkpointed "
                        f"offset {resume_byte_offset} bytes."
                    ),
                )
            self._hasher.update(chunk)
            remaining -= len(chunk)

        if expected_prefix_sha256 is not None:
            actual = self._hasher.hexdigest()
            if actual != expected_prefix_sha256.lower():
                raise StreamCheckpointError(
                    StreamErrorCategory.INPUT_CHANGED_ON_RESUME.value,
                    (
                        f"Stream bytes [0..{resume_byte_offset}) changed since checkpoint "
                        f"(expected sha256={expected_prefix_sha256[:12]}..., found {actual[:12]}...)."
                    ),
                )

    @property
    def current_byte_offset(self) -> int:
        return self._byte_offset

    @property
    def current_line_number(self) -> int:
        return self._line_number

    @property
    def current_prefix_sha256(self) -> str:
        return self._hasher.hexdigest()

    def iter_frames(self, *, max_lines: int | None = None) -> Iterator[StreamLineFrame]:
        """Yield parsed or fail-closed error frames line by line within max_record_bytes."""
        yielded_count = 0
        limit = self._max_record_bytes

        while max_lines is None or yielded_count < max_lines:
            start_offset = self._byte_offset
            raw_line = self._stream.readline(limit + 1)
            if not raw_line:
                break

            line_no = self._line_number + 1
            ends_with_newline = raw_line.endswith(b"\n")

            # Bounded oversized line drain: never buffer multi-MB lines in memory.
            if len(raw_line) > limit or (len(raw_line) == limit + 1 and not ends_with_newline):
                total_line_bytes = len(raw_line)
                self._hasher.update(raw_line)
                while not raw_line.endswith(b"\n"):
                    chunk = self._stream.readline(_DRAIN_CHUNK_BYTES)
                    if not chunk:
                        break
                    total_line_bytes += len(chunk)
                    self._hasher.update(chunk)
                    raw_line = chunk

                end_offset = start_offset + total_line_bytes
                prefix_hex = self._hasher.hexdigest()
                self._byte_offset = end_offset
                self._line_number = line_no
                yielded_count += 1
                yield StreamLineFrame(
                    line_number=line_no,
                    byte_offset_start=start_offset,
                    byte_offset_end=end_offset,
                    cumulative_prefix_sha256=prefix_hex,
                    is_blank=False,
                    is_eof_unterminated=not raw_line.endswith(b"\n"),
                    record_evidence=RecordEvidence(
                        file_sha256=prefix_hex,
                        evidence_kind="oversized_input_rejected",
                    ),
                    parsed=None,
                    parse_error_category=StreamErrorCategory.RECORD_TOO_LARGE,
                    parse_error_message=(
                        f"JSONL record at line {line_no} is {total_line_bytes} bytes, "
                        f"exceeding max_record_bytes ({limit} bytes)."
                    ),
                    oversized_bytes=total_line_bytes,
                )
                continue

            # If producer is mid-write without trailing newline and JSON is incomplete, defer safely.
            if self._defer_partial_eof and not ends_with_newline and raw_line.strip():
                try:
                    orjson.loads(raw_line)
                except orjson.JSONDecodeError:
                    self._stream.seek(start_offset)
                    break

            self._hasher.update(raw_line)
            end_offset = start_offset + len(raw_line)
            prefix_hex = self._hasher.hexdigest()
            self._byte_offset = end_offset
            self._line_number = line_no

            if not raw_line.strip():
                yield StreamLineFrame(
                    line_number=line_no,
                    byte_offset_start=start_offset,
                    byte_offset_end=end_offset,
                    cumulative_prefix_sha256=prefix_hex,
                    is_blank=True,
                    is_eof_unterminated=not ends_with_newline,
                    record_evidence=None,
                )
                continue

            yielded_count += 1
            try:
                line_text = raw_line.decode("utf-8")
            except UnicodeDecodeError as exc:
                lossy = raw_line.decode("utf-8", errors="replace")
                yield StreamLineFrame(
                    line_number=line_no,
                    byte_offset_start=start_offset,
                    byte_offset_end=end_offset,
                    cumulative_prefix_sha256=prefix_hex,
                    is_blank=False,
                    is_eof_unterminated=not ends_with_newline,
                    record_evidence=RecordEvidence(
                        file_sha256=prefix_hex,
                        evidence_kind="invalid_utf8_bytes",
                        lossy_preview_text=lossy,
                    ),
                    parsed=None,
                    parse_error_category=StreamErrorCategory.INVALID_UTF8,
                    parse_error_message=f"Invalid UTF-8 encoding at line {line_no}: {exc}",
                )
                continue

            line_digest = hashlib.sha256(raw_line).hexdigest()
            evidence = RecordEvidence(
                file_sha256=prefix_hex,
                evidence_kind="exact_source_record",
                exact_record_text=line_text,
                exact_record_sha256=line_digest,
            )
            try:
                parsed = orjson.loads(raw_line)
            except orjson.JSONDecodeError as exc:
                yield StreamLineFrame(
                    line_number=line_no,
                    byte_offset_start=start_offset,
                    byte_offset_end=end_offset,
                    cumulative_prefix_sha256=prefix_hex,
                    is_blank=False,
                    is_eof_unterminated=not ends_with_newline,
                    record_evidence=evidence,
                    parsed=None,
                    parse_error_category=StreamErrorCategory.MALFORMED_JSON,
                    parse_error_message=f"Malformed JSON at line {line_no}: {exc}",
                )
                continue

            if not isinstance(parsed, dict):
                yield StreamLineFrame(
                    line_number=line_no,
                    byte_offset_start=start_offset,
                    byte_offset_end=end_offset,
                    cumulative_prefix_sha256=prefix_hex,
                    is_blank=False,
                    is_eof_unterminated=not ends_with_newline,
                    record_evidence=evidence,
                    parsed=None,
                    parse_error_category=StreamErrorCategory.MALFORMED_JSON,
                    parse_error_message=(
                        f"Expected JSON object per stream record at line {line_no}, "
                        f"got {type(parsed).__name__}."
                    ),
                )
                continue

            yield StreamLineFrame(
                line_number=line_no,
                byte_offset_start=start_offset,
                byte_offset_end=end_offset,
                cumulative_prefix_sha256=prefix_hex,
                is_blank=False,
                is_eof_unterminated=not ends_with_newline,
                record_evidence=evidence,
                parsed=parsed,
            )
