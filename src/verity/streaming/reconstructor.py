"""Deterministic conversation reconstruction, deduplication, and ordering for streams."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from pydantic import ValidationError

from verity.ingestion.models import (
    SUPPORTED_SCHEMA_VERSIONS,
    AcceptedRecord,
    Conversation,
    IngestionLimits,
    RecordEvidence,
    RejectedRecord,
    StructuredEvent,
    TranscriptTurn,
    TrustedIngestionMetadata,
    UntrustedClaimWarning,
    ValidationErrorDetail,
    parse_aware_iso_datetime,
)
from verity.ingestion.trusted_boundary import build_untrusted_upload_provenance
from verity.ingestion.validator import (
    CANONICAL_TOP_LEVEL_KEYS,
    ClaimScanLimitError,
    _apply_and_verify_normalizer,
    _classify_pydantic_error,
    _derive_trust_state,
    _extract_call_id_hint,
    _isolate_untrusted_fields,
    _prepare_turns,
    _prepare_uploaded_events,
    _scan_nested_claims,
)
from verity.normalization import normalize_conversation
from verity.storage.audit_log import sha256_canonical
from verity.streaming.models import (
    ConversationAssemblyState,
    IncompleteConversationPolicy,
    StreamBackpressureError,
    StreamErrorCategory,
    StreamProcessingStats,
    StreamRecordIssue,
    StreamRecordKind,
    StreamResourceLimits,
)
from verity.streaming.reader import StreamLineFrame

# SeenEventLookup returns (payload_sha256 | None) for a (call_id, event_id) already committed,
# and is_call_closed(call_id) returns True if that call_id was already finalized/closed in prior chunks.
SeenEventLookup = Callable[[str, str], str | None]
ClosedCallLookup = Callable[[str], bool]

_STREAM_WRAPPER_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "event_kind",
        "record_type",
        "call_id",
        "event_id",
        "sequence_no",
        "occurred_at",
        "untrusted_metadata",
    }
)


@dataclass(frozen=True, slots=True)
class PendingSeenEvent:
    """Seen-event tuple buffered during the current uncommitted chunk."""

    call_id: str
    event_id: str
    event_kind: str
    payload_sha256: str
    line_number: int | None


@dataclass(frozen=True, slots=True)
class FrameApplyOutcome:
    """Structured outcome of applying one stream line/event frame."""

    accepted: AcceptedRecord | None = None
    rejected: RejectedRecord | None = None
    issue: StreamRecordIssue | None = None
    completed_call_id: str | None = None


def _require_non_empty_str(obj: dict[str, Any], key: str) -> str | None:
    val = obj.get(key)
    if isinstance(val, str):
        cleaned = val.strip()
        if cleaned:
            return cleaned
    return None


def _detect_record_kind(raw_obj: dict[str, Any]) -> StreamRecordKind | None:
    explicit = raw_obj.get("event_kind") or raw_obj.get("record_type")
    if isinstance(explicit, str):
        norm = explicit.strip().lower()
        for kind in StreamRecordKind:
            if norm == kind.value:
                return kind
        aliases = {
            "turn": StreamRecordKind.TRANSCRIPT_TURN,
            "utterance": StreamRecordKind.TRANSCRIPT_TURN,
            "call_started": StreamRecordKind.CONVERSATION_STARTED,
            "call_start": StreamRecordKind.CONVERSATION_STARTED,
            "call_ended": StreamRecordKind.CONVERSATION_COMPLETED,
            "call_completed": StreamRecordKind.CONVERSATION_COMPLETED,
            "call_failed": StreamRecordKind.CONVERSATION_FAILED,
            "call_aborted": StreamRecordKind.CONVERSATION_FAILED,
            "conversation_aborted": StreamRecordKind.CONVERSATION_FAILED,
            "telemetry_event": StreamRecordKind.STRUCTURED_EVENT,
            "conversation": StreamRecordKind.CONVERSATION_RECORD,
        }
        return aliases.get(norm)
    if "turns" in raw_obj:
        return StreamRecordKind.CONVERSATION_RECORD
    return None


def _event_sort_key(ev: StructuredEvent) -> tuple[int, int, str, str]:
    has_turn = 1 if ev.turn_index is not None else 0
    turn_idx = ev.turn_index if ev.turn_index is not None else -1
    occ = ev.occurred_at.astimezone(timezone.utc).isoformat() if ev.occurred_at else ""
    return (has_turn, turn_idx, occ, ev.event_id)


def _classify_stream_validation_error(
    exc: ValidationError, *, default_category: StreamErrorCategory = StreamErrorCategory.SCHEMA_VALIDATION_ERROR
) -> tuple[StreamErrorCategory, str]:
    details = [_classify_pydantic_error(e) for e in exc.errors()]
    for err, detail in zip(exc.errors(), details, strict=False):
        loc_parts = [str(p) for p in err.get("loc", ())]
        if any("provenance" in p for p in loc_parts):
            if "attested_at" in loc_parts:
                return StreamErrorCategory.INVALID_TIMESTAMP, detail.message
            return StreamErrorCategory.INVALID_PROVENANCE, detail.message
        if detail.code == "INVALID_TIMESTAMP":
            return StreamErrorCategory.INVALID_TIMESTAMP, detail.message
        if detail.code == "UNSUPPORTED_SCHEMA_VERSION":
            return StreamErrorCategory.UNSUPPORTED_SCHEMA_VERSION, detail.message
        if detail.code == "MISSING_REQUIRED_FIELD":
            return StreamErrorCategory.SCHEMA_VALIDATION_ERROR, f"{detail.field}: {detail.message}"
    first = details[0] if details else ValidationErrorDetail(code="SCHEMA_VALIDATION_ERROR", field="<root>", message=str(exc))
    return default_category, f"{first.field}: {first.message}"


class ConversationReconstructor:
    """Bounded, provenance-preserving stream reconstructor across interleaved calls."""

    def __init__(
        self,
        *,
        stream_id: str,
        source_name: str,
        boundary_id: str = "verity-stream-ingestion",
        limits: StreamResourceLimits | None = None,
        normalizer: Callable[[Conversation], Conversation] | None = normalize_conversation,
        seen_event_lookup: SeenEventLookup | None = None,
        closed_call_lookup: ClosedCallLookup | None = None,
        initial_active: dict[str, ConversationAssemblyState] | None = None,
        initial_stats: StreamProcessingStats | None = None,
    ) -> None:
        self.stream_id = stream_id
        self.source_name = source_name
        self.boundary_id = boundary_id
        self.limits = limits or StreamResourceLimits()
        self.normalizer = normalizer
        self._seen_event_lookup = seen_event_lookup
        self._closed_call_lookup = closed_call_lookup

        self.active: dict[str, ConversationAssemblyState] = dict(initial_active or {})
        self.stats: StreamProcessingStats = (
            initial_stats.model_copy(deep=True) if initial_stats else StreamProcessingStats()
        )
        self.dirty_call_ids: set[str] = set()
        self.removed_call_ids: set[str] = set()
        self.pending_seen_events: list[PendingSeenEvent] = []
        self._local_seen_committed: dict[tuple[str, str], str] = {}
        self._closed_calls_local: set[str] = set()
        self._pending_event_count: int = 0

    @property
    def pending_event_count(self) -> int:
        return self._pending_event_count

    def reset_chunk_buffers(self) -> None:
        """Clear chunk-scoped deltas ONLY after durable commit succeeds."""
        for ev in self.pending_seen_events:
            # Keep bounded fallback cache when running without SQLite lookup.
            if self._seen_event_lookup is None and len(self._local_seen_committed) < 50_000:
                self._local_seen_committed[(ev.call_id, ev.event_id)] = ev.payload_sha256
        self.dirty_call_ids.clear()
        self.removed_call_ids.clear()
        self.pending_seen_events.clear()
        self._pending_event_count = 0

    def _lookup_seen_digest(self, call_id: str, event_id: str) -> str | None:
        if call_id in self.active:
            if event_id in self.active[call_id].seen_event_digests:
                return self.active[call_id].seen_event_digests[event_id]
        for pend in self.pending_seen_events:
            if pend.call_id == call_id and pend.event_id == event_id:
                return pend.payload_sha256
        if self._seen_event_lookup is not None:
            found = self._seen_event_lookup(call_id, event_id)
            if found is not None:
                return found
        return self._local_seen_committed.get((call_id, event_id))

    def _is_call_closed(self, call_id: str) -> bool:
        if call_id in self._closed_calls_local:
            return True
        if self._closed_call_lookup is not None:
            return self._closed_call_lookup(call_id)
        return False

    def _record_pending_seen(
        self,
        *,
        call_id: str,
        event_id: str,
        event_kind: str,
        payload_sha256: str,
        line_number: int | None,
    ) -> None:
        self.pending_seen_events.append(
            PendingSeenEvent(
                call_id=call_id,
                event_id=event_id,
                event_kind=event_kind,
                payload_sha256=payload_sha256,
                line_number=line_number,
            )
        )
        self._pending_event_count += 1
        if self._pending_event_count > self.stats.peak_pending_events:
            self.stats.peak_pending_events = self._pending_event_count

    def _ensure_active_slot(self, call_id: str, frame: StreamLineFrame) -> ConversationAssemblyState:
        if call_id in self.active:
            return self.active[call_id]
        if len(self.active) >= self.limits.max_active_conversations:
            raise StreamBackpressureError(
                StreamErrorCategory.BACKPRESSURE_LIMIT_EXCEEDED.value,
                (
                    f"Active conversation limit ({self.limits.max_active_conversations}) reached before "
                    f"opening call_id={call_id!r} at line {frame.line_number}."
                ),
            )
        state = ConversationAssemblyState(
            call_id=call_id,
            first_seen_line=frame.line_number,
            last_seen_line=frame.line_number,
            last_record_evidence=frame.record_evidence,
        )
        self.active[call_id] = state
        self.removed_call_ids.discard(call_id)
        if len(self.active) > self.stats.peak_active_conversations:
            self.stats.peak_active_conversations = len(self.active)
        return state

    def _check_and_handle_duplicate(
        self,
        *,
        call_id: str,
        event_id: str,
        semantic_digest: str,
        frame: StreamLineFrame,
    ) -> FrameApplyOutcome | None:
        existing_digest = self._lookup_seen_digest(call_id, event_id)
        if existing_digest is None:
            return None
        if existing_digest == semantic_digest:
            self.stats.duplicate_retransmissions += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.DUPLICATE_EVENT_RETRANSMISSION,
                    message=(
                        f"Identical retransmission of event_id={event_id!r} for call_id={call_id!r} "
                        "ignored idempotently."
                    ),
                    fatal_to_conversation=False,
                    record_evidence=frame.record_evidence,
                )
            )
        self.stats.conflicting_duplicates += 1
        self.stats.record_errors += 1
        return FrameApplyOutcome(
            issue=StreamRecordIssue(
                line_number=frame.line_number,
                byte_offset=frame.byte_offset_start,
                call_id_hint=call_id,
                event_id_hint=event_id,
                category=StreamErrorCategory.CONFLICTING_DUPLICATE_EVENT,
                message=(
                    f"Conflicting duplicate for (call_id={call_id!r}, event_id={event_id!r}): "
                    "incoming payload differs from original committed/accepted event; original preserved."
                ),
                fatal_to_conversation=False,
                record_evidence=frame.record_evidence,
            )
        )

    def _validate_single_conversation_record(
        self,
        raw_obj: dict[str, Any],
        frame: StreamLineFrame,
        *,
        batch_id: str,
    ) -> tuple[AcceptedRecord | None, RejectedRecord | None, StreamErrorCategory | None]:
        assert frame.record_evidence is not None
        active_limits = self.limits.ingestion_limits
        call_id_hint = _extract_call_id_hint(raw_obj)
        record_idx = max((frame.line_number or 1) - 1, 0)

        if "untrusted_metadata" in raw_obj and not isinstance(raw_obj["untrusted_metadata"], dict):
            rej = RejectedRecord(
                record_index=record_idx,
                source_line=frame.line_number,
                call_id_hint=call_id_hint,
                record_evidence=frame.record_evidence,
                errors=[
                    ValidationErrorDetail(
                        code="SCHEMA_VALIDATION_ERROR",
                        field="untrusted_metadata",
                        message="untrusted_metadata must be a JSON object when provided.",
                    )
                ],
            )
            return None, rej, StreamErrorCategory.SCHEMA_VALIDATION_ERROR

        try:
            untrusted_metadata, initial_warnings = _isolate_untrusted_fields(
                raw_obj, limits=active_limits
            )
        except ClaimScanLimitError as exc:
            rej = RejectedRecord(
                record_index=record_idx,
                source_line=frame.line_number,
                call_id_hint=call_id_hint,
                record_evidence=frame.record_evidence,
                errors=[ValidationErrorDetail(code=exc.code, field=exc.field, message=exc.message)],
            )
            return None, rej, StreamErrorCategory.SCHEMA_VALIDATION_ERROR

        raw_turns = raw_obj.get("turns")
        if isinstance(raw_turns, list) and len(raw_turns) > self.limits.max_conversation_size:
            rej = RejectedRecord(
                record_index=record_idx,
                source_line=frame.line_number,
                call_id_hint=call_id_hint,
                record_evidence=frame.record_evidence,
                errors=[
                    ValidationErrorDetail(
                        code=StreamErrorCategory.CONVERSATION_SIZE_LIMIT_EXCEEDED.value,
                        field="turns",
                        message=(
                            f"Conversation turn count {len(raw_turns)} exceeds "
                            f"max_conversation_size ({self.limits.max_conversation_size})."
                        ),
                    )
                ],
            )
            return None, rej, StreamErrorCategory.CONVERSATION_SIZE_LIMIT_EXCEEDED

        now_utc = datetime.now(timezone.utc)
        trusted_metadata = TrustedIngestionMetadata(
            batch_id=batch_id,
            ingestion_source=self.source_name,
            ingestion_channel="untrusted_upload",
            ingested_at_utc=now_utc,
            boundary_id=self.boundary_id,
            file_sha256=frame.record_evidence.file_sha256,
            source_format="jsonl",
        )
        candidate: dict[str, Any] = {
            "schema_version": raw_obj.get("schema_version"),
            "call_id": raw_obj.get("call_id"),
            "domain": raw_obj.get("domain", "general"),
            "jurisdiction": raw_obj.get("jurisdiction", "UNSPECIFIED"),
            "agent_id": raw_obj.get("agent_id"),
            "started_at": raw_obj.get("started_at"),
            "started_at_utc": now_utc,
            "caller_timezone": raw_obj.get("caller_timezone"),
            "turns": _prepare_turns(raw_turns),
            "structured_events": _prepare_uploaded_events(
                raw_obj.get("structured_events", []), self.boundary_id
            ),
            "trusted_metadata": trusted_metadata,
            "untrusted_metadata": untrusted_metadata,
            "record_evidence": frame.record_evidence,
        }
        for req_key in ("schema_version", "call_id", "agent_id", "started_at", "turns"):
            if req_key not in raw_obj:
                candidate.pop(req_key, None)

        try:
            conversation = Conversation.model_validate(candidate)
        except ValidationError as exc:
            details = [_classify_pydantic_error(err) for err in exc.errors()]
            rej = RejectedRecord(
                record_index=record_idx,
                source_line=frame.line_number,
                call_id_hint=call_id_hint,
                record_evidence=frame.record_evidence,
                errors=details,
            )
            cat = StreamErrorCategory.SCHEMA_VALIDATION_ERROR
            for d in details:
                if d.code == "UNSUPPORTED_SCHEMA_VERSION":
                    cat = StreamErrorCategory.UNSUPPORTED_SCHEMA_VERSION
                    break
                if d.code == "INVALID_TIMESTAMP":
                    cat = StreamErrorCategory.INVALID_TIMESTAMP
                    break
                if any("provenance" in err_loc for err in exc.errors() for err_loc in map(str, err.get("loc", ()))):
                    cat = StreamErrorCategory.INVALID_PROVENANCE
                    break
            return None, rej, cat

        try:
            derived_state = _derive_trust_state(
                conversation.structured_events,
                initial_warnings,
                limits=active_limits,
            )
        except ClaimScanLimitError as exc:
            rej = RejectedRecord(
                record_index=record_idx,
                source_line=frame.line_number,
                call_id_hint=call_id_hint,
                record_evidence=frame.record_evidence,
                errors=[ValidationErrorDetail(code=exc.code, field=exc.field, message=exc.message)],
            )
            return None, rej, StreamErrorCategory.SCHEMA_VALIDATION_ERROR

        conversation = conversation.model_copy(
            update={
                "started_at_utc": conversation.started_at.astimezone(timezone.utc),
                "derived_trust_state": derived_state,
            }
        )
        if self.normalizer is not None:
            try:
                conversation = _apply_and_verify_normalizer(conversation, self.normalizer)
            except Exception as exc:
                rej = RejectedRecord(
                    record_index=record_idx,
                    source_line=frame.line_number,
                    call_id_hint=call_id_hint,
                    record_evidence=frame.record_evidence,
                    errors=[
                        ValidationErrorDetail(
                            code="NORMALIZATION_FAILED",
                            field="<normalization>",
                            message=str(exc),
                        )
                    ],
                )
                return None, rej, StreamErrorCategory.NORMALIZATION_FAILED

        if (len(conversation.turns) + len(conversation.structured_events)) > self.limits.max_conversation_size:
            rej = RejectedRecord(
                record_index=record_idx,
                source_line=frame.line_number,
                call_id_hint=call_id_hint,
                record_evidence=frame.record_evidence,
                errors=[
                    ValidationErrorDetail(
                        code=StreamErrorCategory.CONVERSATION_SIZE_LIMIT_EXCEEDED.value,
                        field="turns",
                        message="Conversation size exceeds max_conversation_size.",
                    )
                ],
            )
            return None, rej, StreamErrorCategory.CONVERSATION_SIZE_LIMIT_EXCEEDED

        return (
            AcceptedRecord(
                record_index=record_idx,
                source_line=frame.line_number,
                conversation=conversation,
            ),
            None,
            None,
        )

    def _finalize_assembly(
        self,
        state: ConversationAssemblyState,
        *,
        batch_id: str,
        incomplete_fallback: bool = False,
    ) -> tuple[AcceptedRecord | None, RejectedRecord | None, StreamRecordIssue | None]:
        evidence = state.last_record_evidence
        record_idx = max((state.last_seen_line or 1) - 1, 0)

        def _reject(category: StreamErrorCategory, field: str, message: str) -> tuple[None, RejectedRecord | None, StreamRecordIssue]:
            rej = None
            if evidence is not None:
                rej = RejectedRecord(
                    record_index=record_idx,
                    source_line=state.last_seen_line,
                    call_id_hint=state.call_id,
                    record_evidence=evidence,
                    errors=[ValidationErrorDetail(code=category.value, field=field, message=message)],
                )
            issue = StreamRecordIssue(
                line_number=state.last_seen_line,
                call_id_hint=state.call_id,
                category=category,
                message=message,
                fatal_to_conversation=True,
                record_evidence=evidence,
            )
            return None, rej, issue

        if state.schema_version is None or state.agent_id is None or state.started_at is None:
            return _reject(
                StreamErrorCategory.INCOMPLETE_CONVERSATION if incomplete_fallback else StreamErrorCategory.INVALID_CONVERSATION_STATE,
                "<conversation>",
                f"Conversation {state.call_id!r} lacks required conversation_started metadata.",
            )
        if not state.turns_by_index:
            return _reject(
                StreamErrorCategory.INCOMPLETE_CONVERSATION if incomplete_fallback else StreamErrorCategory.SCHEMA_VALIDATION_ERROR,
                "turns",
                f"Conversation {state.call_id!r} completed without any transcript turns.",
            )

        sorted_turns = [t for _, t in sorted(state.turns_by_index.items(), key=lambda kv: kv[0])]
        turn_indices = [t.turn_index for t in sorted_turns]
        expected_contiguous = list(range(len(sorted_turns)))
        if turn_indices != expected_contiguous:
            return _reject(
                StreamErrorCategory.OUT_OF_ORDER_UNSAFE,
                "turns",
                (
                    f"Conversation {state.call_id!r} has non-contiguous or incomplete turn_indices "
                    f"{turn_indices}; cannot safely order against expected 0..{len(sorted_turns) - 1}."
                ),
            )
        if state.expected_turn_count is not None and len(sorted_turns) != state.expected_turn_count:
            return _reject(
                StreamErrorCategory.OUT_OF_ORDER_UNSAFE,
                "turns",
                (
                    f"Conversation {state.call_id!r} expected {state.expected_turn_count} turns "
                    f"but received {len(sorted_turns)}."
                ),
            )
        if state.final_turn_index is not None and sorted_turns[-1].turn_index != state.final_turn_index:
            return _reject(
                StreamErrorCategory.OUT_OF_ORDER_UNSAFE,
                "turns",
                (
                    f"Conversation {state.call_id!r} expected final_turn_index={state.final_turn_index}, "
                    f"got {sorted_turns[-1].turn_index}."
                ),
            )

        sorted_events = sorted(state.structured_events_by_id.values(), key=_event_sort_key)
        turn_index_set = set(turn_indices)
        for ev in sorted_events:
            if ev.turn_index is not None and ev.turn_index not in turn_index_set:
                return _reject(
                    StreamErrorCategory.OUT_OF_ORDER_UNSAFE,
                    "structured_events",
                    (
                        f"Structured event {ev.event_id!r} in call_id={state.call_id!r} references "
                        f"missing turn_index {ev.turn_index}."
                    ),
                )

        if evidence is None:
            return _reject(
                StreamErrorCategory.INVALID_CONVERSATION_STATE,
                "<evidence>",
                f"Conversation {state.call_id!r} missing record evidence.",
            )

        now_utc = datetime.now(timezone.utc)
        trusted_metadata = TrustedIngestionMetadata(
            batch_id=batch_id,
            ingestion_source=self.source_name,
            ingestion_channel="untrusted_upload",
            ingested_at_utc=now_utc,
            boundary_id=self.boundary_id,
            file_sha256=evidence.file_sha256,
            source_format="jsonl",
        )
        try:
            derived_state = _derive_trust_state(
                sorted_events,
                state.initial_warnings,
                limits=self.limits.ingestion_limits,
            )
            conv = Conversation(
                schema_version=state.schema_version,
                call_id=state.call_id,
                domain=state.domain,
                jurisdiction=state.jurisdiction,
                agent_id=state.agent_id,
                started_at=state.started_at.isoformat(),  # type: ignore[arg-type]
                started_at_utc=state.started_at.astimezone(timezone.utc),
                caller_timezone=state.caller_timezone,
                turns=sorted_turns,
                structured_events=sorted_events,
                trusted_metadata=trusted_metadata,
                untrusted_metadata=state.untrusted_metadata,
                derived_trust_state=derived_state,
                record_evidence=evidence,
            )
            if self.normalizer is not None:
                conv = _apply_and_verify_normalizer(conv, self.normalizer)
        except Exception as exc:
            return _reject(
                StreamErrorCategory.SCHEMA_VALIDATION_ERROR,
                "<conversation>",
                f"Failed to finalize reconstructed conversation {state.call_id!r}: {exc}",
            )

        return (
            AcceptedRecord(
                record_index=record_idx,
                source_line=state.last_seen_line,
                conversation=conv,
            ),
            None,
            None,
        )

    def apply_frame(self, frame: StreamLineFrame, *, batch_id: str) -> FrameApplyOutcome:
        """Validate, deduplicate, and apply a single JSONL frame incrementally."""
        self.stats.lines_read += 1
        if frame.is_blank:
            self.stats.blank_lines_skipped += 1
            return FrameApplyOutcome()

        # Frame-level parse / UTF-8 / size errors
        if frame.parse_error_category is not None:
            self.stats.record_errors += 1
            record_idx = max((frame.line_number or 1) - 1, 0)
            rej = (
                RejectedRecord(
                    record_index=record_idx,
                    source_line=frame.line_number,
                    call_id_hint=None,
                    record_evidence=frame.record_evidence,
                    errors=[
                        ValidationErrorDetail(
                            code=frame.parse_error_category.value,
                            field="<record>",
                            message=frame.parse_error_message or "Stream frame error",
                        )
                    ],
                )
                if frame.record_evidence is not None
                else None
            )
            return FrameApplyOutcome(
                rejected=rej,
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    category=frame.parse_error_category,
                    message=frame.parse_error_message or "Stream frame error",
                    record_evidence=frame.record_evidence,
                ),
            )

        assert isinstance(frame.parsed, dict)
        raw_obj = frame.parsed
        call_id_hint = _extract_call_id_hint(raw_obj)
        kind = _detect_record_kind(raw_obj)
        if kind is None:
            self.stats.record_errors += 1
            msg = (
                f"Line {frame.line_number}: unknown or missing event_kind/record_type and "
                "not a complete conversation object."
            )
            rej = (
                RejectedRecord(
                    record_index=max((frame.line_number or 1) - 1, 0),
                    source_line=frame.line_number,
                    call_id_hint=call_id_hint,
                    record_evidence=frame.record_evidence,
                    errors=[
                        ValidationErrorDetail(
                            code=StreamErrorCategory.SCHEMA_VALIDATION_ERROR.value,
                            field="event_kind",
                            message=msg,
                        )
                    ],
                )
                if frame.record_evidence is not None
                else None
            )
            return FrameApplyOutcome(
                rejected=rej,
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=call_id_hint,
                    category=StreamErrorCategory.SCHEMA_VALIDATION_ERROR,
                    message=msg,
                    record_evidence=frame.record_evidence,
                ),
            )

        if kind == StreamRecordKind.CONVERSATION_RECORD:
            return self._apply_whole_conversation_frame(raw_obj, frame, batch_id=batch_id)
        return self._apply_incremental_event_frame(raw_obj, kind, frame, batch_id=batch_id)

    def _apply_whole_conversation_frame(
        self, raw_obj: dict[str, Any], frame: StreamLineFrame, *, batch_id: str
    ) -> FrameApplyOutcome:
        call_id = _extract_call_id_hint(raw_obj)
        event_id = _require_non_empty_str(raw_obj, "event_id") or (
            f"__full_record__:{call_id}" if call_id is not None else None
        )
        semantic_digest = sha256_canonical(raw_obj)

        if call_id is not None and event_id is not None:
            dup_outcome = self._check_and_handle_duplicate(
                call_id=call_id,
                event_id=event_id,
                semantic_digest=semantic_digest,
                frame=frame,
            )
            if dup_outcome is not None:
                return dup_outcome

            if call_id in self.active or self._is_call_closed(call_id):
                self.stats.record_errors += 1
                msg = f"Whole conversation record conflicts with existing/closed call_id={call_id!r}."
                return FrameApplyOutcome(
                    issue=StreamRecordIssue(
                        line_number=frame.line_number,
                        byte_offset=frame.byte_offset_start,
                        call_id_hint=call_id,
                        event_id_hint=event_id,
                        category=StreamErrorCategory.INVALID_CONVERSATION_STATE,
                        message=msg,
                        record_evidence=frame.record_evidence,
                    )
                )

        acc, rej, err_cat = self._validate_single_conversation_record(
            raw_obj, frame, batch_id=batch_id
        )
        if rej is not None:
            self.stats.record_errors += 1
            self.stats.rejected_conversations += 1
            return FrameApplyOutcome(
                rejected=rej,
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=call_id,
                    event_id_hint=event_id,
                    category=err_cat or StreamErrorCategory.SCHEMA_VALIDATION_ERROR,
                    message="; ".join(e.message for e in rej.errors),
                    fatal_to_conversation=True,
                    record_evidence=frame.record_evidence,
                ),
            )

        assert acc is not None
        assert event_id is not None
        self.stats.events_ingested += 1
        self.stats.conversations_completed += 1
        self._closed_calls_local.add(acc.conversation.call_id)
        self._record_pending_seen(
            call_id=acc.conversation.call_id,
            event_id=event_id,
            event_kind=StreamRecordKind.CONVERSATION_RECORD.value,
            payload_sha256=semantic_digest,
            line_number=frame.line_number,
        )
        return FrameApplyOutcome(accepted=acc, completed_call_id=acc.conversation.call_id)

    def _apply_incremental_event_frame(
        self,
        raw_obj: dict[str, Any],
        kind: StreamRecordKind,
        frame: StreamLineFrame,
        *,
        batch_id: str,
    ) -> FrameApplyOutcome:
        def _record_error(
            category: StreamErrorCategory,
            message: str,
            *,
            call_id_hint: str | None = None,
            event_id_hint: str | None = None,
        ) -> FrameApplyOutcome:
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=call_id_hint,
                    event_id_hint=event_id_hint,
                    category=category,
                    message=message,
                    record_evidence=frame.record_evidence,
                )
            )

        call_id = _require_non_empty_str(raw_obj, "call_id")
        if call_id is None:
            return _record_error(
                StreamErrorCategory.MISSING_IDENTIFIER,
                f"Line {frame.line_number}: missing non-empty required 'call_id'.",
            )
        event_id = _require_non_empty_str(raw_obj, "event_id")
        if event_id is None:
            return _record_error(
                StreamErrorCategory.MISSING_IDENTIFIER,
                f"Line {frame.line_number}: missing non-empty required 'event_id'.",
                call_id_hint=call_id,
            )

        schema_version = raw_obj.get("schema_version")
        if not isinstance(schema_version, str) or schema_version not in SUPPORTED_SCHEMA_VERSIONS:
            return _record_error(
                StreamErrorCategory.UNSUPPORTED_SCHEMA_VERSION,
                f"Line {frame.line_number}: unsupported or missing schema_version {schema_version!r}.",
                call_id_hint=call_id,
                event_id_hint=event_id,
            )

        # Normalize semantic content BEFORE checking duplicate/conflict digest so harmless key order differs nothing.
        semantic_obj = dict(raw_obj)
        semantic_digest = sha256_canonical(semantic_obj)
        dup_outcome = self._check_and_handle_duplicate(
            call_id=call_id,
            event_id=event_id,
            semantic_digest=semantic_digest,
            frame=frame,
        )
        if dup_outcome is not None:
            return dup_outcome

        if self._is_call_closed(call_id):
            return _record_error(
                StreamErrorCategory.INVALID_CONVERSATION_STATE,
                (
                    f"Event {event_id!r} arrived for already-completed conversation "
                    f"{call_id!r}; rejected to preserve finalized conversation integrity."
                ),
                call_id_hint=call_id,
                event_id_hint=event_id,
            )

        state = self._ensure_active_slot(call_id, frame)
        state.last_seen_line = frame.line_number
        state.last_record_evidence = frame.record_evidence

        if kind == StreamRecordKind.CONVERSATION_STARTED:
            return self._apply_started(
                state, raw_obj, schema_version, event_id, semantic_digest, frame
            )
        if kind == StreamRecordKind.TRANSCRIPT_TURN:
            return self._apply_turn(
                state, raw_obj, event_id, semantic_digest, frame
            )
        if kind == StreamRecordKind.STRUCTURED_EVENT:
            return self._apply_structured_event(
                state, raw_obj, event_id, semantic_digest, frame
            )
        if kind == StreamRecordKind.CONVERSATION_FAILED:
            return self._apply_failed(
                state, raw_obj, event_id, semantic_digest, frame
            )
        # CONVERSATION_COMPLETED
        return self._apply_completed(
            state, raw_obj, event_id, semantic_digest, frame, batch_id=batch_id
        )

    def _apply_failed(
        self,
        state: ConversationAssemblyState,
        raw_obj: dict[str, Any],
        event_id: str,
        semantic_digest: str,
        frame: StreamLineFrame,
    ) -> FrameApplyOutcome:
        """Close an explicitly failed call without discarding its failure provenance."""
        reason = _require_non_empty_str(raw_obj, "failure_reason") or "Voice agent reported call failure."
        code = _require_non_empty_str(raw_obj, "failure_code") or StreamErrorCategory.CONVERSATION_FAILED.value
        state.seen_event_digests[event_id] = semantic_digest
        self.stats.events_ingested += 1
        self._record_pending_seen(
            call_id=state.call_id,
            event_id=event_id,
            event_kind=StreamRecordKind.CONVERSATION_FAILED.value,
            payload_sha256=semantic_digest,
            line_number=frame.line_number,
        )
        self.active.pop(state.call_id, None)
        self.dirty_call_ids.discard(state.call_id)
        self.removed_call_ids.add(state.call_id)
        self._closed_calls_local.add(state.call_id)
        self.stats.rejected_conversations += 1
        self.stats.record_errors += 1

        msg = f"[{code}] {reason} (turns={len(state.turns_by_index)}, events={len(state.structured_events_by_id)})"
        evidence = frame.record_evidence or state.last_record_evidence
        record_idx = max((frame.line_number or 1) - 1, 0)
        rejected = (
            RejectedRecord(
                record_index=record_idx,
                source_line=frame.line_number,
                call_id_hint=state.call_id,
                record_evidence=evidence,
                errors=[
                    ValidationErrorDetail(
                        code=code,
                        field="<conversation>",
                        message=msg,
                    )
                ],
            )
            if evidence is not None
            else None
        )
        issue = StreamRecordIssue(
            line_number=frame.line_number,
            byte_offset=frame.byte_offset_start,
            call_id_hint=state.call_id,
            event_id_hint=event_id,
            category=StreamErrorCategory.CONVERSATION_FAILED,
            message=msg,
            fatal_to_conversation=True,
            record_evidence=evidence,
        )
        return FrameApplyOutcome(
            rejected=rejected,
            issue=issue,
            completed_call_id=state.call_id,
        )

    def _apply_started(
        self,
        state: ConversationAssemblyState,
        raw_obj: dict[str, Any],
        schema_version: str,
        event_id: str,
        semantic_digest: str,
        frame: StreamLineFrame,
    ) -> FrameApplyOutcome:
        if state.started_event_id is not None:
            self.stats.conflicting_duplicates += 1
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.CONFLICTING_DUPLICATE_EVENT,
                    message=(
                        f"Conversation {state.call_id!r} already started by {state.started_event_id!r}; "
                        f"conflicting start event {event_id!r} rejected."
                    ),
                    record_evidence=frame.record_evidence,
                )
            )

        agent_id = _require_non_empty_str(raw_obj, "agent_id")
        if agent_id is None:
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.MISSING_IDENTIFIER,
                    message="conversation_started requires non-empty agent_id.",
                    record_evidence=frame.record_evidence,
                )
            )

        try:
            started_at = parse_aware_iso_datetime(raw_obj.get("started_at"), "started_at")
        except ValueError as exc:
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.INVALID_TIMESTAMP,
                    message=str(exc),
                    record_evidence=frame.record_evidence,
                )
            )

        domain = _require_non_empty_str(raw_obj, "domain") or "general"
        jurisdiction = _require_non_empty_str(raw_obj, "jurisdiction") or "UNSPECIFIED"
        caller_tz = _require_non_empty_str(raw_obj, "caller_timezone")

        # Isolate untrusted metadata & privilege claims using existing validator bounds.
        extra_view = {
            k: v
            for k, v in raw_obj.items()
            if k not in _STREAM_WRAPPER_KEYS and k not in CANONICAL_TOP_LEVEL_KEYS
        }
        untrusted_in: dict[str, Any] = {}
        if "untrusted_metadata" in raw_obj:
            if not isinstance(raw_obj["untrusted_metadata"], dict):
                self.stats.record_errors += 1
                return FrameApplyOutcome(
                    issue=StreamRecordIssue(
                        line_number=frame.line_number,
                        byte_offset=frame.byte_offset_start,
                        call_id_hint=state.call_id,
                        event_id_hint=event_id,
                        category=StreamErrorCategory.SCHEMA_VALIDATION_ERROR,
                        message="untrusted_metadata must be a JSON object when provided.",
                        record_evidence=frame.record_evidence,
                    )
                )
            untrusted_in["untrusted_metadata"] = raw_obj["untrusted_metadata"]
        untrusted_in.update(extra_view)
        try:
            untrusted_metadata, warnings = _isolate_untrusted_fields(
                untrusted_in, limits=self.limits.ingestion_limits
            )
        except ClaimScanLimitError as exc:
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.SCHEMA_VALIDATION_ERROR,
                    message=exc.message,
                    record_evidence=frame.record_evidence,
                )
            )

        if state.turns_by_index or state.structured_events_by_id:
            # Start header arrived after some out-of-order turns/events.
            self.stats.out_of_order_events_reordered += 1

        state.schema_version = schema_version
        state.domain = domain
        state.jurisdiction = jurisdiction
        state.agent_id = agent_id
        state.started_at = started_at
        state.caller_timezone = caller_tz
        state.started_event_id = event_id
        state.started_line_number = frame.line_number
        state.untrusted_metadata.update(untrusted_metadata)
        state.initial_warnings.extend(warnings[: max(0, self.limits.ingestion_limits.max_warnings_per_record - len(state.initial_warnings))])
        state.seen_event_digests[event_id] = semantic_digest
        self.dirty_call_ids.add(state.call_id)
        self.stats.events_ingested += 1
        self._record_pending_seen(
            call_id=state.call_id,
            event_id=event_id,
            event_kind=StreamRecordKind.CONVERSATION_STARTED.value,
            payload_sha256=semantic_digest,
            line_number=frame.line_number,
        )
        return FrameApplyOutcome()

    def _apply_turn(
        self,
        state: ConversationAssemblyState,
        raw_obj: dict[str, Any],
        event_id: str,
        semantic_digest: str,
        frame: StreamLineFrame,
    ) -> FrameApplyOutcome:
        turn_raw = raw_obj.get("turn") if isinstance(raw_obj.get("turn"), dict) else {
            k: raw_obj[k]
            for k in ("turn_index", "speaker", "text", "raw_text", "timestamp_offset_ms", "occurred_at", "asr_confidence")
            if k in raw_obj
        }
        prepared_list = _prepare_turns([turn_raw])
        turn_dict = prepared_list[0]
        if not isinstance(turn_dict, dict) or turn_dict.get("turn_index") is None or isinstance(turn_dict.get("turn_index"), bool):
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.MISSING_IDENTIFIER,
                    message="Streaming transcript_turn requires explicit integer turn_index >= 0.",
                    record_evidence=frame.record_evidence,
                )
            )
        try:
            turn = TranscriptTurn.model_validate(turn_dict)
        except ValidationError as exc:
            self.stats.record_errors += 1
            cat, msg = _classify_stream_validation_error(exc)
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=cat,
                    message=msg,
                    record_evidence=frame.record_evidence,
                )
            )

        if turn.turn_index in state.turns_by_index:
            self.stats.record_errors += 1
            prev_eid = state.turn_event_ids.get(turn.turn_index)
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.OUT_OF_ORDER_UNSAFE,
                    message=(
                        f"Unsafe duplicate turn_index={turn.turn_index} from event_id={event_id!r}; "
                        f"already assigned to event_id={prev_eid!r}. Original preserved."
                    ),
                    record_evidence=frame.record_evidence,
                )
            )

        if state.item_count() >= self.limits.max_conversation_size:
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.CONVERSATION_SIZE_LIMIT_EXCEEDED,
                    message=(
                        f"Conversation {state.call_id!r} reached max_conversation_size "
                        f"({self.limits.max_conversation_size}); cannot accept additional turn {event_id!r}."
                    ),
                    record_evidence=frame.record_evidence,
                )
            )

        if state.turns_by_index and turn.turn_index < max(state.turns_by_index.keys()):
            self.stats.out_of_order_events_reordered += 1

        state.turns_by_index[turn.turn_index] = turn
        state.turn_event_ids[turn.turn_index] = event_id
        state.seen_event_digests[event_id] = semantic_digest
        self.dirty_call_ids.add(state.call_id)
        self.stats.events_ingested += 1
        self._record_pending_seen(
            call_id=state.call_id,
            event_id=event_id,
            event_kind=StreamRecordKind.TRANSCRIPT_TURN.value,
            payload_sha256=semantic_digest,
            line_number=frame.line_number,
        )
        return FrameApplyOutcome()

    def _apply_structured_event(
        self,
        state: ConversationAssemblyState,
        raw_obj: dict[str, Any],
        event_id: str,
        semantic_digest: str,
        frame: StreamLineFrame,
    ) -> FrameApplyOutcome:
        ev_source = raw_obj.get("event") if isinstance(raw_obj.get("event"), dict) else {
            k: raw_obj[k]
            for k in (
                "event_id",
                "event_type",
                "turn_index",
                "occurred_at",
                "provenance",
                "claimed_provenance",
                "effective_provenance",
                "payload",
            )
            if k in raw_obj
        }
        ev_dict = dict(ev_source)
        ev_dict.setdefault("event_id", event_id)
        if "provenance" not in ev_dict and "claimed_provenance" not in ev_dict:
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.INVALID_PROVENANCE,
                    message="Structured stream event requires provenance/claimed_provenance metadata.",
                    record_evidence=frame.record_evidence,
                )
            )

        # Record spoof warnings if caller attempted to supply effective_provenance directly.
        if "effective_provenance" in ev_dict:
            if len(state.initial_warnings) < self.limits.ingestion_limits.max_warnings_per_record:
                state.initial_warnings.append(
                    UntrustedClaimWarning(
                        source_zone="untrusted_event_provenance",
                        field_path=f"structured_events[{event_id}].effective_provenance",
                        claimed_key="effective_provenance",
                        claimed_value=ev_dict["effective_provenance"],
                        reason=(
                            "Caller-supplied effective_provenance in uploaded stream event is ignored; "
                            "only the ingestion boundary assigns effective_provenance."
                        ),
                    )
                )

        # Boundary unconditionally overwrites effective_provenance using existing upload boundary.
        prepared = _prepare_uploaded_events([ev_dict], self.boundary_id)[0]
        try:
            structured_ev = StructuredEvent.model_validate(prepared)
        except ValidationError as exc:
            self.stats.record_errors += 1
            cat, msg = _classify_stream_validation_error(
                exc, default_category=StreamErrorCategory.INVALID_PROVENANCE
            )
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=cat,
                    message=msg,
                    record_evidence=frame.record_evidence,
                )
            )

        # Verify payload claims stay within claim-scan bounds cleanly.
        try:
            probe_warnings: list[UntrustedClaimWarning] = []
            _scan_nested_claims(
                structured_ev.payload,
                field_path=f"structured_events[{event_id}].payload",
                source_zone="untrusted_event_payload",
                warnings=probe_warnings,
                max_depth=self.limits.ingestion_limits.max_claim_scan_depth,
                max_warnings=self.limits.ingestion_limits.max_warnings_per_record,
            )
        except ClaimScanLimitError as exc:
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.SCHEMA_VALIDATION_ERROR,
                    message=exc.message,
                    record_evidence=frame.record_evidence,
                )
            )

        if state.item_count() >= self.limits.max_conversation_size:
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.CONVERSATION_SIZE_LIMIT_EXCEEDED,
                    message=(
                        f"Conversation {state.call_id!r} reached max_conversation_size "
                        f"({self.limits.max_conversation_size}); cannot buffer structured event {event_id!r}."
                    ),
                    record_evidence=frame.record_evidence,
                )
            )

        # Explicitly validate non-spoofed effective provenance even defensively.
        expected_eff = build_untrusted_upload_provenance(self.boundary_id)
        if structured_ev.effective_provenance.effective_trust_tier != expected_eff.effective_trust_tier:
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.INVALID_PROVENANCE,
                    message="Effective provenance violated untrusted boundary invariant.",
                    record_evidence=frame.record_evidence,
                )
            )

        if structured_ev.turn_index is not None and structured_ev.turn_index not in state.turns_by_index:
            self.stats.out_of_order_events_reordered += 1

        state.structured_events_by_id[structured_ev.event_id] = structured_ev
        state.seen_event_digests[event_id] = semantic_digest
        self.dirty_call_ids.add(state.call_id)
        self.stats.events_ingested += 1
        self._record_pending_seen(
            call_id=state.call_id,
            event_id=event_id,
            event_kind=StreamRecordKind.STRUCTURED_EVENT.value,
            payload_sha256=semantic_digest,
            line_number=frame.line_number,
        )
        return FrameApplyOutcome()

    def _apply_completed(
        self,
        state: ConversationAssemblyState,
        raw_obj: dict[str, Any],
        event_id: str,
        semantic_digest: str,
        frame: StreamLineFrame,
        *,
        batch_id: str,
    ) -> FrameApplyOutcome:
        completed_at: datetime | None = None
        if raw_obj.get("occurred_at") is not None:
            try:
                completed_at = parse_aware_iso_datetime(raw_obj.get("occurred_at"), "occurred_at")
            except ValueError as exc:
                self.stats.record_errors += 1
                return FrameApplyOutcome(
                    issue=StreamRecordIssue(
                        line_number=frame.line_number,
                        byte_offset=frame.byte_offset_start,
                        call_id_hint=state.call_id,
                        event_id_hint=event_id,
                        category=StreamErrorCategory.INVALID_TIMESTAMP,
                        message=str(exc),
                        record_evidence=frame.record_evidence,
                    )
                )

        exp_count = raw_obj.get("expected_turn_count")
        if exp_count is not None and (not isinstance(exp_count, int) or isinstance(exp_count, bool) or exp_count < 1):
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.SCHEMA_VALIDATION_ERROR,
                    message="expected_turn_count must be an integer >= 1.",
                    record_evidence=frame.record_evidence,
                )
            )
        final_idx = raw_obj.get("final_turn_index")
        if final_idx is not None and (not isinstance(final_idx, int) or isinstance(final_idx, bool) or final_idx < 0):
            self.stats.record_errors += 1
            return FrameApplyOutcome(
                issue=StreamRecordIssue(
                    line_number=frame.line_number,
                    byte_offset=frame.byte_offset_start,
                    call_id_hint=state.call_id,
                    event_id_hint=event_id,
                    category=StreamErrorCategory.SCHEMA_VALIDATION_ERROR,
                    message="final_turn_index must be an integer >= 0.",
                    record_evidence=frame.record_evidence,
                )
            )

        state.completion_event_id = event_id
        state.completed_at = completed_at
        state.expected_turn_count = exp_count
        state.final_turn_index = final_idx
        state.seen_event_digests[event_id] = semantic_digest
        self.stats.events_ingested += 1
        self._record_pending_seen(
            call_id=state.call_id,
            event_id=event_id,
            event_kind=StreamRecordKind.CONVERSATION_COMPLETED.value,
            payload_sha256=semantic_digest,
            line_number=frame.line_number,
        )

        # Finalize conversation state and move it out of active RAM cleanly.
        self.active.pop(state.call_id, None)
        self.dirty_call_ids.discard(state.call_id)
        self.removed_call_ids.add(state.call_id)
        self._closed_calls_local.add(state.call_id)

        acc, rej, issue = self._finalize_assembly(state, batch_id=batch_id, incomplete_fallback=False)
        if issue is not None:
            self.stats.record_errors += 1
            self.stats.rejected_conversations += 1
            return FrameApplyOutcome(
                rejected=rej,
                issue=issue,
                completed_call_id=state.call_id,
            )

        assert acc is not None
        self.stats.conversations_completed += 1
        return FrameApplyOutcome(accepted=acc, completed_call_id=state.call_id)

    def handle_incomplete_at_eof(
        self,
        policy: IncompleteConversationPolicy,
        *,
        batch_id: str,
    ) -> tuple[list[RejectedRecord], list[StreamRecordIssue]]:
        """Apply explicit end-of-stream handling policy to still-open partial conversations."""
        if not self.active:
            return [], []

        if policy == IncompleteConversationPolicy.KEEP_OPEN:
            self.stats.conversations_incomplete = self.stats.incomplete_quarantined + len(self.active)
            return [], []

        if policy == IncompleteConversationPolicy.FAIL_STREAM:
            open_ids = ", ".join(sorted(self.active.keys())[:10])
            from verity.streaming.models import StreamError

            raise StreamError(
                StreamErrorCategory.INCOMPLETE_CONVERSATION.value,
                f"Stream ended with {len(self.active)} incomplete conversation(s): [{open_ids}].",
            )

        # FAIL_QUARANTINE: explicitly close/quarantine each incomplete conversation without silent drop.
        rejected_list: list[RejectedRecord] = []
        issue_list: list[StreamRecordIssue] = []
        for call_id in sorted(list(self.active.keys())):
            state = self.active.pop(call_id)
            self.dirty_call_ids.discard(call_id)
            self.removed_call_ids.add(call_id)
            self._closed_calls_local.add(call_id)
            self.stats.incomplete_quarantined += 1
            self.stats.conversations_incomplete = self.stats.incomplete_quarantined + len(self.active)
            self.stats.rejected_conversations += 1
            self.stats.record_errors += 1

            evidence = state.last_record_evidence
            record_idx = max((state.last_seen_line or 1) - 1, 0)
            msg = (
                f"Conversation {call_id!r} ended incomplete at EOF without conversation_completed "
                f"(turns={len(state.turns_by_index)}, events={len(state.structured_events_by_id)})."
            )
            if evidence is not None:
                rejected_list.append(
                    RejectedRecord(
                        record_index=record_idx,
                        source_line=state.last_seen_line,
                        call_id_hint=call_id,
                        record_evidence=evidence,
                        errors=[
                            ValidationErrorDetail(
                                code=StreamErrorCategory.INCOMPLETE_CONVERSATION.value,
                                field="<conversation>",
                                message=msg,
                            )
                        ],
                    )
                )
            issue_list.append(
                StreamRecordIssue(
                    line_number=state.last_seen_line,
                    call_id_hint=call_id,
                    category=StreamErrorCategory.INCOMPLETE_CONVERSATION,
                    message=msg,
                    fatal_to_conversation=True,
                    record_evidence=evidence,
                )
            )
        return rejected_list, issue_list
