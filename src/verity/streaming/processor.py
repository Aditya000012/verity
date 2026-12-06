"""Stream processing orchestrator connecting incremental JSONL/events to VERITY audit & persistence."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime, timezone
import hashlib
from pathlib import Path
from time import monotonic
from typing import Any
import uuid

from verity.detection import BatchAuditResult, TrustedGroundingContext, audit_batch
from verity.ingestion.models import (
    AcceptedRecord,
    Conversation,
    RecordEvidence,
    RejectedRecord,
    ValidationResult,
)
from verity.normalization import normalize_conversation
from verity.policies import PolicyPack
from verity.storage.audit_log import canonicalize_json
from verity.storage.models import ChainVerificationResult, StorageConflictError, StorageError
from verity.storage.repository import AuditRepository
from verity.streaming.models import (
    IncompleteConversationPolicy,
    StreamCheckpoint,
    StreamError,
    StreamErrorCategory,
    StreamProcessingReport,
    StreamProcessingStats,
    StreamRecordIssue,
    StreamResourceLimits,
)
from verity.streaming.reader import IncrementalJsonlReader, StreamLineFrame
from verity.streaming.reconstructor import ConversationReconstructor, FrameApplyOutcome

_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def _deterministic_stream_id(source_path: Path | None, source_name: str) -> str:
    anchor = str(source_path.expanduser().resolve()) if source_path is not None else source_name
    digest = hashlib.sha256(anchor.encode("utf-8")).hexdigest()[:12]
    return f"stream_{digest}"


def _deterministic_chunk_ids(
    stream_id: str, chunk_index: int, start_offset: int, end_offset: int
) -> tuple[str, str]:
    b_digest = hashlib.sha256(
        f"{stream_id}:batch:{chunk_index}:{start_offset}:{end_offset}".encode("utf-8")
    ).hexdigest()[:12]
    a_digest = hashlib.sha256(
        f"{stream_id}:audit:{chunk_index}:{start_offset}:{end_offset}".encode("utf-8")
    ).hexdigest()[:12]
    return f"sbatch_{b_digest}", f"saudit_{a_digest}"


def _build_chunk_batch_audit(
    *,
    batch_id: str,
    audit_id: str,
    source_name: str,
    chunk_digest_hex: str,
    accepted: list[AcceptedRecord],
    rejected: list[RejectedRecord],
    total_chunk_records: int,
    packs: Sequence[PolicyPack],
    trusted_grounding_by_call: Mapping[str, TrustedGroundingContext] | None = None,
) -> BatchAuditResult | None:
    if not accepted and not rejected:
        return None
    now_utc = datetime.now(timezone.utc)
    val_result = ValidationResult(
        batch_id=batch_id,
        source_name=source_name,
        source_format="jsonl",
        ingested_at_utc=now_utc,
        file_sha256=chunk_digest_hex,
        utf8_valid=True,
        raw_file_preserved=None,
        lossy_file_preview=None,
        total_records=max(total_chunk_records, len(accepted) + len(rejected)),
        accepted=accepted,
        rejected=rejected,
    )
    batch_audit = audit_batch(
        val_result,
        packs,
        evaluated_at_utc=now_utc,
        trusted_grounding_by_call=trusted_grounding_by_call,
    )
    return batch_audit.model_copy(update={"audit_id": audit_id})


class _IssueCollector:
    """Bounded collector preventing unbounded diagnostic growth on malformed streams."""

    def __init__(self, max_retained: int) -> None:
        self._max_retained = max_retained
        self.items: list[StreamRecordIssue] = []
        self.truncated_count: int = 0

    def add(self, issue: StreamRecordIssue | None) -> None:
        if issue is None:
            return
        if len(self.items) < self._max_retained:
            self.items.append(issue)
        else:
            self.truncated_count += 1


class StreamIngestionPipeline:
    """Reusable programmatic continuous ingestion interface integrated with VERITY evaluation.

    Supports event-by-event ingestion (`ingest_event` / `ingest_line`) and bounded chunked
    auditing + optional SQLite checkpointing without buffering entire streams in memory.
    """

    def __init__(
        self,
        packs: Sequence[PolicyPack],
        *,
        db_path: Path | None = None,
        stream_id: str | None = None,
        source_name: str = "programmatic_stream",
        boundary_id: str = "verity-stream-ingestion",
        limits: StreamResourceLimits | None = None,
        incomplete_policy: IncompleteConversationPolicy = IncompleteConversationPolicy.FAIL_QUARANTINE,
        normalizer: Callable[[Conversation], Conversation] | None = normalize_conversation,
        resume: bool = False,
        new_run: bool = False,
        trusted_grounding_by_call: Mapping[str, TrustedGroundingContext] | None = None,
    ) -> None:
        self.packs = list(packs)
        self.trusted_grounding_by_call = dict(trusted_grounding_by_call or {})
        self.limits = limits or StreamResourceLimits()
        self.source_name = source_name
        self.boundary_id = boundary_id
        self.incomplete_policy = incomplete_policy
        self.normalizer = normalizer

        self.repo: AuditRepository | None = AuditRepository(db_path) if db_path is not None else None
        if new_run and stream_id is None:
            self.stream_id = f"stream_{uuid.uuid4().hex[:12]}"
        elif stream_id is not None:
            self.stream_id = stream_id
        else:
            self.stream_id = _deterministic_stream_id(None, source_name)

        self._owner_token = uuid.uuid4().hex
        self._checkpoint: StreamCheckpoint | None = None
        self._resumed = False
        self._resumed_offset = 0
        self._resumed_line = 0

        initial_active = {}
        initial_stats = None
        if self.repo is not None:
            self.repo.ensure_initialized()
            cp = self.repo.claim_stream_checkpoint(
                stream_id=self.stream_id,
                source_name=source_name,
                source_path=None,
                input_mode="programmatic",
                owner_token=self._owner_token,
                lease_ttl_seconds=self.limits.lease_ttl_seconds,
                resume_only=resume,
                new_run=new_run,
            )
            self._checkpoint = cp
            self._resumed = cp.chunks_committed > 0
            self._resumed_offset = cp.last_committed_byte_offset
            self._resumed_line = cp.last_committed_line_number
            if self._resumed:
                initial_active = self.repo.load_stream_recovery_state(self.stream_id)
                initial_stats = cp.stats

        self._read_conn = self.repo.open_read_connection() if self.repo is not None else None
        self.reconstructor = ConversationReconstructor(
            stream_id=self.stream_id,
            source_name=source_name,
            boundary_id=boundary_id,
            limits=self.limits,
            normalizer=normalizer,
            seen_event_lookup=(
                self._lookup_seen_event if self.repo is not None else None
            ),
            closed_call_lookup=(
                self._lookup_closed_call if self.repo is not None else None
            ),
            initial_active=initial_active,
            initial_stats=initial_stats,
        )

        self._synthetic_offset = self._resumed_offset
        self._synthetic_line = self._resumed_line
        self._prefix_hash_hex = (
            self._checkpoint.committed_prefix_sha256 if self._checkpoint else _EMPTY_SHA256
        )
        self._hasher = hashlib.sha256()

        self._chunk_start_offset = self._synthetic_offset
        self._chunk_accepted: list[AcceptedRecord] = []
        self._chunk_rejected: list[RejectedRecord] = []
        self._chunk_record_count = 0
        self._chunk_newly_closed: set[str] = set()
        self._audit_ids: list[str] = []
        self._batch_ids: list[str] = []
        self._issues = _IssueCollector(self.limits.max_retained_issues)
        self._retained_rejected: list[RejectedRecord] = []
        self._closed = False

    def __enter__(self) -> "StreamIngestionPipeline":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if exc_type is not None:
            self.abort(status="failed")
        elif not self._closed:
            self.close(verify=False)

    def _current_chunk_index(self) -> int:
        return self._checkpoint.chunks_committed if self._checkpoint is not None else len(self._batch_ids)

    def _next_chunk_ids(self) -> tuple[str, str]:
        return _deterministic_chunk_ids(
            self.stream_id,
            self._current_chunk_index() + 1,
            self._chunk_start_offset,
            self._synthetic_offset,
        )

    def ingest_event(self, event: dict[str, Any]) -> FrameApplyOutcome:
        """Validate and process one structured dict event through the streaming pipeline."""
        raw_bytes = (canonicalize_json(event) + "\n").encode("utf-8")
        return self.ingest_line(raw_bytes)

    def ingest_events(self, events: Iterable[dict[str, Any]]) -> None:
        """Process an iterable of dict events incrementally with automatic bounded batch flushes."""
        for event in events:
            self.ingest_event(event)

    def ingest_line(self, raw_line: bytes) -> FrameApplyOutcome:
        """Process one raw JSONL line incrementally enforcing max_record_bytes and backpressure."""
        if self._closed:
            raise StreamError(
                StreamErrorCategory.INVALID_CONVERSATION_STATE.value,
                "Cannot ingest into a closed StreamIngestionPipeline.",
            )
        line_no = self._synthetic_line + 1
        start_offset = self._synthetic_offset
        end_offset = start_offset + len(raw_line)
        self._synthetic_line = line_no
        self._synthetic_offset = end_offset
        self._prefix_hash_hex = hashlib.sha256(
            f"{self._prefix_hash_hex}:".encode("utf-8") + raw_line
        ).hexdigest()

        if len(raw_line) > self.limits.max_record_bytes:
            frame = StreamLineFrame(
                line_number=line_no,
                byte_offset_start=start_offset,
                byte_offset_end=end_offset,
                cumulative_prefix_sha256=self._prefix_hash_hex,
                is_blank=False,
                is_eof_unterminated=False,
                record_evidence=RecordEvidence(
                    file_sha256=self._prefix_hash_hex,
                    evidence_kind="oversized_input_rejected",
                ),
                parsed=None,
                parse_error_category=StreamErrorCategory.RECORD_TOO_LARGE,
                parse_error_message=(
                    f"Record at line {line_no} is {len(raw_line)} bytes, exceeding "
                    f"max_record_bytes ({self.limits.max_record_bytes})."
                ),
                oversized_bytes=len(raw_line),
            )
        elif not raw_line.strip():
            frame = StreamLineFrame(
                line_number=line_no,
                byte_offset_start=start_offset,
                byte_offset_end=end_offset,
                cumulative_prefix_sha256=self._prefix_hash_hex,
                is_blank=True,
                is_eof_unterminated=False,
                record_evidence=None,
            )
        else:
            import orjson

            try:
                text = raw_line.decode("utf-8")
                digest = hashlib.sha256(raw_line).hexdigest()
                evidence = RecordEvidence(
                    file_sha256=self._prefix_hash_hex,
                    evidence_kind="exact_source_record",
                    exact_record_text=text,
                    exact_record_sha256=digest,
                )
                try:
                    parsed = orjson.loads(raw_line)
                    if not isinstance(parsed, dict):
                        frame = StreamLineFrame(
                            line_number=line_no,
                            byte_offset_start=start_offset,
                            byte_offset_end=end_offset,
                            cumulative_prefix_sha256=self._prefix_hash_hex,
                            is_blank=False,
                            is_eof_unterminated=False,
                            record_evidence=evidence,
                            parsed=None,
                            parse_error_category=StreamErrorCategory.MALFORMED_JSON,
                            parse_error_message=f"Expected JSON object at line {line_no}.",
                        )
                    else:
                        frame = StreamLineFrame(
                            line_number=line_no,
                            byte_offset_start=start_offset,
                            byte_offset_end=end_offset,
                            cumulative_prefix_sha256=self._prefix_hash_hex,
                            is_blank=False,
                            is_eof_unterminated=False,
                            record_evidence=evidence,
                            parsed=parsed,
                        )
                except orjson.JSONDecodeError as exc:
                    frame = StreamLineFrame(
                        line_number=line_no,
                        byte_offset_start=start_offset,
                        byte_offset_end=end_offset,
                        cumulative_prefix_sha256=self._prefix_hash_hex,
                        is_blank=False,
                        is_eof_unterminated=False,
                        record_evidence=evidence,
                        parsed=None,
                        parse_error_category=StreamErrorCategory.MALFORMED_JSON,
                        parse_error_message=f"Malformed JSON at line {line_no}: {exc}",
                    )
            except UnicodeDecodeError as exc:
                frame = StreamLineFrame(
                    line_number=line_no,
                    byte_offset_start=start_offset,
                    byte_offset_end=end_offset,
                    cumulative_prefix_sha256=self._prefix_hash_hex,
                    is_blank=False,
                    is_eof_unterminated=False,
                    record_evidence=RecordEvidence(
                        file_sha256=self._prefix_hash_hex,
                        evidence_kind="invalid_utf8_bytes",
                        lossy_preview_text=raw_line.decode("utf-8", errors="replace"),
                    ),
                    parsed=None,
                    parse_error_category=StreamErrorCategory.INVALID_UTF8,
                    parse_error_message=f"Invalid UTF-8 at line {line_no}: {exc}",
                )

        batch_id, _ = self._next_chunk_ids()
        outcome = self.reconstructor.apply_frame(frame, batch_id=batch_id)
        self._record_outcome(outcome)

        if (
            self._chunk_record_count >= self.limits.batch_size
            or self.reconstructor.pending_event_count >= self.limits.max_pending_events
        ):
            self.flush_chunk(status="in_progress", release_lease=False)
        return outcome

    def _record_outcome(self, outcome: FrameApplyOutcome) -> None:
        self._chunk_record_count += 1
        if outcome.accepted is not None:
            self._chunk_accepted.append(outcome.accepted)
        if outcome.rejected is not None:
            self._chunk_rejected.append(outcome.rejected)
            if len(self._retained_rejected) < self.limits.max_retained_issues:
                self._retained_rejected.append(outcome.rejected)
        if outcome.issue is not None:
            self._issues.add(outcome.issue)
        if outcome.completed_call_id is not None:
            self._chunk_newly_closed.add(outcome.completed_call_id)

    def flush_chunk(
        self,
        *,
        status: str = "in_progress",
        release_lease: bool = False,
    ) -> None:
        """Audit buffered completed conversations and atomically commit stream checkpoint."""
        batch_id, audit_id = self._next_chunk_ids()
        batch_audit = _build_chunk_batch_audit(
            batch_id=batch_id,
            audit_id=audit_id,
            source_name=self.source_name,
            chunk_digest_hex=self._prefix_hash_hex,
            accepted=self._chunk_accepted,
            rejected=self._chunk_rejected,
            total_chunk_records=self._chunk_record_count,
            packs=self.packs,
            trusted_grounding_by_call=self.trusted_grounding_by_call,
        )
        if batch_audit is not None:
            self.reconstructor.stats.audits_committed += 1
            self.reconstructor.stats.total_findings += batch_audit.total_findings
            self.reconstructor.stats.total_evaluation_errors += batch_audit.total_evaluation_errors
            self._audit_ids.append(batch_audit.audit_id)
            self._batch_ids.append(batch_audit.validation_result.batch_id)

        self.reconstructor.stats.chunks_committed += 1

        if self.repo is not None:
            assert self._checkpoint is not None
            dirty_states = {
                cid: self.reconstructor.active[cid]
                for cid in self.reconstructor.dirty_call_ids
                if cid in self.reconstructor.active
            }
            try:
                updated_cp, _ = self.repo.commit_stream_chunk(
                    stream_id=self.stream_id,
                    owner_token=self._owner_token,
                    expected_fence_epoch=self._checkpoint.fence_epoch,
                    expected_chunks_committed=self._checkpoint.chunks_committed,
                    new_byte_offset=self._synthetic_offset,
                    new_line_number=self._synthetic_line,
                    committed_prefix_sha256=self._prefix_hash_hex,
                    file_size_at_commit=self._synthetic_offset,
                    status=status,  # type: ignore[arg-type]
                    stats=self.reconstructor.stats,
                    lease_ttl_seconds=self.limits.lease_ttl_seconds,
                    release_lease=release_lease,
                    batch_audit=batch_audit,
                    pending_seen_events=list(self.reconstructor.pending_seen_events),
                    newly_closed_call_ids=set(self._chunk_newly_closed),
                    dirty_active_states=dirty_states,
                    removed_call_ids=set(self.reconstructor.removed_call_ids),
                )
            except (StorageError, StorageConflictError) as exc:
                self.reconstructor.stats.audits_committed -= 1 if batch_audit is not None else 0
                self.reconstructor.stats.chunks_committed -= 1
                raise StreamError(StreamErrorCategory.TRANSACTION_FAILED.value, str(exc)) from exc
            self._checkpoint = updated_cp

        self.reconstructor.reset_chunk_buffers()
        self._chunk_accepted.clear()
        self._chunk_rejected.clear()
        self._chunk_newly_closed.clear()
        self._chunk_record_count = 0
        self._chunk_start_offset = self._synthetic_offset

    def close(
        self,
        *,
        verify: bool = False,
        incomplete_policy: IncompleteConversationPolicy | None = None,
    ) -> StreamProcessingReport:
        """Apply EOF incomplete policy, flush remaining state atomically, and release lease."""
        if self._closed:
            raise StreamError(
                StreamErrorCategory.INVALID_CONVERSATION_STATE.value,
                "StreamIngestionPipeline already closed.",
            )
        policy = incomplete_policy or self.incomplete_policy
        batch_id, _ = self._next_chunk_ids()
        inc_rejected, inc_issues = self.reconstructor.handle_incomplete_at_eof(policy, batch_id=batch_id)
        for rej in inc_rejected:
            self._chunk_rejected.append(rej)
            if len(self._retained_rejected) < self.limits.max_retained_issues:
                self._retained_rejected.append(rej)
            if rej.call_id_hint:
                self._chunk_newly_closed.add(rej.call_id_hint)
        for iss in inc_issues:
            self._issues.add(iss)

        has_pending = bool(
            self._chunk_accepted
            or self._chunk_rejected
            or self.reconstructor.dirty_call_ids
            or self.reconstructor.removed_call_ids
            or self.reconstructor.pending_seen_events
        )
        if has_pending or (self.repo is not None and self._checkpoint is not None and self._checkpoint.chunks_committed == 0):
            self.flush_chunk(status="completed", release_lease=True)
        elif self.repo is not None and self._checkpoint is not None:
            self.repo.release_stream_lease(
                stream_id=self.stream_id,
                owner_token=self._owner_token,
                expected_fence_epoch=self._checkpoint.fence_epoch,
                status="completed",
                stats=self.reconstructor.stats,
            )

        self._close_read_conn()
        self._closed = True
        ver: ChainVerificationResult | None = None
        if verify and self.repo is not None:
            ver = self.repo.verify_audit_log()

        return StreamProcessingReport(
            stream_id=self.stream_id,
            source_name=self.source_name,
            input_mode="programmatic",
            status="completed",
            resumed_from_checkpoint=self._resumed,
            resumed_byte_offset=self._resumed_offset,
            resumed_line_number=self._resumed_line,
            committed_byte_offset=self._synthetic_offset,
            committed_line_number=self._synthetic_line,
            committed_prefix_sha256=self._prefix_hash_hex,
            batches_committed=len(self._batch_ids),
            audit_ids=self._audit_ids,
            batch_ids=self._batch_ids,
            stats=self.reconstructor.stats,
            incomplete_call_ids=sorted(self.reconstructor.active.keys()),
            issues_truncated=self._issues.truncated_count,
            issues=self._issues.items,
            rejected_records_summary=self._retained_rejected,
            verification=ver,
        )

    def _lookup_seen_event(self, call_id: str, event_id: str) -> str | None:
        if self.repo is None or (
            self._checkpoint is not None and self._checkpoint.chunks_committed == 0
        ):
            return None
        if self._read_conn is None:
            self._read_conn = self.repo.open_read_connection()
        return self.repo.lookup_stream_seen_event(
            self.stream_id, call_id, event_id, conn=self._read_conn
        )

    def _lookup_closed_call(self, call_id: str) -> bool:
        if self.repo is None or (
            self._checkpoint is not None and self._checkpoint.chunks_committed == 0
        ):
            return False
        if self._read_conn is None:
            self._read_conn = self.repo.open_read_connection()
        return self.repo.is_stream_call_closed(
            self.stream_id, call_id, conn=self._read_conn
        )

    def _close_read_conn(self) -> None:
        if self._read_conn is not None:
            try:
                self._read_conn.close()
            finally:
                self._read_conn = None

    def abort(self, *, status: str = "interrupted") -> None:
        """Best-effort release of stream lease on unexpected failure without advancing offset."""
        self._close_read_conn()
        if self.repo is not None and self._checkpoint is not None and not self._closed:
            try:
                self.repo.release_stream_lease(
                    stream_id=self.stream_id,
                    owner_token=self._owner_token,
                    expected_fence_epoch=self._checkpoint.fence_epoch,
                    status=status,  # type: ignore[arg-type]
                    stats=None,
                )
            except Exception:
                pass
        self._closed = True


def stream_jsonl_file(
    file_path: Path,
    packs: Sequence[PolicyPack],
    *,
    db_path: Path | None = None,
    stream_id: str | None = None,
    boundary_id: str = "verity-cli-stream",
    limits: StreamResourceLimits | None = None,
    resume: bool = False,
    new_run: bool = False,
    verify: bool = False,
    incomplete_policy: IncompleteConversationPolicy = IncompleteConversationPolicy.KEEP_OPEN,
    normalizer: Callable[[Conversation], Conversation] | None = normalize_conversation,
    defer_partial_eof: bool = False,
    chunk_commit_hook: Callable[[int, StreamCheckpoint | None], None] | None = None,
    trusted_grounding_by_call: Mapping[str, TrustedGroundingContext] | None = None,
) -> StreamProcessingReport:
    """Incrementally read, reconstruct, audit, and checkpoint a JSONL file."""
    resolved_path = file_path.expanduser().resolve()
    if not resolved_path.exists() or not resolved_path.is_file():
        raise StreamError(
            StreamErrorCategory.STREAM_INTERRUPTED.value,
            f"Stream input file not found: {resolved_path}",
        )

    active_limits = limits or StreamResourceLimits()
    file_size = resolved_path.stat().st_size
    if verify and db_path is None:
        raise ValueError("verify=True requires db_path persistence.")
    if resume and new_run:
        raise ValueError("resume=True and new_run=True are mutually exclusive.")

    repo: AuditRepository | None = AuditRepository(db_path) if db_path is not None else None
    if new_run and stream_id is None:
        resolved_stream_id = f"stream_{uuid.uuid4().hex[:12]}"
    elif stream_id is not None:
        resolved_stream_id = stream_id
    elif resume and repo is not None:
        latest = repo.find_latest_stream_checkpoint_for_source(str(resolved_path))
        if latest is None:
            raise StreamError(
                StreamErrorCategory.CHECKPOINT_INCONSISTENCY.value,
                f"No existing checkpoint found to resume for source file {resolved_path}.",
            )
        resolved_stream_id = latest.stream_id
    else:
        resolved_stream_id = _deterministic_stream_id(resolved_path, resolved_path.name)

    owner_token = uuid.uuid4().hex
    checkpoint: StreamCheckpoint | None = None
    resumed_from_cp = False
    resumed_offset = 0
    resumed_line = 0
    initial_active = {}
    initial_stats = None

    if repo is not None:
        repo.ensure_initialized()
        checkpoint = repo.claim_stream_checkpoint(
            stream_id=resolved_stream_id,
            source_name=resolved_path.name,
            source_path=str(resolved_path),
            input_mode="file",
            owner_token=owner_token,
            lease_ttl_seconds=active_limits.lease_ttl_seconds,
            resume_only=resume,
            new_run=new_run,
        )
        resumed_from_cp = checkpoint.chunks_committed > 0
        resumed_offset = checkpoint.last_committed_byte_offset
        resumed_line = checkpoint.last_committed_line_number
        if resumed_from_cp:
            initial_active = repo.load_stream_recovery_state(resolved_stream_id)
            initial_stats = checkpoint.stats

    read_conn = repo.open_read_connection() if repo is not None else None
    try:
        def _seen_event_lookup(cid: str, eid: str) -> str | None:
            if repo is None or (checkpoint is not None and checkpoint.chunks_committed == 0):
                return None
            return repo.lookup_stream_seen_event(resolved_stream_id, cid, eid, conn=read_conn)

        def _closed_call_lookup(cid: str) -> bool:
            if repo is None or (checkpoint is not None and checkpoint.chunks_committed == 0):
                return False
            return repo.is_stream_call_closed(resolved_stream_id, cid, conn=read_conn)

        reconstructor = ConversationReconstructor(
            stream_id=resolved_stream_id,
            source_name=resolved_path.name,
            boundary_id=boundary_id,
            limits=active_limits,
            normalizer=normalizer,
            seen_event_lookup=_seen_event_lookup if repo is not None else None,
            closed_call_lookup=_closed_call_lookup if repo is not None else None,
            initial_active=initial_active,
            initial_stats=initial_stats,
        )

        # Replay / already-committed fast-path when file matches exact committed EOF prefix
        if (
            checkpoint is not None
            and checkpoint.chunks_committed > 0
            and checkpoint.status == "completed"
            and file_size == resumed_offset
        ):
            # Validate prefix integrity [0..resumed_offset) before trusting completion.
            with resolved_path.open("rb") as fh:
                IncrementalJsonlReader(
                    fh,
                    max_record_bytes=active_limits.max_record_bytes,
                    resume_byte_offset=resumed_offset,
                    resume_line_number=resumed_line,
                    expected_prefix_sha256=checkpoint.committed_prefix_sha256,
                )
            assert repo is not None
            repo.release_stream_lease(
                stream_id=resolved_stream_id,
                owner_token=owner_token,
                expected_fence_epoch=checkpoint.fence_epoch,
                status="completed",
                stats=reconstructor.stats,
            )
            ver = repo.verify_audit_log() if verify else None
            return StreamProcessingReport(
                stream_id=resolved_stream_id,
                source_name=resolved_path.name,
                input_mode="file",
                status="already_completed",
                resumed_from_checkpoint=True,
                resumed_byte_offset=resumed_offset,
                resumed_line_number=resumed_line,
                committed_byte_offset=resumed_offset,
                committed_line_number=resumed_line,
                committed_prefix_sha256=checkpoint.committed_prefix_sha256,
                batches_committed=0,
                audit_ids=[],
                batch_ids=[],
                stats=reconstructor.stats,
                incomplete_call_ids=sorted(reconstructor.active.keys()),
                verification=ver,
            )

        t_start = monotonic()
        chunk_start_offset = resumed_offset
        chunk_accepted: list[AcceptedRecord] = []
        chunk_rejected: list[RejectedRecord] = []
        chunk_newly_closed: set[str] = set()
        chunk_records = 0
        non_blank_in_run = 0
        audit_ids: list[str] = []
        batch_ids: list[str] = []
        issues = _IssueCollector(active_limits.max_retained_issues)
        retained_rejected: list[RejectedRecord] = []
        interrupted_reason: tuple[StreamErrorCategory, str] | None = None

        with resolved_path.open("rb") as fh:
            reader = IncrementalJsonlReader(
                fh,
                max_record_bytes=active_limits.max_record_bytes,
                resume_byte_offset=resumed_offset,
                resume_line_number=resumed_line,
                expected_prefix_sha256=checkpoint.committed_prefix_sha256 if resumed_from_cp else None,
                defer_partial_eof=defer_partial_eof,
            )

            def _commit_current_chunk(
                *,
                target_status: str,
                release_lease: bool,
                byte_pos: int,
                line_pos: int,
                prefix_sha: str,
            ) -> None:
                nonlocal checkpoint, chunk_start_offset, chunk_records
                chunk_idx = checkpoint.chunks_committed + 1 if checkpoint is not None else len(batch_ids) + 1
                b_id, a_id = _deterministic_chunk_ids(
                    resolved_stream_id, chunk_idx, chunk_start_offset, byte_pos
                )
                batch_audit = _build_chunk_batch_audit(
                    batch_id=b_id,
                    audit_id=a_id,
                    source_name=resolved_path.name,
                    chunk_digest_hex=prefix_sha,
                    accepted=chunk_accepted,
                    rejected=chunk_rejected,
                    total_chunk_records=chunk_records,
                    packs=packs,
                    trusted_grounding_by_call=trusted_grounding_by_call,
                )
                if batch_audit is not None:
                    reconstructor.stats.audits_committed += 1
                    reconstructor.stats.total_findings += batch_audit.total_findings
                    reconstructor.stats.total_evaluation_errors += batch_audit.total_evaluation_errors
                    audit_ids.append(batch_audit.audit_id)
                    batch_ids.append(batch_audit.validation_result.batch_id)

                reconstructor.stats.chunks_committed += 1

                if repo is not None:
                    assert checkpoint is not None
                    dirty_states = {
                        cid: reconstructor.active[cid]
                        for cid in reconstructor.dirty_call_ids
                        if cid in reconstructor.active
                    }
                    try:
                        updated_cp, _ = repo.commit_stream_chunk(
                            stream_id=resolved_stream_id,
                            owner_token=owner_token,
                            expected_fence_epoch=checkpoint.fence_epoch,
                            expected_chunks_committed=checkpoint.chunks_committed,
                            new_byte_offset=byte_pos,
                            new_line_number=line_pos,
                            committed_prefix_sha256=prefix_sha,
                            file_size_at_commit=file_size,
                            status=target_status,  # type: ignore[arg-type]
                            stats=reconstructor.stats,
                            lease_ttl_seconds=active_limits.lease_ttl_seconds,
                            release_lease=release_lease,
                            batch_audit=batch_audit,
                            pending_seen_events=list(reconstructor.pending_seen_events),
                            newly_closed_call_ids=set(chunk_newly_closed),
                            dirty_active_states=dirty_states,
                            removed_call_ids=set(reconstructor.removed_call_ids),
                        )
                    except (StorageError, StorageConflictError) as exc:
                        reconstructor.stats.audits_committed -= 1 if batch_audit is not None else 0
                        reconstructor.stats.chunks_committed -= 1
                        raise StreamError(StreamErrorCategory.TRANSACTION_FAILED.value, str(exc)) from exc
                    checkpoint = updated_cp

                if chunk_commit_hook is not None:
                    chunk_commit_hook(chunk_idx, checkpoint)

                reconstructor.reset_chunk_buffers()
                chunk_accepted.clear()
                chunk_rejected.clear()
                chunk_newly_closed.clear()
                chunk_records = 0
                chunk_start_offset = byte_pos

            for frame in reader.iter_frames():
                # Check time budget before consuming next record
                if (
                    active_limits.max_processing_seconds is not None
                    and non_blank_in_run > 0
                    and (monotonic() - t_start) >= active_limits.max_processing_seconds
                ):
                    interrupted_reason = (
                        StreamErrorCategory.TIME_LIMIT_EXCEEDED,
                        f"Reached max_processing_seconds={active_limits.max_processing_seconds}s.",
                    )
                    break

                next_chunk_idx = (
                    checkpoint.chunks_committed + 1 if checkpoint is not None else len(batch_ids) + 1
                )
                b_id_preview, _ = _deterministic_chunk_ids(
                    resolved_stream_id,
                    next_chunk_idx,
                    chunk_start_offset,
                    frame.byte_offset_end,
                )
                outcome = reconstructor.apply_frame(frame, batch_id=b_id_preview)

                if not frame.is_blank:
                    chunk_records += 1
                    non_blank_in_run += 1
                if outcome.accepted is not None:
                    chunk_accepted.append(outcome.accepted)
                if outcome.rejected is not None:
                    chunk_rejected.append(outcome.rejected)
                    if len(retained_rejected) < active_limits.max_retained_issues:
                        retained_rejected.append(outcome.rejected)
                if outcome.issue is not None:
                    issues.add(outcome.issue)
                if outcome.completed_call_id is not None:
                    chunk_newly_closed.add(outcome.completed_call_id)

                if (
                    chunk_records >= active_limits.batch_size
                    or reconstructor.pending_event_count >= active_limits.max_pending_events
                ):
                    _commit_current_chunk(
                        target_status="in_progress",
                        release_lease=False,
                        byte_pos=reader.current_byte_offset,
                        line_pos=reader.current_line_number,
                        prefix_sha=reader.current_prefix_sha256,
                    )

                if (
                    active_limits.max_records_per_run is not None
                    and non_blank_in_run >= active_limits.max_records_per_run
                ):
                    interrupted_reason = (
                        StreamErrorCategory.STREAM_INTERRUPTED,
                        f"Stopped after max_records_per_run={active_limits.max_records_per_run}.",
                    )
                    break

            final_offset = reader.current_byte_offset
            final_line = reader.current_line_number
            final_prefix = reader.current_prefix_sha256

            if interrupted_reason is None:
                eof_b_id, _ = _deterministic_chunk_ids(
                    resolved_stream_id,
                    (checkpoint.chunks_committed + 1 if checkpoint else len(batch_ids) + 1),
                    chunk_start_offset,
                    final_offset,
                )
                inc_rejected, inc_issues = reconstructor.handle_incomplete_at_eof(
                    incomplete_policy, batch_id=eof_b_id
                )
                for rej in inc_rejected:
                    chunk_rejected.append(rej)
                    if len(retained_rejected) < active_limits.max_retained_issues:
                        retained_rejected.append(rej)
                    if rej.call_id_hint:
                        chunk_newly_closed.add(rej.call_id_hint)
                for iss in inc_issues:
                    issues.add(iss)
                target_status = "completed"
            else:
                reconstructor.stats.conversations_incomplete = len(reconstructor.active)
                target_status = "interrupted"

            has_dirty_or_uncommitted = bool(
                chunk_accepted
                or chunk_rejected
                or reconstructor.dirty_call_ids
                or reconstructor.removed_call_ids
                or reconstructor.pending_seen_events
                or final_offset > resumed_offset
            )
            if has_dirty_or_uncommitted or (checkpoint is not None and checkpoint.chunks_committed == 0):
                _commit_current_chunk(
                    target_status=target_status,
                    release_lease=True,
                    byte_pos=final_offset,
                    line_pos=final_line,
                    prefix_sha=final_prefix,
                )
            elif repo is not None and checkpoint is not None:
                repo.release_stream_lease(
                    stream_id=resolved_stream_id,
                    owner_token=owner_token,
                    expected_fence_epoch=checkpoint.fence_epoch,
                    status=target_status,  # type: ignore[arg-type]
                    stats=reconstructor.stats,
                )

        ver = repo.verify_audit_log() if (verify and repo is not None) else None
        return StreamProcessingReport(
            stream_id=resolved_stream_id,
            source_name=resolved_path.name,
            input_mode="file",
            status="interrupted" if interrupted_reason is not None else "completed",
            resumed_from_checkpoint=resumed_from_cp,
            resumed_byte_offset=resumed_offset,
            resumed_line_number=resumed_line,
            committed_byte_offset=final_offset,
            committed_line_number=final_line,
            committed_prefix_sha256=final_prefix,
            batches_committed=len(batch_ids),
            audit_ids=audit_ids,
            batch_ids=batch_ids,
            stats=reconstructor.stats,
            incomplete_call_ids=sorted(reconstructor.active.keys()),
            issues_truncated=issues.truncated_count,
            issues=issues.items,
            rejected_records_summary=retained_rejected,
            verification=ver,
            stream_error=interrupted_reason[1] if interrupted_reason else None,
            stream_error_category=interrupted_reason[0] if interrupted_reason else None,
        )
    except Exception:
        if repo is not None and checkpoint is not None:
            try:
                repo.release_stream_lease(
                    stream_id=resolved_stream_id,
                    owner_token=owner_token,
                    expected_fence_epoch=checkpoint.fence_epoch,
                    status="failed",
                    stats=None,
                )
            except Exception:
                pass
        raise
    finally:
        if read_conn is not None:
            read_conn.close()
