"""Continuous background auditing worker backed by SQLite ingress queue and checkpoints."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import threading
from time import monotonic, sleep
from typing import Any
import uuid

import orjson

from verity.detection import TrustedGroundingContext
from verity.ingestion.models import AcceptedRecord, RecordEvidence, RejectedRecord
from verity.normalization import normalize_conversation
from verity.observability import emit_structured_event, get_structured_logger
from verity.policies import PolicyPack
from verity.storage.models import CallTraceStage, CallTraceStep, IngressQueueItem
from verity.storage.repository import AuditRepository
from verity.streaming.models import (
    IncompleteConversationPolicy,
    StreamCheckpoint,
    StreamErrorCategory,
    StreamResourceLimits,
)
from verity.streaming.processor import _build_chunk_batch_audit, _deterministic_chunk_ids
from verity.streaming.reader import StreamLineFrame
from verity.streaming.reconstructor import ConversationReconstructor


@dataclass(frozen=True, slots=True)
class WorkerStepResult:
    """Result of one continuous worker poll/reconstruct/evaluate/commit cycle."""

    claimed_count: int
    processed_count: int
    quarantined_count: int
    calls_completed: int
    findings_emitted: int
    audit_id: str | None
    batch_id: str | None


class ContinuousAuditWorker:
    """Lifecycle-managed continuous auditing service draining SQLite ingress_queue."""

    def __init__(
        self,
        repo: AuditRepository,
        packs: Sequence[PolicyPack],
        *,
        stream_id: str = "continuous_default",
        worker_id: str | None = None,
        boundary_id: str = "verity-continuous-worker",
        limits: StreamResourceLimits | None = None,
        poll_interval_seconds: float = 0.02,
        retry_backoff_seconds: float = 0.25,
        trusted_grounding_by_call: Mapping[str, TrustedGroundingContext] | None = None,
        before_commit_hook: Callable[[list[IngressQueueItem]], None] | None = None,
    ) -> None:
        self.repo = repo
        self.packs = list(packs)
        self.stream_id = stream_id
        self.worker_id = worker_id or f"worker_{uuid.uuid4().hex[:10]}"
        self.boundary_id = boundary_id
        self.limits = limits or StreamResourceLimits()
        self.poll_interval_seconds = poll_interval_seconds
        self.retry_backoff_seconds = retry_backoff_seconds
        self.trusted_grounding_by_call = dict(trusted_grounding_by_call or {})
        self.before_commit_hook = before_commit_hook

        self._owner_token = uuid.uuid4().hex
        self._checkpoint: StreamCheckpoint | None = None
        self._reconstructor: ConversationReconstructor | None = None
        self._read_conn = None
        self._read_conn_thread_id: int | None = None
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._logger = get_structured_logger("verity.worker")
        self._synthetic_offset = 0
        self._synthetic_line = 0
        self._prefix_hash_hex = hashlib.sha256(b"").hexdigest()
        self._started = False

    def _hydrate(self, *, recovering: bool = False) -> None:
        with self._lock:
            self.repo.ensure_initialized()
            if recovering:
                self.repo.upsert_worker_state(
                    worker_id=self.worker_id,
                    stream_id=self.stream_id,
                    status="recovering",
                    owner_token=self._owner_token,
                )
            else:
                self.repo.upsert_worker_state(
                    worker_id=self.worker_id,
                    stream_id=self.stream_id,
                    status="starting",
                    owner_token=self._owner_token,
                )
            cp = self.repo.claim_stream_checkpoint(
                stream_id=self.stream_id,
                source_name=f"ingress_queue:{self.stream_id}",
                source_path=None,
                input_mode="programmatic",
                owner_token=self._owner_token,
                lease_ttl_seconds=self.limits.lease_ttl_seconds,
                resume_only=False,
                new_run=False,
            )
            self._checkpoint = cp
            self._synthetic_offset = cp.last_committed_byte_offset
            self._synthetic_line = cp.last_committed_line_number
            self._prefix_hash_hex = cp.committed_prefix_sha256
            initial_active = (
                self.repo.load_stream_recovery_state(self.stream_id)
                if cp.chunks_committed > 0
                else {}
            )
            initial_stats = cp.stats if cp.chunks_committed > 0 else None
            self._close_read_conn()
            self._reconstructor = ConversationReconstructor(
                stream_id=self.stream_id,
                source_name=f"ingress_queue:{self.stream_id}",
                boundary_id=self.boundary_id,
                limits=self.limits,
                normalizer=normalize_conversation,
                seen_event_lookup=self._lookup_seen,
                closed_call_lookup=self._lookup_closed,
                initial_active=initial_active,
                initial_stats=initial_stats,
            )
            self.repo.upsert_worker_state(
                worker_id=self.worker_id,
                stream_id=self.stream_id,
                status="running",
                owner_token=self._owner_token,
            )
            self._started = True

    def _ensure_thread_read_conn(self):
        tid = threading.get_ident()
        if self._read_conn is not None and self._read_conn_thread_id != tid:
            self._close_read_conn()
        if self._read_conn is None:
            self._read_conn = self.repo.open_read_connection()
            self._read_conn_thread_id = tid
        return self._read_conn

    def _lookup_seen(self, call_id: str, event_id: str) -> str | None:
        if self._checkpoint is not None and self._checkpoint.chunks_committed == 0:
            return None
        conn = self._ensure_thread_read_conn()
        return self.repo.lookup_stream_seen_event(
            self.stream_id, call_id, event_id, conn=conn
        )

    def _lookup_closed(self, call_id: str) -> bool:
        if self._checkpoint is not None and self._checkpoint.chunks_committed == 0:
            return False
        conn = self._ensure_thread_read_conn()
        return self.repo.is_stream_call_closed(
            self.stream_id, call_id, conn=conn
        )

    def _close_read_conn(self) -> None:
        if self._read_conn is not None:
            try:
                if self._read_conn_thread_id == threading.get_ident():
                    self._read_conn.close()
            except Exception:
                pass
            finally:
                self._read_conn = None
                self._read_conn_thread_id = None

    def start(self, *, background: bool = True) -> "ContinuousAuditWorker":
        """Initialize lease/recovery state and optionally spawn background polling thread."""
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop_event.clear()
        if not self._started:
            self._hydrate(recovering=False)
        emit_structured_event(
            self._logger,
            event="worker_started",
            worker_id=self.worker_id,
            stream_id=self.stream_id,
            background=background,
        )
        if background:
            self._thread = threading.Thread(
                target=self._run_loop,
                name=f"verity-worker-{self.worker_id}",
                daemon=True,
            )
            self._thread.start()
        return self

    def recover(self) -> "ContinuousAuditWorker":
        """Reclaim expired leases from an interrupted worker and resume state."""
        self._hydrate(recovering=True)
        emit_structured_event(
            self._logger,
            event="worker_recovered",
            worker_id=self.worker_id,
            stream_id=self.stream_id,
            chunks_committed=self._checkpoint.chunks_committed if self._checkpoint else 0,
        )
        return self

    def notify(self) -> None:
        """Wake polling thread immediately when new events arrive."""
        self._wake_event.set()

    def _run_loop(self) -> None:
        try:
            while not self._stop_event.is_set():
                try:
                    res = self.process_once()
                    if res.claimed_count == 0:
                        self._wake_event.wait(timeout=self.poll_interval_seconds)
                        self._wake_event.clear()
                except Exception as exc:
                    emit_structured_event(
                        self._logger,
                        event="worker_loop_error",
                        worker_id=self.worker_id,
                        error=str(exc),
                    )
                    self._wake_event.wait(timeout=max(self.poll_interval_seconds, 0.1))
                    self._wake_event.clear()
        finally:
            self._close_read_conn()

    def process_once(self, *, max_events: int | None = None) -> WorkerStepResult:
        """Claim one bounded ingress batch, reconstruct, audit, and commit atomically."""
        with self._lock:
            if not self._started or self._checkpoint is None or self._reconstructor is None:
                self._hydrate(recovering=False)
            assert self._checkpoint is not None
            assert self._reconstructor is not None

            limit = max_events or self.limits.batch_size
            items = self.repo.claim_ingress_batch(
                stream_id=self.stream_id,
                owner_token=self._owner_token,
                batch_size=limit,
                lease_ttl_seconds=self.limits.lease_ttl_seconds,
            )
            if not items:
                self.repo.upsert_worker_state(
                    worker_id=self.worker_id,
                    stream_id=self.stream_id,
                    status="running",
                    owner_token=self._owner_token,
                )
                return WorkerStepResult(0, 0, 0, 0, 0, None, None)

            start_offset = self._synthetic_offset
            next_chunk_idx = self._checkpoint.chunks_committed + 1
            batch_id, audit_id = _deterministic_chunk_ids(
                self.stream_id,
                next_chunk_idx,
                start_offset,
                start_offset + sum(len(i.raw_event_json.encode("utf-8")) + 1 for i in items),
            )

            accepted: list[AcceptedRecord] = []
            rejected: list[RejectedRecord] = []
            newly_closed: set[str] = set()
            processed_qids: list[int] = []
            quarantined_qids: list[int] = []
            rejected_by_call: dict[str, RejectedRecord] = {}
            conflict_notes_by_call: list[tuple[str, str, Any]] = []
            call_meta: dict[str, tuple[str, str]] = {}

            try:
                for item in items:
                    call_meta.setdefault(item.call_id, (item.source_channel, item.provenance_tier))
                    raw_line = item.raw_event_json.encode("utf-8") + b"\n"
                    line_no = self._synthetic_line + 1
                    line_start = self._synthetic_offset
                    line_end = line_start + len(raw_line)
                    self._synthetic_line = line_no
                    self._synthetic_offset = line_end
                    self._prefix_hash_hex = hashlib.sha256(
                        f"{self._prefix_hash_hex}:".encode("utf-8") + raw_line
                    ).hexdigest()

                    parsed = orjson.loads(item.raw_event_json)
                    frame = StreamLineFrame(
                        line_number=line_no,
                        byte_offset_start=line_start,
                        byte_offset_end=line_end,
                        cumulative_prefix_sha256=self._prefix_hash_hex,
                        is_blank=False,
                        is_eof_unterminated=False,
                        record_evidence=RecordEvidence(
                            file_sha256=self._prefix_hash_hex,
                            evidence_kind="exact_source_record",
                            exact_record_text=raw_line.decode("utf-8"),
                            exact_record_sha256=hashlib.sha256(raw_line).hexdigest(),
                        ),
                        parsed=parsed,
                    )
                    outcome = self._reconstructor.apply_frame(frame, batch_id=batch_id)
                    if outcome.completed_call_id is not None:
                        newly_closed.add(outcome.completed_call_id)
                    if outcome.accepted is not None:
                        accepted.append(outcome.accepted)
                        processed_qids.append(item.queue_id)
                    elif outcome.rejected is not None or (
                        outcome.issue is not None
                        and (
                            outcome.issue.fatal_to_conversation
                            or outcome.issue.category
                            in {
                                StreamErrorCategory.CONFLICTING_DUPLICATE_EVENT,
                                StreamErrorCategory.INVALID_CONVERSATION_STATE,
                                StreamErrorCategory.SCHEMA_VALIDATION_ERROR,
                                StreamErrorCategory.MALFORMED_JSON,
                                StreamErrorCategory.INVALID_UTF8,
                            }
                        )
                    ):
                        quarantined_qids.append(item.queue_id)
                        if outcome.rejected is not None:
                            rejected.append(outcome.rejected)
                            cid = outcome.rejected.call_id_hint or item.call_id
                            rejected_by_call[cid] = outcome.rejected
                        elif outcome.issue is not None:
                            cid = outcome.issue.call_id_hint or item.call_id
                            conflict_notes_by_call.append((cid, item.event_id, outcome.issue))
                    else:
                        processed_qids.append(item.queue_id)

                if self.before_commit_hook is not None:
                    self.before_commit_hook(items)

                batch_audit = _build_chunk_batch_audit(
                    batch_id=batch_id,
                    audit_id=audit_id,
                    source_name=f"ingress_queue:{self.stream_id}",
                    chunk_digest_hex=self._prefix_hash_hex,
                    accepted=accepted,
                    rejected=rejected,
                    total_chunk_records=len(items),
                    packs=self.packs,
                    trusted_grounding_by_call=self.trusted_grounding_by_call,
                )
                if batch_audit is not None:
                    self._reconstructor.stats.audits_committed += 1
                    self._reconstructor.stats.total_findings += batch_audit.total_findings
                    self._reconstructor.stats.total_evaluation_errors += (
                        batch_audit.total_evaluation_errors
                    )
                self._reconstructor.stats.chunks_committed += 1

                now_dt = datetime.now(timezone.utc)
                trace_updates: list[dict[str, Any]] = []
                evaluated_calls: set[str] = set()
                if batch_audit is not None:
                    for conv_res in batch_audit.conversation_results:
                        evaluated_calls.add(conv_res.call_id)
                        ch, pt = call_meta.get(conv_res.call_id, ("stream", "UNVERIFIED_CLIENT"))
                        app_packs = [
                            f"{p.policy_pack_id}@{p.policy_pack_version}"
                            for p in conv_res.evaluated_packs
                            if p.applicable
                        ]
                        inapp_packs = [
                            f"{p.policy_pack_id}@{p.policy_pack_version}"
                            for p in conv_res.evaluated_packs
                            if not p.applicable
                        ]
                        f_ids = [f.finding_id for f in conv_res.findings]
                        has_err = bool(conv_res.evaluation_errors)
                        term_stage = (
                            CallTraceStage.COMPLETED_WITH_ERRORS
                            if has_err
                            else CallTraceStage.COMPLETED
                        )
                        steps = [
                            CallTraceStep(stage=CallTraceStage.RECONSTRUCTING, at_utc=now_dt),
                            CallTraceStep(
                                stage=CallTraceStage.APPLICABILITY_RESOLVED,
                                at_utc=now_dt,
                                note=f"applicable={len(app_packs)} inapplicable={len(inapp_packs)}",
                            ),
                            CallTraceStep(
                                stage=CallTraceStage.EVALUATING,
                                at_utc=now_dt,
                                note=f"status={conv_res.status}",
                            ),
                            CallTraceStep(
                                stage=CallTraceStage.FINDINGS_GENERATED,
                                at_utc=now_dt,
                                note=f"findings={len(f_ids)}",
                            ),
                            CallTraceStep(
                                stage=CallTraceStage.PERSISTED,
                                at_utc=now_dt,
                                note=f"audit_id={batch_audit.audit_id}",
                            ),
                            CallTraceStep(
                                stage=term_stage,
                                at_utc=now_dt,
                                note=f"outcome={conv_res.status}",
                            ),
                        ]
                        trace_updates.append(
                            {
                                "call_id": conv_res.call_id,
                                "source_channel": ch,
                                "provenance_tier": pt,
                                "steps": steps,
                                "target_stage": term_stage,
                                "terminal_status": conv_res.status,
                                "applicable_packs": app_packs,
                                "inapplicable_packs": inapp_packs,
                                "batch_id": batch_audit.validation_result.batch_id,
                                "audit_id": batch_audit.audit_id,
                                "finding_ids": f_ids,
                                "mark_completed": True,
                            }
                        )

                for cid, rej_rec in rejected_by_call.items():
                    evaluated_calls.add(cid)
                    ch, pt = call_meta.get(cid, ("stream", "UNVERIFIED_CLIENT"))
                    err_codes = ",".join(sorted({e.code for e in rej_rec.errors}))
                    err_msgs = "; ".join(e.message for e in rej_rec.errors)
                    is_call_fail = "CONVERSATION_FAILED" in err_codes or "SIP_RTP_DROP" in err_codes
                    stage = CallTraceStage.FAILED if is_call_fail else CallTraceStage.REJECTED
                    trace_updates.append(
                        {
                            "call_id": cid,
                            "source_channel": ch,
                            "provenance_tier": pt,
                            "steps": [
                                CallTraceStep(stage=CallTraceStage.RECONSTRUCTING, at_utc=now_dt),
                                CallTraceStep(
                                    stage=stage,
                                    at_utc=now_dt,
                                    note=f"{err_codes}: {err_msgs}"[:200],
                                ),
                            ],
                            "target_stage": stage,
                            "terminal_status": stage.value,
                            "batch_id": batch_audit.validation_result.batch_id if batch_audit else None,
                            "audit_id": batch_audit.audit_id if batch_audit else None,
                            "failure_category": err_codes or "REJECTED",
                            "failure_reason": err_msgs,
                            "mark_completed": True,
                        }
                    )

                for cid, ev_id, iss in conflict_notes_by_call:
                    if cid in evaluated_calls:
                        continue
                    ch, pt = call_meta.get(cid, ("stream", "UNVERIFIED_CLIENT"))
                    is_conflict = iss.category == StreamErrorCategory.CONFLICTING_DUPLICATE_EVENT
                    trace_updates.append(
                        {
                            "call_id": cid,
                            "source_channel": ch,
                            "provenance_tier": pt,
                            "steps": [
                                CallTraceStep(
                                    stage=CallTraceStage.PROVENANCE_VALIDATED
                                    if is_conflict
                                    else CallTraceStage.RECONSTRUCTING,
                                    at_utc=now_dt,
                                    event_id=ev_id,
                                    note=f"{iss.category.value}: {iss.message}"[:200],
                                )
                            ],
                            "target_stage": CallTraceStage.RECONSTRUCTING,
                            "conflict_delta": 1 if is_conflict else 0,
                        }
                    )

                for cid, (ch, pt) in call_meta.items():
                    if cid not in evaluated_calls and cid in self._reconstructor.active:
                        trace_updates.append(
                            {
                                "call_id": cid,
                                "source_channel": ch,
                                "provenance_tier": pt,
                                "steps": [
                                    CallTraceStep(
                                        stage=CallTraceStage.RECONSTRUCTING,
                                        at_utc=now_dt,
                                        note="open_in_progress",
                                    )
                                ],
                                "target_stage": CallTraceStage.RECONSTRUCTING,
                            }
                        )

                dirty_states = {
                    cid: self._reconstructor.active[cid]
                    for cid in self._reconstructor.dirty_call_ids
                    if cid in self._reconstructor.active
                }
                updated_cp, _ = self.repo.commit_worker_chunk(
                    stream_id=self.stream_id,
                    owner_token=self._owner_token,
                    expected_fence_epoch=self._checkpoint.fence_epoch,
                    expected_chunks_committed=self._checkpoint.chunks_committed,
                    new_byte_offset=self._synthetic_offset,
                    new_line_number=self._synthetic_line,
                    committed_prefix_sha256=self._prefix_hash_hex,
                    file_size_at_commit=self._synthetic_offset,
                    status="in_progress",
                    stats=self._reconstructor.stats,
                    lease_ttl_seconds=self.limits.lease_ttl_seconds,
                    release_lease=False,
                    batch_audit=batch_audit,
                    pending_seen_events=list(self._reconstructor.pending_seen_events),
                    newly_closed_call_ids=newly_closed,
                    dirty_active_states=dirty_states,
                    removed_call_ids=set(self._reconstructor.removed_call_ids),
                    processed_queue_ids=processed_qids,
                    quarantined_queue_ids=quarantined_qids,
                    trace_updates=trace_updates,
                    worker_id=self.worker_id,
                    worker_status="running",
                    worker_batches_delta=1 if batch_audit is not None else 0,
                    worker_events_delta=len(items),
                    worker_calls_delta=len(accepted),
                )
                self._checkpoint = updated_cp
                self._reconstructor.reset_chunk_buffers()
                return WorkerStepResult(
                    claimed_count=len(items),
                    processed_count=len(processed_qids),
                    quarantined_count=len(quarantined_qids),
                    calls_completed=len(accepted),
                    findings_emitted=batch_audit.total_findings if batch_audit else 0,
                    audit_id=batch_audit.audit_id if batch_audit else None,
                    batch_id=batch_audit.validation_result.batch_id if batch_audit else None,
                )
            except Exception as exc:
                self._reconstructor.reset_chunk_buffers()
                # Re-hydrate clean state from last committed checkpoint after failed cycle.
                self._synthetic_offset = self._checkpoint.last_committed_byte_offset
                self._synthetic_line = self._checkpoint.last_committed_line_number
                self._prefix_hash_hex = self._checkpoint.committed_prefix_sha256
                self.repo.fail_ingress_batch(
                    stream_id=self.stream_id,
                    items=items,
                    error_category=type(exc).__name__,
                    error_message=str(exc),
                    retry_backoff_seconds=self.retry_backoff_seconds,
                    worker_id=self.worker_id,
                )
                # Refresh reconstructor from last committed DB active states so uncommitted turns do not leak.
                saved_active = self.repo.load_stream_recovery_state(self.stream_id)
                self._reconstructor = ConversationReconstructor(
                    stream_id=self.stream_id,
                    source_name=f"ingress_queue:{self.stream_id}",
                    boundary_id=self.boundary_id,
                    limits=self.limits,
                    normalizer=normalize_conversation,
                    seen_event_lookup=self._lookup_seen,
                    closed_call_lookup=self._lookup_closed,
                    initial_active=saved_active,
                    initial_stats=self._checkpoint.stats,
                )
                emit_structured_event(
                    self._logger,
                    event="worker_step_failed_rolled_back",
                    worker_id=self.worker_id,
                    error_type=type(exc).__name__,
                    error=str(exc),
                )
                raise

    def drain(self, *, timeout_seconds: float = 30.0) -> int:
        """Process queued items until backlog reaches zero or timeout expires."""
        deadline = monotonic() + timeout_seconds
        total_processed = 0
        while monotonic() < deadline:
            snap = self.repo.get_operational_metrics(
                worker_id=self.worker_id, verify_integrity=False
            )
            if snap.pending_backlog == 0:
                break
            if self._thread is not None and self._thread.is_alive():
                self.notify()
                sleep(0.01)
            else:
                res = self.process_once()
                total_processed += res.claimed_count
                if res.claimed_count == 0:
                    sleep(0.01)
        return total_processed

    def stop(
        self,
        *,
        graceful: bool = True,
        incomplete_policy: IncompleteConversationPolicy = IncompleteConversationPolicy.KEEP_OPEN,
        timeout_seconds: float = 10.0,
    ) -> None:
        """Stop background loop cleanly, optionally flush incomplete policy, and release lease."""
        if self._started:
            self.repo.upsert_worker_state(
                worker_id=self.worker_id,
                stream_id=self.stream_id,
                status="stopping",
                owner_token=self._owner_token,
            )
        self._stop_event.set()
        self._wake_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout_seconds)
            self._thread = None

        with self._lock:
            if (
                graceful
                and self._reconstructor is not None
                and self._checkpoint is not None
                and self._reconstructor.active
                and incomplete_policy != IncompleteConversationPolicy.KEEP_OPEN
            ):
                b_id, a_id = _deterministic_chunk_ids(
                    self.stream_id,
                    self._checkpoint.chunks_committed + 1,
                    self._synthetic_offset,
                    self._synthetic_offset,
                )
                inc_rej, _ = self._reconstructor.handle_incomplete_at_eof(
                    incomplete_policy, batch_id=b_id
                )
                if inc_rej:
                    batch_audit = _build_chunk_batch_audit(
                        batch_id=b_id,
                        audit_id=a_id,
                        source_name=f"ingress_queue:{self.stream_id}",
                        chunk_digest_hex=self._prefix_hash_hex,
                        accepted=[],
                        rejected=inc_rej,
                        total_chunk_records=len(inc_rej),
                        packs=self.packs,
                    )
                    now_dt = datetime.now(timezone.utc)
                    trace_updates = [
                        {
                            "call_id": r.call_id_hint or f"incomplete_{r.record_index}",
                            "source_channel": "stream",
                            "provenance_tier": "UNVERIFIED_CLIENT",
                            "steps": [
                                CallTraceStep(
                                    stage=CallTraceStage.REJECTED,
                                    at_utc=now_dt,
                                    note=StreamErrorCategory.INCOMPLETE_CONVERSATION.value,
                                )
                            ],
                            "target_stage": CallTraceStage.REJECTED,
                            "terminal_status": "rejected",
                            "batch_id": b_id,
                            "audit_id": a_id,
                            "failure_category": StreamErrorCategory.INCOMPLETE_CONVERSATION.value,
                            "failure_reason": "; ".join(e.message for e in r.errors),
                            "mark_completed": True,
                        }
                        for r in inc_rej
                    ]
                    updated_cp, _ = self.repo.commit_worker_chunk(
                        stream_id=self.stream_id,
                        owner_token=self._owner_token,
                        expected_fence_epoch=self._checkpoint.fence_epoch,
                        expected_chunks_committed=self._checkpoint.chunks_committed,
                        new_byte_offset=self._synthetic_offset,
                        new_line_number=self._synthetic_line,
                        committed_prefix_sha256=self._prefix_hash_hex,
                        file_size_at_commit=self._synthetic_offset,
                        status="interrupted",
                        stats=self._reconstructor.stats,
                        lease_ttl_seconds=self.limits.lease_ttl_seconds,
                        release_lease=True,
                        batch_audit=batch_audit,
                        pending_seen_events=list(self._reconstructor.pending_seen_events),
                        newly_closed_call_ids=set(r.call_id_hint for r in inc_rej if r.call_id_hint),
                        dirty_active_states={},
                        removed_call_ids=set(self._reconstructor.removed_call_ids),
                        processed_queue_ids=[],
                        quarantined_queue_ids=[],
                        trace_updates=trace_updates,
                        worker_id=self.worker_id,
                        worker_status="stopped",
                    )
                    self._checkpoint = updated_cp
            elif self._checkpoint is not None:
                self.repo.release_stream_lease(
                    stream_id=self.stream_id,
                    owner_token=self._owner_token,
                    expected_fence_epoch=self._checkpoint.fence_epoch,
                    status="interrupted",
                    stats=self._reconstructor.stats if self._reconstructor else None,
                )
            if self._started:
                self.repo.upsert_worker_state(
                    worker_id=self.worker_id,
                    stream_id=self.stream_id,
                    status="stopped",
                    owner_token=None,
                )
            self._close_read_conn()
            self._started = False
        emit_structured_event(
            self._logger,
            event="worker_stopped",
            worker_id=self.worker_id,
            stream_id=self.stream_id,
            graceful=graceful,
        )

    def __enter__(self) -> "ContinuousAuditWorker":
        return self.start(background=True)

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop(graceful=(exc_type is None))
