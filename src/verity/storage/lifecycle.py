"""Audited submission lifecycle coordinator with deterministic recovery and idempotent replay."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
from typing import Literal
import uuid

from verity.detection import TrustedGroundingContext, audit_batch
from verity.ingestion import IngestionLimits, validate_and_ingest_bytes
from verity.normalization import normalize_conversation
from verity.policies import PolicyPack
from verity.storage.audit_log import canonicalize_json
from verity.storage.models import (
    AuditLifecycleRecord,
    AuditLifecycleState,
    PersistAuditOutcome,
    StoredAuditRecord,
)
from verity.storage.repository import AuditRepository


def compute_submission_fingerprint(
    raw_bytes: bytes,
    *,
    source_name: str,
    packs: Sequence[PolicyPack],
    source_format: str | None = None,
) -> str:
    """Compute canonical SHA-256 request fingerprint covering input bytes, format, and pack versions."""
    canonical = canonicalize_json(
        {
            "file_sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "source_name": source_name,
            "source_format": source_format,
            "policy_packs": sorted((p.pack_id, p.version) for p in packs),
        }
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class LifecycleExecutionResult:
    """Outcome of executing or replaying an audited batch submission."""

    replayed: bool
    lifecycle: AuditLifecycleRecord
    persistence: PersistAuditOutcome | None
    stored_record: StoredAuditRecord | None


def run_audited_submission(
    raw_bytes: bytes,
    packs: Sequence[PolicyPack],
    *,
    repo: AuditRepository,
    submission_id: str,
    source_name: str = "submission.jsonl",
    source_format: Literal["json", "jsonl"] | None = None,
    boundary_id: str = "verity-lifecycle-gateway",
    limits: IngestionLimits | None = None,
    trusted_grounding_by_call: Mapping[str, TrustedGroundingContext] | None = None,
    lease_ttl_seconds: float = 30.0,
    simulate_crash_at_stage: Literal["validating", "processing", "evaluated"] | None = None,
) -> LifecycleExecutionResult:
    """Execute or deterministically recover an audit submission through all lifecycle states."""
    fingerprint = compute_submission_fingerprint(
        raw_bytes,
        source_name=source_name,
        packs=packs,
        source_format=source_format,
    )
    owner_token = uuid.uuid4().hex
    lc, is_replay = repo.claim_audit_lifecycle(
        submission_id=submission_id,
        request_fingerprint=fingerprint,
        source_name=source_name,
        owner_token=owner_token,
        lease_ttl_seconds=lease_ttl_seconds,
    )
    if is_replay:
        assert lc.audit_id is not None and lc.batch_id is not None
        stored = repo.get_audit_run(lc.audit_id)
        tip_hash = repo.verify_audit_log().tip_hash
        return LifecycleExecutionResult(
            replayed=True,
            lifecycle=lc,
            persistence=PersistAuditOutcome(
                status="already_exists",
                audit_id=lc.audit_id,
                batch_id=lc.batch_id,
                events_appended=0,
                latest_chain_hash=tip_hash,
            ),
            stored_record=stored,
        )

    epoch = lc.fence_epoch
    try:
        lc = repo.transition_audit_lifecycle(
            submission_id,
            AuditLifecycleState.VALIDATING,
            owner_token=owner_token,
            expected_fence_epoch=epoch,
            note="Validating & normalizing input records",
        )
        if simulate_crash_at_stage == "validating":
            raise RuntimeError("Simulated interruption during VALIDATING stage")

        det_batch_id = f"lbatch_{hashlib.sha256(f'{submission_id}:{fingerprint}'.encode('utf-8')).hexdigest()[:12]}"
        det_audit_id = f"laudit_{hashlib.sha256(f'{submission_id}:audit:{fingerprint}'.encode('utf-8')).hexdigest()[:12]}"

        val_res = validate_and_ingest_bytes(
            raw_bytes,
            source_name=source_name,
            source_format=source_format,
            boundary_id=boundary_id,
            normalizer=normalize_conversation,
            limits=limits,
        ).model_copy(update={"batch_id": det_batch_id})

        if val_res.accepted_count == 0 and val_res.rejected_count > 0:
            # All records rejected -> record audit with 0 accepted conversations and complete cleanly or fail?
            # Accepted=0 rejected>0 still produces valid quarantined audit batch per VERITY ingestion contract.
            pass

        lc = repo.transition_audit_lifecycle(
            submission_id,
            AuditLifecycleState.ACCEPTED,
            owner_token=owner_token,
            expected_fence_epoch=epoch,
            note=f"accepted={val_res.accepted_count}, rejected={val_res.rejected_count}",
        )
        lc = repo.transition_audit_lifecycle(
            submission_id,
            AuditLifecycleState.PROCESSING,
            owner_token=owner_token,
            expected_fence_epoch=epoch,
            note="Executing policy and invariant rules",
        )
        if simulate_crash_at_stage == "processing":
            raise RuntimeError("Simulated interruption during PROCESSING stage")

        batch_audit = audit_batch(
            val_res,
            packs,
            trusted_grounding_by_call=trusted_grounding_by_call,
        ).model_copy(update={"audit_id": det_audit_id})

        lc = repo.transition_audit_lifecycle(
            submission_id,
            AuditLifecycleState.EVALUATED,
            owner_token=owner_token,
            expected_fence_epoch=epoch,
            note=f"findings={batch_audit.total_findings}, eval_errors={batch_audit.total_evaluation_errors}",
        )
        if simulate_crash_at_stage == "evaluated":
            raise RuntimeError("Simulated interruption during EVALUATED stage before commit")

        final_lc, persist_outcome = repo.finalize_audit_lifecycle_with_batch(
            submission_id=submission_id,
            owner_token=owner_token,
            expected_fence_epoch=epoch,
            batch_audit=batch_audit,
        )
        stored = repo.get_audit_run(final_lc.audit_id) if final_lc.audit_id else None
        return LifecycleExecutionResult(
            replayed=False,
            lifecycle=final_lc,
            persistence=persist_outcome,
            stored_record=stored,
        )
    except Exception as exc:
        if simulate_crash_at_stage is not None:
            # Leave recoverable state cleanly or mark interrupted/recoverable without committing audit
            try:
                repo.transition_audit_lifecycle(
                    submission_id,
                    AuditLifecycleState.INTERRUPTED,
                    owner_token=owner_token,
                    expected_fence_epoch=epoch,
                    error_category="SIMULATED_CRASH",
                    error_message=str(exc),
                    release_lease=True,
                )
            except Exception:
                pass
        else:
            try:
                repo.transition_audit_lifecycle(
                    submission_id,
                    AuditLifecycleState.FAILED,
                    owner_token=owner_token,
                    expected_fence_epoch=epoch,
                    error_category=type(exc).__name__,
                    error_message=str(exc),
                    release_lease=True,
                )
            except Exception:
                pass
        raise
