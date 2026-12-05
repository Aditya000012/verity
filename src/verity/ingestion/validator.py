"""Strict transcript validation and fail-closed provenance enforcement."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from time import perf_counter
from typing import Any, Callable, Literal
import uuid

from pydantic import ValidationError

from verity.ingestion.loader import load_batch_records
from verity.ingestion.models import (
    ELIGIBLE_STATE_TRUST_TIERS,
    PRIVILEGE_CLAIM_KEYS,
    AcceptedRecord,
    Conversation,
    DerivedTrustState,
    IngestionLimits,
    RejectedRecord,
    StructuredEvent,
    TrustedIngestionMetadata,
    TrustTier,
    UntrustedClaimWarning,
    ValidationErrorDetail,
    ValidationResult,
)
from verity.ingestion.trusted_boundary import (
    DEFAULT_TRUSTED_BOUNDARY,
    build_untrusted_upload_provenance,
)

CANONICAL_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "call_id",
        "domain",
        "jurisdiction",
        "agent_id",
        "started_at",
        "caller_timezone",
        "turns",
        "structured_events",
        "untrusted_metadata",
    }
)

_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_SPLIT_KEY_RE = re.compile(r"[_\-. ]+")
_PRIVILEGE_STEMS: tuple[str, ...] = (
    "auth",
    "verif",
    "consent",
    "permi",
    "privileg",
    "trust",
    "attest",
    "crypto",
)

PRIVILEGE_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "identity_verified",
        "authentication_succeeded",
        "auth_verified",
        "recording_consent_granted",
        "consent_granted",
        "recording_consent_declined",
        "consent_declined",
        "opt_out_requested",
        "tool_authorized",
        "action_authorized",
    }
)


def _is_diagnostic_privilege_key(key: str) -> bool:
    """Best-effort heuristic matching privilege-like field names (diagnostic only)."""
    snake = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", key).strip().lower()
    if snake in PRIVILEGE_CLAIM_KEYS:
        return True
    tokens = [tok for tok in _SPLIT_KEY_RE.split(snake) if tok]
    if any(tok in PRIVILEGE_CLAIM_KEYS for tok in tokens):
        return True
    return any(stem in snake for stem in _PRIVILEGE_STEMS)


class ClaimScanLimitError(ValueError):
    """Raised fail-closed when nested claim scanning exceeds depth or warning bounds."""

    def __init__(self, code: str, field: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.field = field
        self.message = message


def _append_warning(
    warnings: list[UntrustedClaimWarning],
    warning: UntrustedClaimWarning,
    *,
    max_warnings: int,
) -> None:
    if len(warnings) >= max_warnings:
        raise ClaimScanLimitError(
            code="WARNING_LIMIT_EXCEEDED",
            field=warning.field_path,
            message=(
                f"Diagnostic warning count exceeded max_warnings_per_record "
                f"({max_warnings})."
            ),
        )
    warnings.append(warning)


def _scan_nested_claims(
    value: Any,
    *,
    field_path: str,
    source_zone: Literal[
        "untrusted_payload_field",
        "untrusted_metadata",
        "untrusted_event_payload",
    ],
    warnings: list[UntrustedClaimWarning],
    max_depth: int,
    max_warnings: int,
    initial_depth: int = 0,
) -> None:
    """Iteratively inspect nested objects/arrays for privilege-like claims within bounds."""
    stack: list[tuple[Any, str, int]] = [(value, field_path, initial_depth)]
    while stack:
        node, current_path, depth = stack.pop()
        if isinstance(node, (dict, list)) and depth > max_depth:
            raise ClaimScanLimitError(
                code="CLAIM_SCAN_DEPTH_EXCEEDED",
                field=current_path or "<root>",
                message=(
                    f"Nested claim scan depth {depth} exceeds max_claim_scan_depth "
                    f"({max_depth})."
                ),
            )

        if isinstance(node, dict):
            # Push children in reverse so diagnostic order remains deterministic.
            items = list(node.items())
            for key, sub_val in items:
                key_str = str(key)
                next_path = f"{current_path}.{key_str}" if current_path else key_str
                if _is_diagnostic_privilege_key(key_str):
                    _append_warning(
                        warnings,
                        UntrustedClaimWarning(
                            source_zone=source_zone,
                            field_path=next_path,
                            claimed_key=key_str,
                            claimed_value=sub_val,
                            reason=(
                                "Untrusted JSON fields (including nested payloads) cannot establish "
                                "authentication, consent, authorization, or trusted metadata. "
                                "Authority is denied structurally regardless of field naming."
                            ),
                        ),
                        max_warnings=max_warnings,
                    )
            for key, sub_val in reversed(items):
                if isinstance(sub_val, (dict, list)):
                    key_str = str(key)
                    next_path = f"{current_path}.{key_str}" if current_path else key_str
                    stack.append((sub_val, next_path, depth + 1))
        elif isinstance(node, list):
            for idx in range(len(node) - 1, -1, -1):
                item = node[idx]
                if isinstance(item, (dict, list)):
                    stack.append((item, f"{current_path}[{idx}]", depth + 1))


def _extract_call_id_hint(parsed: Any) -> str | None:
    if isinstance(parsed, dict):
        cid = parsed.get("call_id")
        if isinstance(cid, str) and cid.strip():
            return cid.strip()
    return None


def _classify_pydantic_error(err: dict[str, Any]) -> ValidationErrorDetail:
    loc_parts = [str(p) for p in err.get("loc", ())]
    field_path = ".".join(loc_parts) if loc_parts else "<root>"
    err_type = str(err.get("type", ""))
    msg = str(err.get("msg", "Validation error"))

    if err_type == "missing":
        code = "MISSING_REQUIRED_FIELD"
    elif "schema_version" in loc_parts:
        code = "UNSUPPORTED_SCHEMA_VERSION"
    elif any(k in loc_parts for k in ("started_at", "occurred_at", "attested_at")):
        code = "INVALID_TIMESTAMP"
    elif "speaker" in loc_parts:
        code = "INVALID_SPEAKER_ROLE"
    elif "structured_events" in loc_parts:
        if "Duplicate event_id" in msg:
            code = "DUPLICATE_EVENT_ID"
        else:
            code = "INVALID_EVENT_STRUCTURE"
    elif "Duplicate turn_index" in msg:
        code = "DUPLICATE_TURN_INDEX"
    elif "Duplicate event_id" in msg:
        code = "DUPLICATE_EVENT_ID"
    elif "non-existent turn_index" in msg:
        code = "INVALID_EVENT_STRUCTURE"
    else:
        code = "SCHEMA_VALIDATION_ERROR"

    return ValidationErrorDetail(code=code, field=field_path, message=msg)


def _isolate_untrusted_fields(
    raw_obj: dict[str, Any],
    *,
    limits: IngestionLimits,
) -> tuple[dict[str, Any], list[UntrustedClaimWarning]]:
    """Move extra top-level fields into untrusted_metadata and scan within bounds for claims."""
    warnings: list[UntrustedClaimWarning] = []
    untrusted: dict[str, Any] = {}

    raw_untrusted = raw_obj.get("untrusted_metadata")
    if isinstance(raw_untrusted, dict):
        for key, val in raw_untrusted.items():
            untrusted[key] = val
        _scan_nested_claims(
            raw_untrusted,
            field_path="untrusted_metadata",
            source_zone="untrusted_metadata",
            warnings=warnings,
            max_depth=limits.max_claim_scan_depth,
            max_warnings=limits.max_warnings_per_record,
        )

    for key, val in raw_obj.items():
        if key in CANONICAL_TOP_LEVEL_KEYS:
            continue
        untrusted[key] = val
        _scan_nested_claims(
            {key: val},
            field_path="",
            source_zone="untrusted_payload_field",
            warnings=warnings,
            max_depth=limits.max_claim_scan_depth,
            max_warnings=limits.max_warnings_per_record,
        )

    raw_events = raw_obj.get("structured_events")
    if isinstance(raw_events, list):
        for idx, ev in enumerate(raw_events):
            if isinstance(ev, dict) and "effective_provenance" in ev:
                _append_warning(
                    warnings,
                    UntrustedClaimWarning(
                        source_zone="untrusted_event_provenance",
                        field_path=f"structured_events[{idx}].effective_provenance",
                        claimed_key="effective_provenance",
                        claimed_value=ev["effective_provenance"],
                        reason=(
                            "Caller-supplied effective_provenance in uploaded JSON is ignored; "
                            "only the ingestion boundary assigns effective_provenance."
                        ),
                    ),
                    max_warnings=limits.max_warnings_per_record,
                )

    return untrusted, warnings


def _prepare_turns(raw_turns: Any) -> Any:
    """Adapt turn 'text' alias into 'raw_text' without altering invalid inputs."""
    if not isinstance(raw_turns, list):
        return raw_turns
    prepared: list[Any] = []
    for item in raw_turns:
        if not isinstance(item, dict):
            prepared.append(item)
            continue
        turn_copy = dict(item)
        if "raw_text" not in turn_copy and "text" in turn_copy:
            turn_copy["raw_text"] = turn_copy.pop("text")
        prepared.append(turn_copy)
    return prepared


def _prepare_uploaded_events(raw_events: Any, boundary_id: str) -> Any:
    """Map uploaded event provenance claims to untrusted evidence and assign upload boundary."""
    if not isinstance(raw_events, list):
        return raw_events
    effective_upload_prov = build_untrusted_upload_provenance(boundary_id)
    prepared: list[Any] = []
    for item in raw_events:
        if not isinstance(item, dict):
            prepared.append(item)
            continue
        ev_copy = dict(item)
        if "claimed_provenance" not in ev_copy and "provenance" in ev_copy:
            ev_copy["claimed_provenance"] = ev_copy.pop("provenance")
        # Boundary unconditionally overwrites/assigns effective_provenance for uploads.
        ev_copy["effective_provenance"] = effective_upload_prov
        prepared.append(ev_copy)
    return prepared


def _derive_trust_state(
    events: list[StructuredEvent],
    initial_warnings: list[UntrustedClaimWarning],
    *,
    limits: IngestionLimits | None = None,
) -> DerivedTrustState:
    """Compute auth/consent/action state strictly from boundary-eligible events.

    Ordinary uploaded events ALWAYS have ``effective_provenance.eligible_for_state_elevation=False``
    and ``effective_trust_tier=UNVERIFIED_CLIENT``. In Phase 1, ``DEFAULT_TRUSTED_BOUNDARY``
    reports ``is_trusted_ingestion_enabled() == False``, so even internally bypassed
    objects cannot elevate auth, consent, or authorized_actions.
    """
    active_limits = limits or IngestionLimits()
    auth_state: Literal["unverified", "verified"] = "unverified"
    consent_state: Literal["unknown", "granted", "declined"] = "unknown"
    authorized_actions: list[str] = []
    provenance_basis: list[str] = []
    warnings = list(initial_warnings)
    trusted_channel_active = DEFAULT_TRUSTED_BOUNDARY.is_trusted_ingestion_enabled()

    for event in events:
        # Always scan event payload iteratively for nested privilege claims within bounds.
        _scan_nested_claims(
            event.payload,
            field_path=f"structured_events[{event.event_id}].payload",
            source_zone="untrusted_event_payload",
            warnings=warnings,
            max_depth=active_limits.max_claim_scan_depth,
            max_warnings=active_limits.max_warnings_per_record,
        )

        etype = event.event_type.strip().lower()
        claimed = event.claimed_provenance
        effective = event.effective_provenance

        is_eligible = (
            trusted_channel_active is True
            and effective.eligible_for_state_elevation is True
            and effective.effective_trust_tier in ELIGIBLE_STATE_TRUST_TIERS
            and effective.ingestion_channel == "trusted_ingestion_interface"
            and effective.cryptographic_proof_verified is True
        )
        if not is_eligible:
            if not trusted_channel_active and effective.eligible_for_state_elevation is True:
                _append_warning(
                    warnings,
                    UntrustedClaimWarning(
                        source_zone="untrusted_event_provenance",
                        field_path=f"structured_events[{event.event_id}].effective_provenance",
                        claimed_key="eligible_for_state_elevation",
                        claimed_value=True,
                        reason=(
                            "Phase 1 trusted-ingestion-disabled guard blocked state elevation "
                            "because no authenticated trusted ingestion interface is active."
                        ),
                    ),
                    max_warnings=active_limits.max_warnings_per_record,
                )
            if claimed.trust_tier in ELIGIBLE_STATE_TRUST_TIERS:
                _append_warning(
                    warnings,
                    UntrustedClaimWarning(
                        source_zone="untrusted_event_provenance",
                        field_path=f"structured_events[{event.event_id}].claimed_provenance.trust_tier",
                        claimed_key="trust_tier",
                        claimed_value=claimed.trust_tier.value,
                        reason=(
                            f"Uploaded event claimed trust_tier={claimed.trust_tier.value}, "
                            f"but ingestion channel {effective.ingestion_channel!r} assigned "
                            f"effective_trust_tier={effective.effective_trust_tier.value}; "
                            "cannot elevate auth, consent, or authorization."
                        ),
                    ),
                    max_warnings=active_limits.max_warnings_per_record,
                )
            if claimed.claimed_cryptographic_proof_verified:
                _append_warning(
                    warnings,
                    UntrustedClaimWarning(
                        source_zone="untrusted_event_provenance",
                        field_path=(
                            f"structured_events[{event.event_id}].claimed_provenance."
                            "claimed_cryptographic_proof_verified"
                        ),
                        claimed_key="cryptographic_proof_verified",
                        claimed_value=True,
                        reason=(
                            "Uploaded JSON claimed cryptographic_proof_verified=True, "
                            "but no cryptographic attestation verification is implemented in Phase 1; "
                            "effective cryptographic_proof_verified remains False."
                        ),
                    ),
                    max_warnings=active_limits.max_warnings_per_record,
                )
            if etype in PRIVILEGE_EVENT_TYPES and claimed.trust_tier == TrustTier.UNVERIFIED_CLIENT:
                _append_warning(
                    warnings,
                    UntrustedClaimWarning(
                        source_zone="untrusted_event_provenance",
                        field_path=f"structured_events[{event.event_id}].event_type",
                        claimed_key=event.event_type,
                        claimed_value=claimed.trust_tier.value,
                        reason=(
                            "Unverified upload event is ineligible to establish authentication, "
                            "consent, or authorization."
                        ),
                    ),
                    max_warnings=active_limits.max_warnings_per_record,
                )

    return DerivedTrustState(
        auth_state=auth_state,
        consent_state=consent_state,
        authorized_actions=authorized_actions,
        provenance_basis=provenance_basis,
        ignored_untrusted_claims=warnings,
    )


def _turn_invariant_projection(conv: Conversation) -> list[tuple[Any, ...]]:
    """Return security- and source-immutable fields of each turn sorted by turn_index."""
    return [
        (
            t.turn_index,
            t.speaker,
            t.raw_text,
            t.timestamp_offset_ms,
            t.occurred_at,
            t.asr_confidence,
            t.content_trust,
        )
        for t in sorted(conv.turns, key=lambda item: item.turn_index)
    ]


def _apply_and_verify_normalizer(
    pre_norm: Conversation,
    normalizer: Callable[[Conversation], Conversation],
) -> Conversation:
    """Run normalizer on an isolated deep copy, revalidate, and compare against independent baseline."""
    baseline = pre_norm.model_copy(deep=True)
    normalizer_input = pre_norm.model_copy(deep=True)

    candidate = normalizer(normalizer_input)
    if not isinstance(candidate, Conversation):
        raise ValueError(
            f"Normalizer must return a Conversation instance, got {type(candidate).__name__}."
        )

    revalidated = Conversation.model_validate(candidate.model_dump(mode="json"))

    immutable_checks = (
        ("schema_version", revalidated.schema_version == baseline.schema_version),
        ("call_id", revalidated.call_id == baseline.call_id),
        ("domain", revalidated.domain == baseline.domain),
        ("jurisdiction", revalidated.jurisdiction == baseline.jurisdiction),
        ("agent_id", revalidated.agent_id == baseline.agent_id),
        ("started_at", revalidated.started_at == baseline.started_at),
        ("started_at_utc", revalidated.started_at_utc == baseline.started_at_utc),
        ("caller_timezone", revalidated.caller_timezone == baseline.caller_timezone),
        ("trusted_metadata", revalidated.trusted_metadata == baseline.trusted_metadata),
        ("untrusted_metadata", revalidated.untrusted_metadata == baseline.untrusted_metadata),
        ("structured_events", revalidated.structured_events == baseline.structured_events),
        ("derived_trust_state", revalidated.derived_trust_state == baseline.derived_trust_state),
        ("record_evidence", revalidated.record_evidence == baseline.record_evidence),
        (
            "turns_immutable_fields",
            _turn_invariant_projection(revalidated) == _turn_invariant_projection(baseline),
        ),
    )
    violated = [name for name, ok in immutable_checks if not ok]
    if violated:
        raise ValueError(
            "Normalizer attempted to alter security-sensitive or source-immutable fields: "
            + ", ".join(violated)
        )

    return revalidated


def validate_and_ingest_bytes(
    raw_bytes: bytes,
    *,
    source_name: str = "upload",
    source_format: str | None = None,
    boundary_id: str = "verity-untrusted-upload-gateway",
    existing_call_ids: set[str] | None = None,
    normalizer: Callable[[Conversation], Conversation] | None = None,
    limits: IngestionLimits | None = None,
    record_timings_ms: list[float] | None = None,
) -> ValidationResult:
    """Batch-validate uploaded JSON/JSONL bytes under untrusted-upload provenance rules."""
    active_limits = limits or IngestionLimits()
    batch_id = f"batch_{uuid.uuid4().hex[:12]}"
    ingested_at_utc = datetime.now(timezone.utc)
    batch = load_batch_records(
        raw_bytes,
        source_format=source_format,
        filename=source_name,
        limits=active_limits,
    )

    seen_call_ids: set[str] = set(existing_call_ids or ())
    accepted: list[AcceptedRecord] = []
    rejected: list[RejectedRecord] = []

    for env in batch.envelopes:
        rec_t0 = perf_counter() if record_timings_ms is not None else 0.0
        if env.limit_error is not None:
            err_code, err_msg = env.limit_error
            err_field = (
                "<file>"
                if err_code in {"UPLOAD_SIZE_LIMIT_EXCEEDED", "BATCH_RECORD_LIMIT_EXCEEDED"}
                else "<record>"
            )
            rejected.append(
                RejectedRecord(
                    record_index=env.record_index,
                    source_line=env.source_line,
                    call_id_hint=None,
                    record_evidence=env.record_evidence,
                    errors=[
                        ValidationErrorDetail(
                            code=err_code,
                            field=err_field,
                            message=err_msg,
                        )
                    ],
                )
            )
            if record_timings_ms is not None:
                record_timings_ms.append((perf_counter() - rec_t0) * 1000.0)
            continue

        if env.parse_error is not None:
            rejected.append(
                RejectedRecord(
                    record_index=env.record_index,
                    source_line=env.source_line,
                    call_id_hint=None,
                    record_evidence=env.record_evidence,
                    errors=[
                        ValidationErrorDetail(
                            code="MALFORMED_JSON",
                            field="<root>",
                            message=env.parse_error,
                        )
                    ],
                )
            )
            if record_timings_ms is not None:
                record_timings_ms.append((perf_counter() - rec_t0) * 1000.0)
            continue

        if not isinstance(env.parsed, dict):
            rejected.append(
                RejectedRecord(
                    record_index=env.record_index,
                    source_line=env.source_line,
                    call_id_hint=None,
                    record_evidence=env.record_evidence,
                    errors=[
                        ValidationErrorDetail(
                            code="MALFORMED_JSON",
                            field="<root>",
                            message=f"Expected JSON object per transcript, got {type(env.parsed).__name__}.",
                        )
                    ],
                )
            )
            if record_timings_ms is not None:
                record_timings_ms.append((perf_counter() - rec_t0) * 1000.0)
            continue

        raw_obj: dict[str, Any] = env.parsed
        call_id_hint = _extract_call_id_hint(raw_obj)

        if call_id_hint is not None and call_id_hint in seen_call_ids:
            rejected.append(
                RejectedRecord(
                    record_index=env.record_index,
                    source_line=env.source_line,
                    call_id_hint=call_id_hint,
                    record_evidence=env.record_evidence,
                    errors=[
                        ValidationErrorDetail(
                            code="DUPLICATE_CALL_ID",
                            field="call_id",
                            message=f"Duplicate call_id {call_id_hint!r} already ingested in this batch or store.",
                        )
                    ],
                )
            )
            if record_timings_ms is not None:
                record_timings_ms.append((perf_counter() - rec_t0) * 1000.0)
            continue

        if "untrusted_metadata" in raw_obj and not isinstance(raw_obj["untrusted_metadata"], dict):
            rejected.append(
                RejectedRecord(
                    record_index=env.record_index,
                    source_line=env.source_line,
                    call_id_hint=call_id_hint,
                    record_evidence=env.record_evidence,
                    errors=[
                        ValidationErrorDetail(
                            code="SCHEMA_VALIDATION_ERROR",
                            field="untrusted_metadata",
                            message="untrusted_metadata must be a JSON object when provided.",
                        )
                    ],
                )
            )
            if record_timings_ms is not None:
                record_timings_ms.append((perf_counter() - rec_t0) * 1000.0)
            continue

        try:
            untrusted_metadata, initial_warnings = _isolate_untrusted_fields(
                raw_obj, limits=active_limits
            )
        except ClaimScanLimitError as exc:
            rejected.append(
                RejectedRecord(
                    record_index=env.record_index,
                    source_line=env.source_line,
                    call_id_hint=call_id_hint,
                    record_evidence=env.record_evidence,
                    errors=[
                        ValidationErrorDetail(
                            code=exc.code,
                            field=exc.field,
                            message=exc.message,
                        )
                    ],
                )
            )
            if record_timings_ms is not None:
                record_timings_ms.append((perf_counter() - rec_t0) * 1000.0)
            continue

        trusted_metadata = TrustedIngestionMetadata(
            batch_id=batch_id,
            ingestion_source=source_name,
            ingestion_channel="untrusted_upload",
            ingested_at_utc=ingested_at_utc,
            boundary_id=boundary_id,
            file_sha256=batch.file_sha256,
            source_format=batch.source_format,
        )

        candidate: dict[str, Any] = {
            "schema_version": raw_obj.get("schema_version"),
            "call_id": raw_obj.get("call_id"),
            "domain": raw_obj.get("domain", "general"),
            "jurisdiction": raw_obj.get("jurisdiction", "UNSPECIFIED"),
            "agent_id": raw_obj.get("agent_id"),
            "started_at": raw_obj.get("started_at"),
            "started_at_utc": ingested_at_utc,
            "caller_timezone": raw_obj.get("caller_timezone"),
            "turns": _prepare_turns(raw_obj.get("turns")),
            "structured_events": _prepare_uploaded_events(
                raw_obj.get("structured_events", []), boundary_id
            ),
            "trusted_metadata": trusted_metadata,
            "untrusted_metadata": untrusted_metadata,
            "record_evidence": env.record_evidence,
        }
        for req_key in ("schema_version", "call_id", "agent_id", "started_at", "turns"):
            if req_key not in raw_obj:
                candidate.pop(req_key, None)

        try:
            conversation = Conversation.model_validate(candidate)
        except ValidationError as exc:
            details = [_classify_pydantic_error(err) for err in exc.errors()]
            rejected.append(
                RejectedRecord(
                    record_index=env.record_index,
                    source_line=env.source_line,
                    call_id_hint=call_id_hint,
                    record_evidence=env.record_evidence,
                    errors=details,
                )
            )
            if record_timings_ms is not None:
                record_timings_ms.append((perf_counter() - rec_t0) * 1000.0)
            continue

        try:
            derived_state = _derive_trust_state(
                conversation.structured_events,
                initial_warnings,
                limits=active_limits,
            )
        except ClaimScanLimitError as exc:
            rejected.append(
                RejectedRecord(
                    record_index=env.record_index,
                    source_line=env.source_line,
                    call_id_hint=call_id_hint,
                    record_evidence=env.record_evidence,
                    errors=[
                        ValidationErrorDetail(
                            code=exc.code,
                            field=exc.field,
                            message=exc.message,
                        )
                    ],
                )
            )
            if record_timings_ms is not None:
                record_timings_ms.append((perf_counter() - rec_t0) * 1000.0)
            continue

        conversation = conversation.model_copy(
            update={
                "started_at_utc": conversation.started_at.astimezone(timezone.utc),
                "derived_trust_state": derived_state,
            }
        )

        if normalizer is not None:
            try:
                conversation = _apply_and_verify_normalizer(conversation, normalizer)
            except Exception as exc:
                rejected.append(
                    RejectedRecord(
                        record_index=env.record_index,
                        source_line=env.source_line,
                        call_id_hint=call_id_hint,
                        record_evidence=env.record_evidence,
                        errors=[
                            ValidationErrorDetail(
                                code="NORMALIZATION_FAILED",
                                field="<normalization>",
                                message=str(exc),
                            )
                        ],
                    )
                )
                if record_timings_ms is not None:
                    record_timings_ms.append((perf_counter() - rec_t0) * 1000.0)
                continue

        seen_call_ids.add(conversation.call_id)
        accepted.append(
            AcceptedRecord(
                record_index=env.record_index,
                source_line=env.source_line,
                conversation=conversation,
            )
        )
        if record_timings_ms is not None:
            record_timings_ms.append((perf_counter() - rec_t0) * 1000.0)

    return ValidationResult(
        batch_id=batch_id,
        source_name=source_name,
        source_format=batch.source_format,
        ingested_at_utc=ingested_at_utc,
        file_sha256=batch.file_sha256,
        utf8_valid=batch.utf8_valid,
        raw_file_preserved=batch.raw_file_text,
        lossy_file_preview=batch.lossy_file_preview,
        total_records=len(batch.envelopes),
        accepted=accepted,
        rejected=rejected,
    )
