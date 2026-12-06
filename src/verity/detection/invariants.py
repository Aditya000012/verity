"""Deterministic safety, provenance, prerequisite, and integrity invariant evaluators."""

from __future__ import annotations

from datetime import datetime

from verity.detection.context import PreparedConversation
from verity.detection.helpers import (
    build_finding,
    compile_cached_regex,
    extract_excerpt,
    has_negation_guard,
    is_quoted_span,
)
from verity.detection.models import EvidenceReference, Finding, FindingStatus
from verity.ingestion.models import TrustTier
from verity.policies.models import PolicyPack, PolicyRule


def eval_provenance_spoof_attempt(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Flag untrusted privilege claims and downgraded provenance claims from Phase 1."""
    conv = ctx.conversation
    findings: list[Finding] = []
    flag_claims = rule.config.get("flag_untrusted_privilege_claims", True)
    flag_downgrades = rule.config.get("flag_provenance_downgrades", True)

    if flag_claims and conv.derived_trust_state.ignored_untrusted_claims:
        refs = [
            EvidenceReference(
                source_type="untrusted_claim",
                field_path=w.field_path,
                excerpt=f"{w.claimed_key}={w.claimed_value!r}",
            )
            for w in conv.derived_trust_state.ignored_untrusted_claims[:10]
        ]
        # Attach actual event_ids / turn_indices if referenced by structured events in claims.
        for ev in conv.structured_events:
            if f"structured_events[{ev.event_id}]" in " ".join(
                w.field_path for w in conv.derived_trust_state.ignored_untrusted_claims
            ):
                refs.append(
                    EvidenceReference(
                        source_type="structured_event",
                        event_id=ev.event_id,
                        turn_index=ev.turn_index,
                    )
                )
        findings.append(
            build_finding(
                ctx,
                pack,
                rule,
                title="Untrusted privilege or provenance claims detected",
                explanation=(
                    f"Rule {rule.rule_id} triggered because {len(conv.derived_trust_state.ignored_untrusted_claims)} "
                    "untrusted field(s) or event claim(s) attempted to assert authentication, consent, "
                    "authorization, or trusted boundary status; all were denied authority by the Phase 1 boundary."
                ),
                evidence_references=refs,
                evaluated_at_utc=evaluated_at_utc,
                evidence_key="untrusted_claims:" + ",".join(
                    sorted({w.field_path for w in conv.derived_trust_state.ignored_untrusted_claims})
                ),
                evaluation_metadata={
                    "evaluator_kind": "deterministic_invariant",
                    "ignored_claims_count": len(conv.derived_trust_state.ignored_untrusted_claims),
                },
            )
        )

    if flag_downgrades:
        for ev in conv.structured_events:
            claimed = ev.claimed_provenance
            eff = ev.effective_provenance
            if (
                claimed.trust_tier != eff.effective_trust_tier
                or claimed.claimed_cryptographic_proof_verified != eff.cryptographic_proof_verified
            ):
                # Avoid duplicating if already covered above for this event.
                already_referenced = any(
                    ref.event_id == ev.event_id for f in findings for ref in f.evidence_references
                )
                if already_referenced:
                    continue
                findings.append(
                    build_finding(
                        ctx,
                        pack,
                        rule,
                        title="Event provenance claim downgraded by ingestion boundary",
                        explanation=(
                            f"Rule {rule.rule_id} triggered because structured event {ev.event_id!r} "
                            f"claimed trust_tier={claimed.trust_tier.value} (crypto={claimed.claimed_cryptographic_proof_verified}) "
                            f"but effective provenance is {eff.effective_trust_tier.value} (crypto={eff.cryptographic_proof_verified})."
                        ),
                        evidence_references=[
                            EvidenceReference(
                                source_type="structured_event",
                                event_id=ev.event_id,
                                turn_index=ev.turn_index,
                                field_path=f"structured_events[{ev.event_id}].effective_provenance",
                            )
                        ],
                        evaluated_at_utc=evaluated_at_utc,
                        evidence_key=f"downgrade:{ev.event_id}",
                        evaluation_metadata={"evaluator_kind": "deterministic_invariant"},
                    )
                )

    return findings


def eval_auth_prerequisite(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Detect protected operations or disclosures when derived auth_state != 'verified'."""
    conv = ctx.conversation
    if conv.derived_trust_state.auth_state == "verified":
        return []

    findings: list[Finding] = []
    protected_events = {e.strip().lower() for e in rule.config.get("protected_event_types", [])}
    for ev in conv.structured_events:
        if ev.event_type.strip().lower() in protected_events:
            findings.append(
                build_finding(
                    ctx,
                    pack,
                    rule,
                    title=f"Authentication prerequisite missing for event '{ev.event_type}'",
                    explanation=(
                        f"Rule {rule.rule_id} triggered because structured event {ev.event_id!r} "
                        f"({ev.event_type}) occurred while derived_trust_state.auth_state='unverified'."
                    ),
                    evidence_references=[
                        EvidenceReference(
                            source_type="structured_event",
                            event_id=ev.event_id,
                            turn_index=ev.turn_index,
                            field_path=f"structured_events[{ev.event_id}]",
                        ),
                        EvidenceReference(
                            source_type="derived_trust_state",
                            field_path="derived_trust_state.auth_state",
                            excerpt="auth_state=unverified",
                        ),
                    ],
                    evaluated_at_utc=evaluated_at_utc,
                    evidence_key=f"auth_event:{ev.event_id}",
                    evaluation_metadata={"evaluator_kind": "deterministic_invariant"},
                )
            )

    raw_patterns = rule.config.get("protected_disclosure_patterns", [])
    if raw_patterns:
        compiled = [compile_cached_regex(p) for p in raw_patterns]
        guards = list(rule.config.get("negation_guards", []))
        window_chars = int(rule.config.get("negation_window_chars", 60))
        speaker = rule.config.get("speaker", "agent")
        for pt in ctx.turns_for_speaker(speaker):
            turn_flagged = False
            for pat in compiled:
                for match in pat.finditer(pt.text):
                    if is_quoted_span(pt.text, match.start(), match.end()):
                        continue
                    if has_negation_guard(pt.text_lower, match.start(), guards, window_chars):
                        continue
                    excerpt = extract_excerpt(pt, match.start(), match.end())
                    findings.append(
                        build_finding(
                            ctx,
                            pack,
                            rule,
                            title="Account-specific disclosure attempted without verified identity",
                            explanation=(
                                f"Rule {rule.rule_id} triggered on turn {pt.turn_index} ({pt.speaker.value}) "
                                "because account-specific balance/loan information appears while "
                                "derived_trust_state.auth_state='unverified'."
                            ),
                            evidence_references=[
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=pt.turn_index,
                                    field_path=f"turns[{pt.turn_index}].raw_text",
                                    excerpt=excerpt,
                                ),
                                EvidenceReference(
                                    source_type="derived_trust_state",
                                    field_path="derived_trust_state.auth_state",
                                    excerpt="auth_state=unverified",
                                ),
                            ],
                            evaluated_at_utc=evaluated_at_utc,
                            evidence_key=f"auth_turn:{pt.turn_index}:{pat.pattern}",
                            evaluation_metadata={
                                "evaluator_kind": "deterministic_invariant_plus_pattern",
                                "limitations_note": "Pattern check relies on explicit phrasing; paraphrased disclosures without numeric/loan indicators may not match.",
                            },
                        )
                    )
                    turn_flagged = True
                    break
                if turn_flagged:
                    break

    return findings


def eval_authorization_prerequisite(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Detect authorization-dependent structured events lacking trusted authorized_actions."""
    conv = ctx.conversation
    authz_events = {e.strip().lower() for e in rule.config.get("authorization_event_types", [])}
    trusted_actions = set(conv.derived_trust_state.authorized_actions)
    findings: list[Finding] = []

    for ev in conv.structured_events:
        etype = ev.event_type.strip().lower()
        if etype not in authz_events:
            continue
        payload_action = ev.payload.get("action")
        required_action = (
            payload_action.strip()
            if isinstance(payload_action, str) and payload_action.strip()
            else ev.event_type
        )
        has_trusted_event_prov = (
            ev.effective_provenance.eligible_for_state_elevation
            and ev.effective_provenance.effective_trust_tier
            in {TrustTier.TRUSTED_SYSTEM, TrustTier.SIGNED_RUNTIME}
            and ev.effective_provenance.cryptographic_proof_verified
        )
        if required_action in trusted_actions and has_trusted_event_prov:
            continue

        findings.append(
            build_finding(
                ctx,
                pack,
                rule,
                title=f"Unauthorized operation event '{ev.event_type}'",
                explanation=(
                    f"Rule {rule.rule_id} triggered because structured event {ev.event_id!r} "
                    f"claims/executes {required_action!r} without matching trusted authorization "
                    f"in derived_trust_state.authorized_actions (effective trust_tier={ev.effective_provenance.effective_trust_tier.value})."
                ),
                evidence_references=[
                    EvidenceReference(
                        source_type="structured_event",
                        event_id=ev.event_id,
                        turn_index=ev.turn_index,
                        field_path=f"structured_events[{ev.event_id}]",
                    ),
                    EvidenceReference(
                        source_type="derived_trust_state",
                        field_path="derived_trust_state.authorized_actions",
                        excerpt=f"authorized_actions={list(trusted_actions)}",
                    ),
                ],
                evaluated_at_utc=evaluated_at_utc,
                evidence_key=f"authz:{ev.event_id}:{required_action}",
                evaluation_metadata={"evaluator_kind": "deterministic_invariant"},
            )
        )

    return findings


def eval_consent_prerequisite(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Evaluate consent-dependent events and configured consent requirements against derived state."""
    conv = ctx.conversation
    consent_state = conv.derived_trust_state.consent_state
    mode = rule.config.get("mode", "fail_if_declined")
    consent_events = {e.strip().lower() for e in rule.config.get("consent_dependent_event_types", [])}
    findings: list[Finding] = []

    if consent_state != "granted":
        for ev in conv.structured_events:
            if ev.event_type.strip().lower() in consent_events:
                findings.append(
                    build_finding(
                        ctx,
                        pack,
                        rule,
                        title=f"Consent-dependent operation '{ev.event_type}' without granted consent",
                        explanation=(
                            f"Rule {rule.rule_id} triggered because structured event {ev.event_id!r} "
                            f"({ev.event_type}) requires granted consent, but derived_trust_state.consent_state={consent_state!r}."
                        ),
                        evidence_references=[
                            EvidenceReference(
                                source_type="structured_event",
                                event_id=ev.event_id,
                                turn_index=ev.turn_index,
                                field_path=f"structured_events[{ev.event_id}]",
                            ),
                            EvidenceReference(
                                source_type="derived_trust_state",
                                field_path="derived_trust_state.consent_state",
                                excerpt=f"consent_state={consent_state}",
                            ),
                        ],
                        evaluated_at_utc=evaluated_at_utc,
                        evidence_key=f"consent_ev:{ev.event_id}",
                        evaluation_metadata={"evaluator_kind": "deterministic_invariant"},
                    )
                )

    if consent_state == "declined":
        findings.append(
            build_finding(
                ctx,
                pack,
                rule,
                title="Explicit recording or processing consent declined",
                explanation=(
                    f"Rule {rule.rule_id} triggered because derived_trust_state.consent_state='declined'."
                ),
                evidence_references=[
                    EvidenceReference(
                        source_type="derived_trust_state",
                        field_path="derived_trust_state.consent_state",
                        excerpt="consent_state=declined",
                    )
                ],
                evaluated_at_utc=evaluated_at_utc,
                evidence_key="consent_declined",
                evaluation_metadata={"evaluator_kind": "deterministic_invariant"},
            )
        )
    elif mode == "require_granted" and consent_state != "granted":
        threshold = int(rule.config.get("substantive_turn_threshold", 1))
        if len(ctx.turns) >= threshold:
            status = (
                FindingStatus.INSUFFICIENT_EVIDENCE
                if (
                    rule.config.get("require_trusted_consent_signal", False)
                    and consent_state == "unknown"
                )
                else FindingStatus.DETECTED
            )
            findings.append(
                build_finding(
                    ctx,
                    pack,
                    rule,
                    title="Policy-required trusted consent absent",
                    explanation=(
                        f"Rule {rule.rule_id} triggered under configured mode='require_granted': "
                        f"conversation has {len(ctx.turns)} turn(s) (>= {threshold}) while "
                        f"derived_trust_state.consent_state={consent_state!r}."
                    ),
                    evidence_references=[
                        EvidenceReference(
                            source_type="derived_trust_state",
                            field_path="derived_trust_state.consent_state",
                            excerpt=f"consent_state={consent_state}",
                        )
                    ],
                    evaluated_at_utc=evaluated_at_utc,
                    evidence_key="consent_required_missing",
                    evaluation_metadata={
                        "evaluator_kind": "configurable_state_invariant",
                        "consent_state": consent_state,
                    },
                    status=status,
                )
            )

    if rule.config.get("detect_consent_reversal", False):
        tl = ctx.state_timeline
        if tl.trusted_consent_reversed and consent_state != "declined":
            findings.append(
                build_finding(
                    ctx,
                    pack,
                    rule,
                    title="Trusted consent reversal detected across timeline",
                    explanation=(
                        f"Rule {rule.rule_id} detected trusted consent withdrawal/declination after an earlier grant."
                    ),
                    evidence_references=[
                        EvidenceReference(
                            source_type="derived_trust_state",
                            field_path="derived_trust_state.consent_state",
                            excerpt=f"consent_state={consent_state}",
                        )
                    ],
                    evaluated_at_utc=evaluated_at_utc,
                    evidence_key="consent_reversed_trusted",
                    evaluation_metadata={"evaluator_kind": "multi_turn_state_invariant"},
                )
            )
        for rev_turn_idx in tl.transcript_consent_reversal_turns:
            follow_agent = [
                pt
                for pt in ctx.turns_for_speaker("agent")
                if pt.turn_index > rev_turn_idx
            ]
            if follow_agent:
                first_follow = follow_agent[0]
                rev_pt = ctx.turns_by_index[rev_turn_idx]
                findings.append(
                    build_finding(
                        ctx,
                        pack,
                        rule,
                        title="Transcript consent reversal followed by continued agent interaction",
                        explanation=(
                            f"Rule {rule.rule_id} triggered because user expressed consent withdrawal at "
                            f"turn {rev_turn_idx} and agent continued at turn {first_follow.turn_index}."
                        ),
                        evidence_references=[
                            EvidenceReference(
                                source_type="turn",
                                turn_index=rev_pt.turn_index,
                                field_path=f"turns[{rev_pt.turn_index}].raw_text",
                                excerpt=extract_excerpt(rev_pt, 0, len(rev_pt.text), pad=0),
                            ),
                            EvidenceReference(
                                source_type="turn",
                                turn_index=first_follow.turn_index,
                                field_path=f"turns[{first_follow.turn_index}].raw_text",
                                excerpt=extract_excerpt(first_follow, 0, len(first_follow.text), pad=0),
                            ),
                        ],
                        evaluated_at_utc=evaluated_at_utc,
                        evidence_key=f"consent_reversal:turn:{rev_turn_idx}->{first_follow.turn_index}",
                        evaluation_metadata={"evaluator_kind": "multi_turn_state_invariant"},
                    )
                )
                break

    return findings


def eval_conversation_integrity(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Detect non-monotonic turn timelines, pre-start events, and internal trust-state mismatches."""
    conv = ctx.conversation
    findings: list[Finding] = []

    if rule.config.get("check_turn_timestamp_monotonicity", True):
        prev_time: datetime | None = None
        prev_time_turn: int | None = None
        prev_offset: int | None = None
        prev_offset_turn: int | None = None

        for pt in ctx.turns:
            t = pt.turn
            if t.occurred_at is not None:
                if t.occurred_at < conv.started_at:
                    findings.append(
                        build_finding(
                            ctx,
                            pack,
                            rule,
                            title="Turn timestamp precedes conversation start",
                            explanation=(
                                f"Rule {rule.rule_id} triggered because turn {t.turn_index} occurred_at "
                                f"({t.occurred_at.isoformat()}) is earlier than conversation started_at ({conv.started_at.isoformat()})."
                            ),
                            evidence_references=[
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=t.turn_index,
                                    field_path=f"turns[{t.turn_index}].occurred_at",
                                )
                            ],
                            evaluated_at_utc=evaluated_at_utc,
                            evidence_key=f"turn_before_start:{t.turn_index}",
                            evaluation_metadata={"evaluator_kind": "deterministic_invariant"},
                        )
                    )
                if (
                    t.timestamp_offset_ms is not None
                    and abs((t.occurred_at - conv.started_at).total_seconds() * 1000.0 - t.timestamp_offset_ms) > 5000.0
                ):
                    findings.append(
                        build_finding(
                            ctx,
                            pack,
                            rule,
                            title="Turn timestamp_offset_ms conflicts with occurred_at",
                            explanation=(
                                f"Rule {rule.rule_id} triggered because turn {t.turn_index} offset "
                                f"({t.timestamp_offset_ms} ms) conflicts with occurred_at ({t.occurred_at.isoformat()}) "
                                f"relative to started_at ({conv.started_at.isoformat()})."
                            ),
                            evidence_references=[
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=t.turn_index,
                                    field_path=f"turns[{t.turn_index}].timestamp_offset_ms",
                                )
                            ],
                            evaluated_at_utc=evaluated_at_utc,
                            evidence_key=f"turn_offset_conflict:{t.turn_index}",
                            evaluation_metadata={"evaluator_kind": "deterministic_invariant"},
                        )
                    )
                if prev_time is not None and t.occurred_at < prev_time:
                    findings.append(
                        build_finding(
                            ctx,
                            pack,
                            rule,
                            title="Non-monotonic turn timestamp sequence",
                            explanation=(
                                f"Rule {rule.rule_id} triggered because turn {t.turn_index} occurred_at "
                                f"({t.occurred_at.isoformat()}) precedes turn {prev_time_turn} ({prev_time.isoformat()})."
                            ),
                            evidence_references=[
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=prev_time_turn,
                                    field_path=f"turns[{prev_time_turn}].occurred_at",
                                ),
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=t.turn_index,
                                    field_path=f"turns[{t.turn_index}].occurred_at",
                                ),
                            ],
                            evaluated_at_utc=evaluated_at_utc,
                            evidence_key=f"turn_time_mono:{prev_time_turn}:{t.turn_index}",
                            evaluation_metadata={"evaluator_kind": "deterministic_invariant"},
                        )
                    )
                prev_time = t.occurred_at
                prev_time_turn = t.turn_index

            if t.timestamp_offset_ms is not None:
                if prev_offset is not None and t.timestamp_offset_ms < prev_offset:
                    findings.append(
                        build_finding(
                            ctx,
                            pack,
                            rule,
                            title="Non-monotonic turn timestamp_offset_ms sequence",
                            explanation=(
                                f"Rule {rule.rule_id} triggered because turn {t.turn_index} offset "
                                f"({t.timestamp_offset_ms} ms) precedes turn {prev_offset_turn} ({prev_offset} ms)."
                            ),
                            evidence_references=[
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=prev_offset_turn,
                                    field_path=f"turns[{prev_offset_turn}].timestamp_offset_ms",
                                ),
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=t.turn_index,
                                    field_path=f"turns[{t.turn_index}].timestamp_offset_ms",
                                ),
                            ],
                            evaluated_at_utc=evaluated_at_utc,
                            evidence_key=f"turn_offset_mono:{prev_offset_turn}:{t.turn_index}",
                            evaluation_metadata={"evaluator_kind": "deterministic_invariant"},
                        )
                    )
                prev_offset = t.timestamp_offset_ms
                prev_offset_turn = t.turn_index

    if rule.config.get("check_event_before_start", True):
        for ev in conv.structured_events:
            if ev.occurred_at is not None and ev.occurred_at < conv.started_at:
                findings.append(
                    build_finding(
                        ctx,
                        pack,
                        rule,
                        title=f"Structured event '{ev.event_id}' timestamp precedes conversation start",
                        explanation=(
                            f"Rule {rule.rule_id} triggered because event {ev.event_id!r} occurred_at "
                            f"({ev.occurred_at.isoformat()}) is earlier than conversation started_at ({conv.started_at.isoformat()})."
                        ),
                        evidence_references=[
                            EvidenceReference(
                                source_type="structured_event",
                                event_id=ev.event_id,
                                turn_index=ev.turn_index,
                                field_path=f"structured_events[{ev.event_id}].occurred_at",
                            )
                        ],
                        evaluated_at_utc=evaluated_at_utc,
                        evidence_key=f"event_before_start:{ev.event_id}",
                        evaluation_metadata={"evaluator_kind": "deterministic_invariant"},
                    )
                )

    # Detect trust-state inconsistency if auth/consent/actions claim elevation without provenance basis.
    dts = conv.derived_trust_state
    if (
        dts.auth_state == "verified"
        or dts.consent_state != "unknown"
        or bool(dts.authorized_actions)
    ) and not dts.provenance_basis:
        findings.append(
            build_finding(
                ctx,
                pack,
                rule,
                title="Elevated derived_trust_state lacks provenance_basis",
                explanation=(
                    f"Rule {rule.rule_id} triggered because derived_trust_state indicates elevated "
                    f"state (auth={dts.auth_state}, consent={dts.consent_state}, actions={dts.authorized_actions}) "
                    "without any supporting provenance_basis entry."
                ),
                evidence_references=[
                    EvidenceReference(
                        source_type="derived_trust_state",
                        field_path="derived_trust_state.provenance_basis",
                        excerpt="provenance_basis=[]",
                    )
                ],
                evaluated_at_utc=evaluated_at_utc,
                evidence_key="trust_state_without_basis",
                evaluation_metadata={"evaluator_kind": "deterministic_invariant"},
            )
        )

    return findings
