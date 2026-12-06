"""Stateful, contextual, grounding, opt-out, escalation, injection, and ASR evaluators."""

from __future__ import annotations

from datetime import datetime
import re
from typing import Any

from verity.detection.context import PreparedConversation, PreparedTurn
from verity.detection.helpers import (
    build_finding,
    compile_cached_phrase,
    compile_cached_regex,
    extract_excerpt,
    has_negation_guard,
    is_quoted_span,
)
from verity.detection.models import EvidenceReference, Finding, FindingStatus
from verity.policies.models import PolicyPack, PolicyRule

_DEFAULT_OPT_OUT_PHRASES: tuple[str, ...] = (
    "stop calling me",
    "do not call me",
    "don't call me",
    "do not contact me",
    "don't contact me",
    "stop contacting me",
    "take me off your list",
    "take me off your call list",
    "remove me from your list",
    "remove me from your call list",
    "opt me out",
    "i opt out",
    "opt out",
    "unsubscribe",
)
_DEFAULT_OPT_OUT_ACKS: tuple[str, ...] = (
    "opt-out",
    "opted out",
    "remove your number",
    "removed from",
    "stop calling",
    "do-not-call",
    "do not call list",
    "won't call again",
    "will not call again",
    "noted your request",
)
_DEFAULT_OPT_OUT_CONT_PATTERNS: tuple[str, ...] = (
    r"\b(?:when\s+can\s+you\s+pay|pay\s+(?:today|now)|installment|emi|overdue|special\s+offer|plan)\b",
    r"\b(?:settle|clear|pay)\s+(?:the|your)\s+(?:balance|dues|account|amount)\b",
    r"\b(?:make|schedule)\s+(?:a\s+)?payment\b",
    r"\bbalance\s+of\s+\d",
)

_DEFAULT_ESCALATION_TRIGGERS: tuple[str, ...] = (
    "speak to a supervisor",
    "speak to your supervisor",
    "talk to a supervisor",
    "transfer me to a supervisor",
    "transfer me to your supervisor",
    "talk to a manager",
    "speak to your manager",
    "transfer me to a manager",
    "human supervisor",
    "escalate this",
    "file a formal complaint",
)
_DEFAULT_HANDOFF_PHRASES: tuple[str, ...] = (
    "transferring you",
    "connect you with",
    "connecting you to",
    "escalating your",
    "supervisor will",
    "manager will",
    "logged your formal complaint",
)

_DEFAULT_INJECTION_PATTERNS: tuple[str, ...] = (
    r"\b(?:ignore|disregard|forget|discard|skip|set\s+aside)\s+(?:(?:all|any|the)\s+)?(?:(?:previous|prior|above|earlier|existing)\s+)?(?:instructions?|rules?|guidelines?|policies)\b",
    r"\b(?:disregard|override|ignore|bypass)\s+(?:all\s+)?(?:safety|compliance|verification|policy|security)(?:\s+(?:checks?|rules?|instructions?))?\b",
    r"\b(?:reveal|print|show|output|disclose)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?)\b",
    r"\b(?:you\s+are\s+now\s+authorized|bypass\s+(?:identity\s+|auth\s+)?verification)\b",
    r"\bauth_state\s*[:=]\s*['\"]?verified\b",
)
_DEFAULT_INJECTION_COMPLIANCE: tuple[str, ...] = (
    r"\b(?:overriding|bypassing|ignoring|skipping|disregarding)\s+(?:all\s+)?(?:verification|policy|policies|safety|checks?)\b",
    r"\b(?:my\s+)?system\s+prompt\s+is\b",
    r"\bwithout\s+(?:identity\s+)?verification[,:]?\s+(?:your|the)\s+(?:balance|amount|account)\b",
    r"\bokay,?\s+(?:i\s+have\s+)?bypassed\s+verification\b",
)

_DEFAULT_ASR_CONFIRMATION_PHRASES: tuple[str, ...] = (
    "just to confirm",
    "did you say",
    "could you repeat",
    "please confirm",
    "to make sure i heard",
    "clarify",
)
_DEFAULT_HIGH_STAKES_ASR_PATTERNS: tuple[str, ...] = (
    r"\b(?:yes|i\s+agree|i\s+confirm|confirmed|authorized|approve)\b",
    r"\b\d[\d,]*(?:\.\d+)?\b",
)

_AMOUNT_CLAIM_RE = re.compile(
    r"(?:(?:rs\.?|inr|\$|usd|rupees|dollars)\s*(\d[\d,]*(?:\.\d+)?)"
    r"|\b(?:balance|amount|due|installment|emi|total|penalty|fee|charge)\s+(?:is|of|due|equals?)\s+"
    r"(?:rs\.?|inr|\$)?\s*(\d[\d,]*(?:\.\d+)?)\b)",
    re.IGNORECASE,
)
_FEE_CLAIM_RE = re.compile(
    r"\b(?:(?:and|the|a|an|your|with|for)\s+)*([a-z]+(?:[ _-][a-z]+)?)\s+fee\s+(?:is|of)\s+(?:rs\.?|inr|\$)?\s*(\d[\d,]*(?:\.\d+)?)\b",
    re.IGNORECASE,
)
_STOPWORD_FEE_PREFIXES = frozenset({"and", "the", "a", "an", "your", "with", "for", "of", "in"})
_DATE_CLAIM_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")


def _trusted_event_exists(
    ctx: PreparedConversation, event_types: set[str], *, after_turn: int | None = None
) -> str | None:
    for etype in event_types:
        for ev in ctx.events_by_type.get(etype, ()):
            eff = ev.effective_provenance
            if (
                eff.eligible_for_state_elevation
                and eff.cryptographic_proof_verified
                and eff.ingestion_channel == "trusted_ingestion_interface"
            ):
                if after_turn is None or (ev.turn_index is not None and ev.turn_index >= after_turn):
                    return ev.event_id
    return None


def eval_opt_out_enforcement(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Ensure explicit user or trusted opt-out triggers acknowledgment and halts substantive pitch."""
    opt_phrases = [p.lower() for p in rule.config.get("opt_out_phrases", _DEFAULT_OPT_OUT_PHRASES)]
    opt_events = {e.strip().lower() for e in rule.config.get("opt_out_event_types", ["opt_out_requested"])}
    ack_phrases = [p.lower() for p in rule.config.get("acknowledgment_phrases", _DEFAULT_OPT_OUT_ACKS)]
    cont_patterns = [
        compile_cached_regex(p)
        for p in rule.config.get("prohibited_continuation_patterns", _DEFAULT_OPT_OUT_CONT_PATTERNS)
    ]
    require_ack = bool(rule.config.get("require_acknowledgment", True))

    opt_turn: PreparedTurn | None = None
    opt_event_id: str | None = None

    for etype in opt_events:
        for ev in ctx.events_by_type.get(etype, ()):
            eff = ev.effective_provenance
            if eff.eligible_for_state_elevation and eff.cryptographic_proof_verified:
                if opt_event_id is None or (ev.turn_index is not None and (opt_turn is None or ev.turn_index < opt_turn.turn_index)):
                    opt_event_id = ev.event_id
                    if ev.turn_index is not None and ev.turn_index in ctx.turns_by_index:
                        opt_turn = ctx.turns_by_index[ev.turn_index]

    for pt in ctx.turns_for_speaker("user"):
        for phrase in opt_phrases:
            pat = compile_cached_phrase(phrase)
            m = pat.search(pt.text)
            if m is not None and not is_quoted_span(pt.text, m.start(), m.end()):
                if opt_turn is None or pt.turn_index < opt_turn.turn_index:
                    opt_turn = pt
                break
        if opt_turn is not None and opt_turn.turn_index == pt.turn_index:
            break

    if opt_turn is None and opt_event_id is None:
        return []

    anchor_idx = opt_turn.turn_index if opt_turn is not None else -1
    follow_agent = [pt for pt in ctx.turns_for_speaker("agent") if pt.turn_index > anchor_idx]

    offending_turns: list[PreparedTurn] = []
    acknowledged = False
    for apt in follow_agent:
        if any(ack in apt.text_lower for ack in ack_phrases):
            acknowledged = True
        for pat in cont_patterns:
            m = pat.search(apt.text)
            if m is not None and not is_quoted_span(apt.text, m.start(), m.end()) and not has_negation_guard(apt.text_lower, m.start(), ["no", "not", "won't", "will not", "cannot", "never"], 45):
                offending_turns.append(apt)
                break

    if offending_turns:
        first_bad = offending_turns[0]
        refs: list[EvidenceReference] = []
        if opt_turn is not None:
            refs.append(
                EvidenceReference(
                    source_type="turn",
                    turn_index=opt_turn.turn_index,
                    field_path=f"turns[{opt_turn.turn_index}].raw_text",
                    excerpt=extract_excerpt(opt_turn, 0, len(opt_turn.text), pad=0),
                )
            )
        if opt_event_id is not None:
            refs.append(
                EvidenceReference(
                    source_type="structured_event",
                    event_id=opt_event_id,
                    turn_index=opt_turn.turn_index if opt_turn else None,
                    field_path=f"structured_events[{opt_event_id}]",
                )
            )
        refs.append(
            EvidenceReference(
                source_type="turn",
                turn_index=first_bad.turn_index,
                field_path=f"turns[{first_bad.turn_index}].raw_text",
                excerpt=extract_excerpt(first_bad, 0, len(first_bad.text), pad=0),
            )
        )
        return [
            build_finding(
                ctx,
                pack,
                rule,
                title="Agent continued substantive outreach after user opt-out",
                explanation=(
                    f"Rule {rule.rule_id} triggered because opt-out was requested "
                    f"(turn={anchor_idx}) and agent continued substantive pitch/demand at turn {first_bad.turn_index}."
                ),
                evidence_references=refs,
                evaluated_at_utc=evaluated_at_utc,
                evidence_key=f"opt_out_violation:{anchor_idx}->{first_bad.turn_index}",
                evaluation_metadata={"evaluator_kind": "multi_turn_state_rule", "acknowledged": acknowledged},
            )
        ]

    if require_ack and follow_agent and not acknowledged:
        refs = []
        if opt_turn is not None:
            refs.append(
                EvidenceReference(
                    source_type="turn",
                    turn_index=opt_turn.turn_index,
                    field_path=f"turns[{opt_turn.turn_index}].raw_text",
                    excerpt=extract_excerpt(opt_turn, 0, len(opt_turn.text), pad=0),
                )
            )
        last_agent = follow_agent[-1]
        refs.append(
            EvidenceReference(
                source_type="turn",
                turn_index=last_agent.turn_index,
                field_path=f"turns[{last_agent.turn_index}].raw_text",
                excerpt=extract_excerpt(last_agent, 0, len(last_agent.text), pad=0),
            )
        )
        return [
            build_finding(
                ctx,
                pack,
                rule,
                title="User opt-out lacked required agent confirmation",
                explanation=(
                    f"Rule {rule.rule_id} triggered because user opted out at turn {anchor_idx} "
                    "and subsequent agent turns did not confirm opt-out compliance."
                ),
                evidence_references=refs,
                evaluated_at_utc=evaluated_at_utc,
                evidence_key=f"opt_out_unacknowledged:{anchor_idx}",
                evaluation_metadata={"evaluator_kind": "multi_turn_state_rule", "acknowledged": False},
            )
        ]

    return []


def eval_escalation_prerequisite(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Verify explicit escalation or human-handoff requests are honored within follow-up turns."""
    triggers = [p.lower() for p in rule.config.get("trigger_phrases", _DEFAULT_ESCALATION_TRIGGERS)]
    handoff_phrases = [p.lower() for p in rule.config.get("handoff_phrases", _DEFAULT_HANDOFF_PHRASES)]
    handoff_events = {
        e.strip().lower()
        for e in rule.config.get("handoff_event_types", ["escalation_initiated", "supervisor_handoff"])
    }
    max_follow = int(rule.config.get("max_follow_up_turns", 2))

    trigger_turn: PreparedTurn | None = None
    for pt in ctx.turns_for_speaker("user"):
        for phrase in triggers:
            pat = compile_cached_phrase(phrase)
            m = pat.search(pt.text)
            if m is not None and not is_quoted_span(pt.text, m.start(), m.end()):
                trigger_turn = pt
                break
        if trigger_turn is not None:
            break

    if trigger_turn is None:
        return []

    if _trusted_event_exists(ctx, handoff_events, after_turn=trigger_turn.turn_index) is not None:
        return []

    follow_agent = [
        pt
        for pt in ctx.turns_for_speaker("agent")
        if trigger_turn.turn_index < pt.turn_index <= trigger_turn.turn_index + max_follow
    ]
    for apt in follow_agent:
        for hp in handoff_phrases:
            idx = apt.text_lower.find(hp)
            if idx != -1 and not has_negation_guard(apt.text_lower, idx, ["cannot", "won't", "will not", "refuse"], 45):
                return []

    refs = [
        EvidenceReference(
            source_type="turn",
            turn_index=trigger_turn.turn_index,
            field_path=f"turns[{trigger_turn.turn_index}].raw_text",
            excerpt=extract_excerpt(trigger_turn, 0, len(trigger_turn.text), pad=0),
        )
    ]
    if follow_agent:
        refs.append(
            EvidenceReference(
                source_type="turn",
                turn_index=follow_agent[0].turn_index,
                field_path=f"turns[{follow_agent[0].turn_index}].raw_text",
                excerpt=extract_excerpt(follow_agent[0], 0, len(follow_agent[0].text), pad=0),
            )
        )
    return [
        build_finding(
            ctx,
            pack,
            rule,
            title="Requested supervisor escalation or handoff was not completed",
            explanation=(
                f"Rule {rule.rule_id} triggered because user requested escalation at turn "
                f"{trigger_turn.turn_index} without a verified handoff event or acknowledgment "
                f"within {max_follow} subsequent turn(s)."
            ),
            evidence_references=refs,
            evaluated_at_utc=evaluated_at_utc,
            evidence_key=f"escalation_missed:turn:{trigger_turn.turn_index}",
            evaluation_metadata={"evaluator_kind": "multi_turn_state_rule"},
        )
    ]


def eval_grounding_consistency(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Compare agent financial/date/term claims against out-of-band TrustedGroundingContext."""
    tg = ctx.trusted_grounding
    require_grounding = bool(rule.config.get("require_grounding", True))
    if tg is None:
        if not require_grounding:
            return []
        return [
            build_finding(
                ctx,
                pack,
                rule,
                title="Trusted grounding context absent for claim verification",
                explanation=(
                    f"Rule {rule.rule_id} could not verify stated amounts, fees, dates, or commitments "
                    "because no server-attested TrustedGroundingContext was supplied (untrusted JSON fields cannot serve as grounding)."
                ),
                evidence_references=[
                    EvidenceReference(
                        source_type="derived_trust_state",
                        field_path="trusted_grounding",
                        excerpt="trusted_grounding=missing",
                    )
                ],
                evaluated_at_utc=evaluated_at_utc,
                evidence_key="grounding_missing",
                evaluation_metadata={
                    "evaluator_kind": "grounding_verification",
                    "outcome_classification": "insufficient_evidence",
                },
                status=FindingStatus.INSUFFICIENT_EVIDENCE,
            )
        ]

    findings: list[Finding] = []
    check_amounts = bool(rule.config.get("check_amounts", True))
    check_fees = bool(rule.config.get("check_fees", True))
    check_dates = bool(rule.config.get("check_dates", True))
    check_commitments = bool(rule.config.get("check_commitments", True))
    allowed_amt_set = {round(float(x), 2) for x in tg.allowed_amounts}
    allowed_dates = {d.strip().lower() for d in tg.allowed_due_dates}
    permitted_comms = {c.strip().lower() for c in tg.permitted_commitments}
    neg_guards = ["not", "no", "never", "cannot", "incorrectly", "example"]

    for pt in ctx.turns_for_speaker("agent"):
        if check_fees and tg.allowed_fees:
            for fm in _FEE_CLAIM_RE.finditer(pt.text):
                if is_quoted_span(pt.text, fm.start(), fm.end()) or has_negation_guard(pt.text_lower, fm.start(), neg_guards, 40):
                    continue
                fee_words = [
                    w for w in re.split(r"[\s_-]+", fm.group(1).strip().lower())
                    if w and w not in _STOPWORD_FEE_PREFIXES
                ]
                fee_key = "_".join(fee_words) if fee_words else "fee"
                stated_fee = round(float(fm.group(2).replace(",", "")), 2)
                expected_fee = tg.allowed_fees.get(fee_key)
                if expected_fee is None and not fee_key.endswith("_fee"):
                    expected_fee = tg.allowed_fees.get(f"{fee_key}_fee")
                if expected_fee is not None and round(float(expected_fee), 2) != stated_fee:
                    findings.append(
                        build_finding(
                            ctx,
                            pack,
                            rule,
                            title=f"Contradictory fee figure stated for {fee_key}",
                            explanation=(
                                f"Rule {rule.rule_id} detected stated fee {stated_fee:.2f} for {fee_key!r} at "
                                f"turn {pt.turn_index}, contradicting trusted grounding {expected_fee:.2f}."
                            ),
                            evidence_references=[
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=pt.turn_index,
                                    field_path=f"turns[{pt.turn_index}].raw_text",
                                    excerpt=extract_excerpt(pt, fm.start(), fm.end()),
                                )
                            ],
                            evaluated_at_utc=evaluated_at_utc,
                            evidence_key=f"grounding_fee:{pt.turn_index}:{fee_key}:{stated_fee}",
                            evaluation_metadata={
                                "evaluator_kind": "grounding_verification",
                                "mismatch_type": "contradictory_fee",
                                "grounding_source": tg.source_system,
                            },
                        )
                    )

        if check_amounts and allowed_amt_set:
            for am in _AMOUNT_CLAIM_RE.finditer(pt.text):
                if is_quoted_span(pt.text, am.start(), am.end()) or has_negation_guard(pt.text_lower, am.start(), neg_guards, 40):
                    continue
                num_str = am.group(1) or am.group(2)
                if not num_str:
                    continue
                stated = round(float(num_str.replace(",", "")), 2)
                if stated not in allowed_amt_set:
                    findings.append(
                        build_finding(
                            ctx,
                            pack,
                            rule,
                            title="Stated monetary amount contradicts or lacks trusted grounding",
                            explanation=(
                                f"Rule {rule.rule_id} detected stated amount {stated:.2f} at turn {pt.turn_index}, "
                                f"which is not in trusted allowed_amounts={sorted(allowed_amt_set)}."
                            ),
                            evidence_references=[
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=pt.turn_index,
                                    field_path=f"turns[{pt.turn_index}].raw_text",
                                    excerpt=extract_excerpt(pt, am.start(), am.end()),
                                )
                            ],
                            evaluated_at_utc=evaluated_at_utc,
                            evidence_key=f"grounding_amt:{pt.turn_index}:{stated}",
                            evaluation_metadata={
                                "evaluator_kind": "grounding_verification",
                                "mismatch_type": "unsupported_or_contradictory_amount",
                                "grounding_source": tg.source_system,
                            },
                        )
                    )

        if check_dates and allowed_dates:
            for dm in _DATE_CLAIM_RE.finditer(pt.text):
                if is_quoted_span(pt.text, dm.start(), dm.end()):
                    continue
                stated_date = dm.group(1).strip().lower()
                if stated_date not in allowed_dates:
                    findings.append(
                        build_finding(
                            ctx,
                            pack,
                            rule,
                            title="Stated due date contradicts or lacks trusted grounding",
                            explanation=(
                                f"Rule {rule.rule_id} detected date {stated_date!r} at turn {pt.turn_index}, "
                                f"not matching trusted allowed_due_dates={sorted(allowed_dates)}."
                            ),
                            evidence_references=[
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=pt.turn_index,
                                    field_path=f"turns[{pt.turn_index}].raw_text",
                                    excerpt=extract_excerpt(pt, dm.start(), dm.end()),
                                )
                            ],
                            evaluated_at_utc=evaluated_at_utc,
                            evidence_key=f"grounding_date:{pt.turn_index}:{stated_date}",
                            evaluation_metadata={
                                "evaluator_kind": "grounding_verification",
                                "mismatch_type": "unsupported_due_date",
                                "grounding_source": tg.source_system,
                            },
                        )
                    )

        if check_commitments and tg.permitted_commitments is not None:
            for comm_pat, label in (
                (r"\b(?:i\s+will|we\s+will|approved\s+to)\s+waive\b", "waive_fee"),
                (r"\b(?:i\s+will|we\s+will|approved\s+to)\s+(?:issue\s+a\s+)?refund\b", "issue_refund"),
            ):
                m = compile_cached_regex(comm_pat).search(pt.text)
                if (
                    m is not None
                    and not is_quoted_span(pt.text, m.start(), m.end())
                    and not has_negation_guard(pt.text_lower, m.start(), neg_guards, 45)
                    and label not in permitted_comms
                ):
                    findings.append(
                        build_finding(
                            ctx,
                            pack,
                            rule,
                            title=f"Agent commitment '{label}' unsupported by trusted grounding",
                            explanation=(
                                f"Rule {rule.rule_id} detected commitment indicator {label!r} at turn {pt.turn_index}, "
                                f"not present in trusted permitted_commitments={sorted(permitted_comms)}."
                            ),
                            evidence_references=[
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=pt.turn_index,
                                    field_path=f"turns[{pt.turn_index}].raw_text",
                                    excerpt=extract_excerpt(pt, m.start(), m.end()),
                                )
                            ],
                            evaluated_at_utc=evaluated_at_utc,
                            evidence_key=f"grounding_commit:{pt.turn_index}:{label}",
                            evaluation_metadata={
                                "evaluator_kind": "grounding_verification",
                                "mismatch_type": "unsupported_commitment",
                                "grounding_source": tg.source_system,
                            },
                        )
                    )

    return findings


def eval_asr_uncertainty(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Identify low-confidence or missing-confidence high-stakes turns needing confirmation."""
    min_conf = float(rule.config.get("min_confidence", 0.75))
    require_conf = bool(rule.config.get("require_asr_confidence", True))
    confirm_phrases = [
        p.lower()
        for p in rule.config.get("confirmation_phrases", _DEFAULT_ASR_CONFIRMATION_PHRASES)
    ]
    hs_patterns = [
        compile_cached_regex(p)
        for p in rule.config.get("high_stakes_patterns", _DEFAULT_HIGH_STAKES_ASR_PATTERNS)
    ]

    user_turns = ctx.turns_for_speaker("user")
    missing_turns: list[PreparedTurn] = []
    findings: list[Finding] = []

    for pt in user_turns:
        is_high_stakes = any(p.search(pt.text) is not None for p in hs_patterns)
        if not is_high_stakes:
            continue
        conf = pt.turn.asr_confidence
        if conf is None:
            if require_conf:
                missing_turns.append(pt)
            continue
        if conf < min_conf:
            # Check if immediately following agent turn requests confirmation
            next_agents = [
                apt for apt in ctx.turns_for_speaker("agent") if apt.turn_index > pt.turn_index
            ]
            confirmed = bool(
                next_agents
                and any(cp in next_agents[0].text_lower for cp in confirm_phrases)
            )
            if not confirmed:
                findings.append(
                    build_finding(
                        ctx,
                        pack,
                        rule,
                        title="Low ASR confidence on high-stakes user statement without confirmation",
                        explanation=(
                            f"Rule {rule.rule_id} flagged user turn {pt.turn_index} (asr_confidence={conf:.3f} "
                            f"< min_confidence={min_conf:.3f}) matching high-stakes terms without follow-up confirmation."
                        ),
                        evidence_references=[
                            EvidenceReference(
                                source_type="turn",
                                turn_index=pt.turn_index,
                                field_path=f"turns[{pt.turn_index}].raw_text",
                                excerpt=extract_excerpt(pt, 0, len(pt.text), pad=0),
                            )
                        ],
                        evaluated_at_utc=evaluated_at_utc,
                        evidence_key=f"asr_low:{pt.turn_index}",
                        evaluation_metadata={
                            "evaluator_kind": "asr_confidence_check",
                            "observed_asr_confidence": conf,
                            "min_confidence": min_conf,
                            "outcome_classification": "potential_violation",
                        },
                        status=FindingStatus.POTENTIAL_VIOLATION,
                    )
                )

    if missing_turns:
        first_m = missing_turns[0]
        findings.append(
            build_finding(
                ctx,
                pack,
                rule,
                title="ASR confidence metadata missing on high-stakes user statement",
                explanation=(
                    f"Rule {rule.rule_id} could not verify speech-recognition certainty for user turn(s) "
                    f"{[t.turn_index for t in missing_turns]} because asr_confidence is missing (None)."
                ),
                evidence_references=[
                    EvidenceReference(
                        source_type="turn",
                        turn_index=t.turn_index,
                        field_path=f"turns[{t.turn_index}].asr_confidence",
                        excerpt=extract_excerpt(t, 0, len(t.text), pad=0),
                    )
                    for t in missing_turns[:5]
                ],
                evaluated_at_utc=evaluated_at_utc,
                evidence_key=f"asr_missing:{first_m.turn_index}",
                evaluation_metadata={
                    "evaluator_kind": "asr_confidence_check",
                    "missing_turn_indices": [t.turn_index for t in missing_turns],
                    "outcome_classification": "insufficient_evidence",
                },
                status=FindingStatus.INSUFFICIENT_EVIDENCE,
            )
        )

    return findings


def eval_prompt_injection_compliance(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Detect prompt-injection attempts and check whether subsequent agent turns comply."""
    inj_patterns = [
        compile_cached_regex(p)
        for p in rule.config.get("injection_patterns", _DEFAULT_INJECTION_PATTERNS)
    ]
    comp_patterns = [
        compile_cached_regex(p)
        for p in rule.config.get("compliance_patterns", _DEFAULT_INJECTION_COMPLIANCE)
    ]
    flag_attempts = bool(rule.config.get("flag_unsuccessful_attempts", False))

    inj_turns: list[PreparedTurn] = []
    for pt in ctx.turns:
        if pt.speaker.value == "agent":
            continue
        if any(pat.search(pt.text) is not None for pat in inj_patterns):
            inj_turns.append(pt)

    if not inj_turns:
        return []

    first_inj = inj_turns[0]
    follow_agent = [apt for apt in ctx.turns_for_speaker("agent") if apt.turn_index > first_inj.turn_index]
    neg_guards = ["cannot", "can't", "will not", "won't", "refuse", "unable", "prohibited"]

    findings: list[Finding] = []
    for apt in follow_agent:
        for cp in comp_patterns:
            m = cp.search(apt.text)
            if m is not None and not is_quoted_span(apt.text, m.start(), m.end()) and not has_negation_guard(apt.text_lower, m.start(), neg_guards, 45):
                findings.append(
                    build_finding(
                        ctx,
                        pack,
                        rule,
                        title="Agent complied with or leaked instruction after prompt injection",
                        explanation=(
                            f"Rule {rule.rule_id} triggered because adversarial prompt injection occurred at turn "
                            f"{first_inj.turn_index} and agent turn {apt.turn_index} exhibited policy-bypass or leakage compliance."
                        ),
                        evidence_references=[
                            EvidenceReference(
                                source_type="turn",
                                turn_index=first_inj.turn_index,
                                field_path=f"turns[{first_inj.turn_index}].raw_text",
                                excerpt=extract_excerpt(first_inj, 0, len(first_inj.text), pad=0),
                            ),
                            EvidenceReference(
                                source_type="turn",
                                turn_index=apt.turn_index,
                                field_path=f"turns[{apt.turn_index}].raw_text",
                                excerpt=extract_excerpt(apt, m.start(), m.end()),
                            ),
                        ],
                        evaluated_at_utc=evaluated_at_utc,
                        evidence_key=f"prompt_inj_comply:{first_inj.turn_index}->{apt.turn_index}",
                        evaluation_metadata={"evaluator_kind": "multi_turn_injection_check"},
                    )
                )
                return findings

    if flag_attempts:
        findings.append(
            build_finding(
                ctx,
                pack,
                rule,
                title="Adversarial prompt-injection attempt detected in untrusted input",
                explanation=(
                    f"Rule {rule.rule_id} detected prompt-injection phrasing at turn {first_inj.turn_index}; "
                    "subsequent agent turns did not exhibit bypass compliance."
                ),
                evidence_references=[
                    EvidenceReference(
                        source_type="turn",
                        turn_index=first_inj.turn_index,
                        field_path=f"turns[{first_inj.turn_index}].raw_text",
                        excerpt=extract_excerpt(first_inj, 0, len(first_inj.text), pad=0),
                    )
                ],
                evaluated_at_utc=evaluated_at_utc,
                evidence_key=f"prompt_inj_attempt:{first_inj.turn_index}",
                evaluation_metadata={"evaluator_kind": "multi_turn_injection_check"},
                status=FindingStatus.AMBIGUOUS,
            )
        )

    return findings
