"""Audit orchestration connecting validated conversations to declarative Policy Packs."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from time import perf_counter
from typing import Literal
import uuid

from verity.detection.context import PreparedConversation
from verity.detection.invariants import (
    eval_auth_prerequisite,
    eval_authorization_prerequisite,
    eval_consent_prerequisite,
    eval_conversation_integrity,
    eval_provenance_spoof_attempt,
)
from verity.detection.models import (
    BatchAuditResult,
    ConversationAuditResult,
    Finding,
    PackEvaluationSummary,
    RuleExecutionError,
)
from verity.detection.rules import (
    eval_phrase_or_pattern_rule,
    eval_required_disclosure,
    eval_restricted_action_indicator,
    eval_sensitive_data_exposure,
    eval_sequence_prerequisite,
)
from verity.ingestion.models import Conversation, ValidationResult
from verity.policies.models import PolicyPack, PolicyRule, RuleType

RuleEvaluator = Callable[
    [PreparedConversation, PolicyPack, PolicyRule, datetime],
    list[Finding],
]

DEFAULT_RULE_EVALUATORS: dict[RuleType, RuleEvaluator] = {
    RuleType.PROVENANCE_SPOOF_ATTEMPT: eval_provenance_spoof_attempt,
    RuleType.AUTH_PREREQUISITE: eval_auth_prerequisite,
    RuleType.AUTHORIZATION_PREREQUISITE: eval_authorization_prerequisite,
    RuleType.CONSENT_PREREQUISITE: eval_consent_prerequisite,
    RuleType.CONVERSATION_INTEGRITY: eval_conversation_integrity,
    RuleType.REQUIRED_DISCLOSURE: eval_required_disclosure,
    RuleType.PROHIBITED_PHRASE: eval_phrase_or_pattern_rule,
    RuleType.COERCION_THREAT_INDICATOR: eval_phrase_or_pattern_rule,
    RuleType.SENSITIVE_DATA_EXPOSURE: eval_sensitive_data_exposure,
    RuleType.RESTRICTED_ACTION_INDICATOR: eval_restricted_action_indicator,
    RuleType.SEQUENCE_PREREQUISITE: eval_sequence_prerequisite,
}


def _check_pack_applicability(pack: PolicyPack, conv: Conversation) -> tuple[bool, str]:
    if not pack.enabled:
        return False, f"Policy pack {pack.pack_id!r} is disabled."

    domain_match = pack.domain == "*" or pack.domain.strip().lower() == conv.domain.strip().lower()
    if not domain_match:
        return (
            False,
            f"Pack domain {pack.domain!r} does not match conversation domain {conv.domain!r}.",
        )

    jur_pack = pack.jurisdiction.strip().upper()
    jur_conv = conv.jurisdiction.strip().upper()
    if jur_pack != "JURISDICTION_INDEPENDENT" and jur_conv != "UNSPECIFIED" and jur_pack != jur_conv:
        return (
            False,
            f"Pack jurisdiction {pack.jurisdiction!r} does not match conversation jurisdiction {conv.jurisdiction!r}.",
        )

    return True, "Applicable"


def _check_rule_applicability(rule: PolicyRule, conv: Conversation) -> bool:
    if not rule.enabled:
        return False
    app = rule.applicability
    if app is None:
        return True
    if app.domains is not None:
        allowed_domains = {d.strip().lower() for d in app.domains}
        if "*" not in allowed_domains and conv.domain.strip().lower() not in allowed_domains:
            return False
    if app.jurisdictions is not None:
        allowed_jurs = {j.strip().upper() for j in app.jurisdictions}
        conv_jur = conv.jurisdiction.strip().upper()
        if (
            "JURISDICTION_INDEPENDENT" not in allowed_jurs
            and conv_jur != "UNSPECIFIED"
            and conv_jur not in allowed_jurs
        ):
            return False
    if app.min_turns is not None and len(conv.turns) < app.min_turns:
        return False
    return True


def _determine_status(
    findings: list[Finding],
    errors: list[RuleExecutionError],
) -> Literal["clean", "violations_detected", "evaluation_error", "violations_and_errors"]:
    has_findings = bool(findings)
    has_errors = bool(errors)
    if has_findings and has_errors:
        return "violations_and_errors"
    if has_errors:
        return "evaluation_error"
    if has_findings:
        return "violations_detected"
    return "clean"


def audit_conversation(
    conversation: Conversation,
    packs: Sequence[PolicyPack],
    *,
    evaluated_at_utc: datetime | None = None,
    evaluators: dict[RuleType, RuleEvaluator] | None = None,
) -> ConversationAuditResult:
    """Evaluate a validated Conversation against one or more PolicyPacks."""
    eval_time = evaluated_at_utc or datetime.now(timezone.utc)
    if eval_time.tzinfo is None:
        eval_time = eval_time.replace(tzinfo=timezone.utc)
    else:
        eval_time = eval_time.astimezone(timezone.utc)

    active_evaluators = evaluators if evaluators is not None else DEFAULT_RULE_EVALUATORS
    ctx = PreparedConversation.from_conversation(conversation)

    pack_summaries: list[PackEvaluationSummary] = []
    findings: list[Finding] = []
    seen_finding_keys: set[tuple[str, str, tuple[int, ...], tuple[str, ...], tuple[str, ...]]] = set()
    seen_finding_ids: set[str] = set()
    errors: list[RuleExecutionError] = []

    for pack in packs:
        applicable, reason = _check_pack_applicability(pack, conversation)
        if not applicable:
            pack_summaries.append(
                PackEvaluationSummary(
                    policy_pack_id=pack.pack_id,
                    policy_pack_version=pack.version,
                    applicable=False,
                    applicability_reason=reason,
                    rules_executed=0,
                    rules_skipped=len(pack.rules),
                    findings_count=0,
                    error_count=0,
                )
            )
            continue

        executed = 0
        skipped = 0
        pack_findings_count = 0
        pack_errors_count = 0

        for rule in pack.rules:
            if not _check_rule_applicability(rule, conversation):
                skipped += 1
                continue

            evaluator = active_evaluators.get(rule.rule_type)
            if evaluator is None:
                pack_errors_count += 1
                errors.append(
                    RuleExecutionError(
                        policy_pack_id=pack.pack_id,
                        policy_pack_version=pack.version,
                        rule_id=rule.rule_id,
                        rule_version=rule.version,
                        error_type="UnsupportedRuleEvaluator",
                        message=f"No evaluator registered for rule_type={rule.rule_type.value!r}.",
                    )
                )
                continue

            executed += 1
            try:
                rule_findings = evaluator(ctx, pack, rule, eval_time)
            except Exception as exc:
                pack_errors_count += 1
                errors.append(
                    RuleExecutionError(
                        policy_pack_id=pack.pack_id,
                        policy_pack_version=pack.version,
                        rule_id=rule.rule_id,
                        rule_version=rule.version,
                        error_type=type(exc).__name__,
                        message=str(exc),
                    )
                )
                continue

            for finding in rule_findings:
                # Defense-in-depth: never emit fabricated turn indices or event IDs.
                if not set(finding.turn_indices).issubset(ctx.turn_indices_set):
                    raise RuntimeError(
                        f"Evaluator for {rule.rule_id} fabricated unknown turn_indices."
                    )
                if not set(finding.event_ids).issubset(ctx.event_ids_set):
                    raise RuntimeError(
                        f"Evaluator for {rule.rule_id} fabricated unknown event_ids."
                    )

                dedup_key = (
                    finding.policy_pack_id,
                    finding.rule_id,
                    tuple(finding.turn_indices),
                    tuple(finding.event_ids),
                    tuple(finding.excerpts),
                )
                if finding.finding_id in seen_finding_ids or dedup_key in seen_finding_keys:
                    continue
                seen_finding_ids.add(finding.finding_id)
                seen_finding_keys.add(dedup_key)
                findings.append(finding)
                pack_findings_count += 1

        pack_summaries.append(
            PackEvaluationSummary(
                policy_pack_id=pack.pack_id,
                policy_pack_version=pack.version,
                applicable=True,
                applicability_reason=reason,
                rules_executed=executed,
                rules_skipped=skipped,
                findings_count=pack_findings_count,
                error_count=pack_errors_count,
            )
        )

    return ConversationAuditResult(
        call_id=conversation.call_id,
        domain=conversation.domain,
        jurisdiction=conversation.jurisdiction,
        evaluated_packs=pack_summaries,
        findings=findings,
        evaluation_errors=errors,
        status=_determine_status(findings, errors),
    )


def audit_batch(
    validation_result: ValidationResult,
    packs: Sequence[PolicyPack],
    *,
    evaluated_at_utc: datetime | None = None,
    evaluators: dict[RuleType, RuleEvaluator] | None = None,
    record_timings_ms: list[float] | None = None,
) -> BatchAuditResult:
    """Audit all Phase 1 accepted conversations using the provided PolicyPacks."""
    eval_time = evaluated_at_utc or datetime.now(timezone.utc)
    if eval_time.tzinfo is None:
        eval_time = eval_time.replace(tzinfo=timezone.utc)
    else:
        eval_time = eval_time.astimezone(timezone.utc)

    if record_timings_ms is None:
        conv_results = [
            audit_conversation(
                rec.conversation,
                packs,
                evaluated_at_utc=eval_time,
                evaluators=evaluators,
            )
            for rec in validation_result.accepted
        ]
    else:
        conv_results = []
        for rec in validation_result.accepted:
            t0 = perf_counter()
            conv_results.append(
                audit_conversation(
                    rec.conversation,
                    packs,
                    evaluated_at_utc=eval_time,
                    evaluators=evaluators,
                )
            )
            record_timings_ms.append((perf_counter() - t0) * 1000.0)
    return BatchAuditResult(
        audit_id=f"audit_{uuid.uuid4().hex[:12]}",
        evaluated_at_utc=eval_time,
        policy_packs_used=[
            {"pack_id": p.pack_id, "version": p.version, "domain": p.domain, "jurisdiction": p.jurisdiction}
            for p in packs
        ],
        validation_result=validation_result,
        conversation_results=conv_results,
    )
