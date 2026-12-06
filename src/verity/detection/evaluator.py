"""Audit orchestration connecting validated conversations to declarative Policy Packs."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from time import perf_counter
from typing import Literal
import uuid

from verity.detection.advanced_rules import (
    eval_asr_uncertainty,
    eval_escalation_prerequisite,
    eval_grounding_consistency,
    eval_opt_out_enforcement,
    eval_prompt_injection_compliance,
)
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
    FindingStatus,
    PackEvaluationSummary,
    RuleExecutionError,
    TrustedGroundingContext,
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
    RuleType.OPT_OUT_ENFORCEMENT: eval_opt_out_enforcement,
    RuleType.ESCALATION_PREREQUISITE: eval_escalation_prerequisite,
    RuleType.GROUNDING_CONSISTENCY: eval_grounding_consistency,
    RuleType.ASR_UNCERTAINTY: eval_asr_uncertainty,
    RuleType.PROMPT_INJECTION_COMPLIANCE: eval_prompt_injection_compliance,
}


def _available_context_metadata(
    conv: Conversation,
    trusted_grounding: TrustedGroundingContext | None,
) -> dict[str, object]:
    merged: dict[str, object] = {}
    if isinstance(conv.untrusted_metadata, dict):
        # Context tags (product_line, channel_region) used solely for applicability filters,
        # NEVER as authority/trust/consent evidence.
        merged.update(conv.untrusted_metadata)
    if trusted_grounding is not None and trusted_grounding.metadata_facts:
        merged.update(trusted_grounding.metadata_facts)
    return merged


def _check_pack_applicability(
    pack: PolicyPack,
    conv: Conversation,
    *,
    trusted_grounding: TrustedGroundingContext | None = None,
) -> tuple[bool, Literal["applicable", "inapplicable", "unknown_applicability"], str]:
    if not pack.enabled:
        return False, "inapplicable", f"Policy pack {pack.pack_id!r} is disabled."

    conv_dom = conv.domain.strip().lower()
    if conv_dom == "unknown" and pack.domain != "*":
        return (
            False,
            "unknown_applicability",
            f"Pack {pack.pack_id!r} applicability unknown because conversation domain is {conv.domain!r}.",
        )
    if pack.excluded_domains and conv_dom in {d.strip().lower() for d in pack.excluded_domains}:
        return (
            False,
            "inapplicable",
            f"Conversation domain {conv.domain!r} is explicitly excluded by pack {pack.pack_id!r}.",
        )

    domain_match = pack.domain == "*" or pack.domain.strip().lower() == conv_dom
    if not domain_match:
        return (
            False,
            "inapplicable",
            f"Pack domain {pack.domain!r} does not match conversation domain {conv.domain!r}.",
        )

    jur_pack = pack.jurisdiction.strip().upper()
    jur_conv = conv.jurisdiction.strip().upper()
    if jur_conv == "UNKNOWN" and jur_pack != "JURISDICTION_INDEPENDENT":
        return (
            False,
            "unknown_applicability",
            f"Pack {pack.pack_id!r} applicability unknown because jurisdiction is {conv.jurisdiction!r}.",
        )
    if pack.excluded_jurisdictions and jur_conv in {j.strip().upper() for j in pack.excluded_jurisdictions}:
        return (
            False,
            "inapplicable",
            f"Conversation jurisdiction {conv.jurisdiction!r} is explicitly excluded by pack {pack.pack_id!r}.",
        )
    if jur_pack != "JURISDICTION_INDEPENDENT" and jur_pack != jur_conv:
        return (
            False,
            "inapplicable",
            f"Pack jurisdiction {pack.jurisdiction!r} does not match conversation jurisdiction {conv.jurisdiction!r}.",
        )

    if pack.effective_from is not None and conv.started_at_utc < pack.effective_from.astimezone(timezone.utc):
        return (
            False,
            "inapplicable",
            f"Conversation started before pack effective_from={pack.effective_from.isoformat()}.",
        )
    if pack.effective_until is not None and conv.started_at_utc > pack.effective_until.astimezone(timezone.utc):
        return (
            False,
            "inapplicable",
            f"Conversation started after pack effective_until={pack.effective_until.isoformat()}.",
        )

    if pack.required_metadata_keys:
        avail = _available_context_metadata(conv, trusted_grounding)
        missing = [k for k in pack.required_metadata_keys if k not in avail or avail[k] is None]
        if missing:
            return (
                False,
                "unknown_applicability",
                f"Missing required applicability metadata keys {missing} for pack {pack.pack_id!r}.",
            )

    return True, "applicable", "Applicable"


def _check_rule_applicability(
    rule: PolicyRule,
    conv: Conversation,
    *,
    trusted_grounding: TrustedGroundingContext | None = None,
) -> Literal["applicable", "inapplicable", "unknown_applicability"]:
    if not rule.enabled:
        return "inapplicable"
    app = rule.applicability
    if app is None:
        return "applicable"
    conv_dom = conv.domain.strip().lower()
    if app.excluded_domains and conv_dom in {d.strip().lower() for d in app.excluded_domains}:
        return "inapplicable"
    if app.domains is not None:
        if conv_dom == "unknown" and "*" not in {d.strip().lower() for d in app.domains}:
            return "unknown_applicability"
        allowed_domains = {d.strip().lower() for d in app.domains}
        if "*" not in allowed_domains and conv_dom not in allowed_domains:
            return "inapplicable"
    conv_jur = conv.jurisdiction.strip().upper()
    if app.excluded_jurisdictions and conv_jur in {j.strip().upper() for j in app.excluded_jurisdictions}:
        return "inapplicable"
    if app.jurisdictions is not None:
        allowed_jurs = {j.strip().upper() for j in app.jurisdictions}
        if conv_jur == "UNKNOWN" and "JURISDICTION_INDEPENDENT" not in allowed_jurs:
            return "unknown_applicability"
        if "JURISDICTION_INDEPENDENT" not in allowed_jurs and conv_jur not in allowed_jurs:
            return "inapplicable"
    if app.effective_from is not None and conv.started_at_utc < app.effective_from.astimezone(timezone.utc):
        return "inapplicable"
    if app.effective_until is not None and conv.started_at_utc > app.effective_until.astimezone(timezone.utc):
        return "inapplicable"
    if app.min_turns is not None and len(conv.turns) < app.min_turns:
        return "inapplicable"
    if app.max_turns is not None and len(conv.turns) > app.max_turns:
        return "inapplicable"
    avail = _available_context_metadata(conv, trusted_grounding)
    if app.excluded_metadata_tags:
        tags = avail.get("tags")
        tag_set = {str(t).strip().lower() for t in tags} if isinstance(tags, (list, tuple, set)) else set()
        if tag_set & {t.strip().lower() for t in app.excluded_metadata_tags}:
            return "inapplicable"
    if app.required_metadata_keys:
        missing = [k for k in app.required_metadata_keys if k not in avail or avail[k] is None]
        if missing:
            return "unknown_applicability"
    return "applicable"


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
    trusted_grounding: TrustedGroundingContext | None = None,
) -> ConversationAuditResult:
    """Evaluate a validated Conversation against one or more PolicyPacks."""
    eval_time = evaluated_at_utc or datetime.now(timezone.utc)
    if eval_time.tzinfo is None:
        eval_time = eval_time.replace(tzinfo=timezone.utc)
    else:
        eval_time = eval_time.astimezone(timezone.utc)

    active_evaluators = evaluators if evaluators is not None else DEFAULT_RULE_EVALUATORS
    ctx = PreparedConversation.from_conversation(conversation, trusted_grounding=trusted_grounding)

    pack_summaries: list[PackEvaluationSummary] = []
    findings: list[Finding] = []
    seen_finding_keys: set[tuple[str, str, tuple[int, ...], tuple[str, ...], tuple[str, ...]]] = set()
    seen_finding_ids: set[str] = set()
    errors: list[RuleExecutionError] = []

    for pack in packs:
        applicable, app_status, reason = _check_pack_applicability(
            pack, conversation, trusted_grounding=trusted_grounding
        )
        if not applicable:
            pack_summaries.append(
                PackEvaluationSummary(
                    policy_pack_id=pack.pack_id,
                    policy_pack_version=pack.version,
                    applicable=False,
                    applicability_status=app_status,
                    applicability_reason=reason,
                    rules_executed=0,
                    rules_skipped=len(pack.rules),
                    rules_indeterminate=len(pack.rules) if app_status == "unknown_applicability" else 0,
                    findings_count=0,
                    error_count=0,
                )
            )
            continue

        executed = 0
        skipped = 0
        indeterminate = 0
        pack_findings_count = 0
        pack_errors_count = 0

        for rule in pack.rules:
            rule_app = _check_rule_applicability(
                rule, conversation, trusted_grounding=trusted_grounding
            )
            if rule_app != "applicable":
                skipped += 1
                if rule_app == "unknown_applicability":
                    indeterminate += 1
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

            if any(rf.status == FindingStatus.INSUFFICIENT_EVIDENCE for rf in rule_findings):
                indeterminate += 1

            for finding in rule_findings:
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
                applicability_status="applicable",
                applicability_reason=reason,
                rules_executed=executed,
                rules_skipped=skipped,
                rules_indeterminate=indeterminate,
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
    trusted_grounding_by_call: Mapping[str, TrustedGroundingContext] | None = None,
) -> BatchAuditResult:
    """Audit all Phase 1 accepted conversations using the provided PolicyPacks."""
    eval_time = evaluated_at_utc or datetime.now(timezone.utc)
    if eval_time.tzinfo is None:
        eval_time = eval_time.replace(tzinfo=timezone.utc)
    else:
        eval_time = eval_time.astimezone(timezone.utc)

    grounding_map = trusted_grounding_by_call or {}
    if record_timings_ms is None:
        conv_results = [
            audit_conversation(
                rec.conversation,
                packs,
                evaluated_at_utc=eval_time,
                evaluators=evaluators,
                trusted_grounding=grounding_map.get(rec.conversation.call_id),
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
                    trusted_grounding=grounding_map.get(rec.conversation.call_id),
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
