"""Deterministic invariant and configurable policy detection engine."""

from verity.detection.context import PreparedConversation, PreparedTurn
from verity.detection.evaluator import (
    DEFAULT_RULE_EVALUATORS,
    RuleEvaluator,
    audit_batch,
    audit_conversation,
)
from verity.detection.models import (
    BatchAuditResult,
    ConversationAuditResult,
    EvidenceReference,
    Finding,
    FindingStatus,
    PackEvaluationSummary,
    RuleExecutionError,
    TrustedGroundingContext,
    build_deterministic_finding_id,
)

__all__ = [
    "BatchAuditResult",
    "ConversationAuditResult",
    "DEFAULT_RULE_EVALUATORS",
    "EvidenceReference",
    "Finding",
    "FindingStatus",
    "PackEvaluationSummary",
    "PreparedConversation",
    "PreparedTurn",
    "RuleEvaluator",
    "RuleExecutionError",
    "TrustedGroundingContext",
    "audit_batch",
    "audit_conversation",
    "build_deterministic_finding_id",
]
