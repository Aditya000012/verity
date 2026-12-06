"""Structured Finding, RuleExecutionError, and AuditResult data models."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from enum import StrEnum
import hashlib
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from verity.ingestion.models import ValidationResult
from verity.policies.models import RuleCategory, Severity


class FindingStatus(StrEnum):
    """Status classification of a rule finding."""

    DETECTED = "detected"
    POTENTIAL_VIOLATION = "potential_violation"
    AMBIGUOUS = "ambiguous"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"


class TrustedGroundingContext(BaseModel):
    """Server/host-attested grounding facts isolated from untrusted transcript JSON."""

    model_config = ConfigDict(extra="forbid")

    source_system: str = Field(default="trusted_crm_grounding", min_length=1, max_length=128)
    attested_at_utc: datetime | None = None
    allowed_amounts: list[float] = Field(default_factory=list)
    allowed_fees: dict[str, float] = Field(default_factory=dict)
    allowed_due_dates: list[str] = Field(default_factory=list)
    allowed_terms: list[str] = Field(default_factory=list)
    permitted_commitments: list[str] = Field(default_factory=list)
    metadata_facts: dict[str, Any] = Field(default_factory=dict)


class EvidenceReference(BaseModel):
    """Pointer to an actual source turn, structured event, or trust-state element."""

    model_config = ConfigDict(extra="forbid")

    source_type: Literal["turn", "structured_event", "derived_trust_state", "untrusted_claim"]
    turn_index: int | None = Field(default=None, ge=0)
    event_id: str | None = None
    field_path: str | None = None
    excerpt: str | None = None


def build_deterministic_finding_id(
    *,
    call_id: str,
    policy_pack_id: str,
    policy_pack_version: str,
    rule_id: str,
    rule_version: str,
    evidence_key: str,
) -> str:
    """Compute a stable, deterministic finding ID for deduplication and reproducibility."""
    raw = "|".join(
        (call_id, policy_pack_id, policy_pack_version, rule_id, rule_version, evidence_key)
    )
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"fnd_{digest}"


class Finding(BaseModel):
    """Explainable, evidence-linked violation record produced by a deterministic rule."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(min_length=1)
    call_id: str = Field(min_length=1)
    policy_pack_id: str = Field(min_length=1)
    policy_pack_version: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    rule_version: str = Field(min_length=1)
    category: RuleCategory
    severity: Severity
    status: FindingStatus = FindingStatus.DETECTED
    title: str = Field(min_length=1)
    explanation: str = Field(min_length=1)
    evidence_references: list[EvidenceReference] = Field(min_length=1)
    turn_indices: list[int] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    excerpts: list[str] = Field(default_factory=list)
    evaluated_at_utc: datetime
    evaluation_metadata: dict[str, Any] = Field(default_factory=dict)


class RuleExecutionError(BaseModel):
    """Structured error recorded when an individual rule fails to execute cleanly."""

    model_config = ConfigDict(extra="forbid")

    policy_pack_id: str
    policy_pack_version: str
    rule_id: str
    rule_version: str
    error_type: str
    message: str


class PackEvaluationSummary(BaseModel):
    """Per-pack applicability and execution summary for a single conversation."""

    model_config = ConfigDict(extra="forbid")

    policy_pack_id: str
    policy_pack_version: str
    applicable: bool
    applicability_status: Literal["applicable", "inapplicable", "unknown_applicability"] = "applicable"
    applicability_reason: str
    rules_executed: int = Field(ge=0)
    rules_skipped: int = Field(ge=0)
    rules_indeterminate: int = Field(default=0, ge=0)
    findings_count: int = Field(ge=0)
    error_count: int = Field(ge=0)


class ConversationAuditResult(BaseModel):
    """Audit outcome for one validated conversation across selected policy packs."""

    model_config = ConfigDict(extra="forbid")

    call_id: str
    domain: str
    jurisdiction: str
    evaluated_packs: list[PackEvaluationSummary] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    evaluation_errors: list[RuleExecutionError] = Field(default_factory=list)
    status: Literal[
        "clean",
        "violations_detected",
        "evaluation_error",
        "violations_and_errors",
    ]

    @property
    def outcome_classification(
        self,
    ) -> Literal[
        "clean",
        "confirmed_violation",
        "potential_violation",
        "ambiguous",
        "insufficient_evidence",
        "inapplicable",
        "unprocessable",
    ]:
        """Fine-grained compliance classification distinguishing unknowns and partial states."""
        if self.evaluation_errors and not self.findings:
            return "unprocessable"
        statuses = {f.status for f in self.findings}
        if FindingStatus.DETECTED in statuses:
            return "confirmed_violation"
        if FindingStatus.POTENTIAL_VIOLATION in statuses:
            return "potential_violation"
        if FindingStatus.AMBIGUOUS in statuses:
            return "ambiguous"
        if FindingStatus.INSUFFICIENT_EVIDENCE in statuses or any(
            p.applicability_status == "unknown_applicability" or p.rules_indeterminate > 0
            for p in self.evaluated_packs
        ):
            return "insufficient_evidence"
        if self.evaluated_packs and all(
            (not p.applicable) and p.applicability_status == "inapplicable"
            for p in self.evaluated_packs
        ):
            return "inapplicable"
        if self.evaluation_errors:
            return "unprocessable"
        return "clean"


class BatchAuditResult(BaseModel):
    """Combined Phase 1 ingestion + Phase 2 policy/invariant evaluation result."""

    model_config = ConfigDict(extra="forbid")

    audit_id: str
    evaluated_at_utc: datetime
    policy_packs_used: list[dict[str, str]]
    validation_result: ValidationResult
    conversation_results: list[ConversationAuditResult] = Field(default_factory=list)

    @property
    def total_accepted(self) -> int:
        return self.validation_result.accepted_count

    @property
    def total_rejected(self) -> int:
        return self.validation_result.rejected_count

    @property
    def clean_count(self) -> int:
        return sum(1 for r in self.conversation_results if r.status == "clean")

    @property
    def violating_count(self) -> int:
        return sum(
            1
            for r in self.conversation_results
            if r.status in {"violations_detected", "violations_and_errors"}
        )

    @property
    def error_count(self) -> int:
        return sum(
            1
            for r in self.conversation_results
            if r.status in {"evaluation_error", "violations_and_errors"}
        )

    @property
    def total_findings(self) -> int:
        return sum(len(r.findings) for r in self.conversation_results)

    @property
    def total_evaluation_errors(self) -> int:
        return sum(len(r.evaluation_errors) for r in self.conversation_results)

    @property
    def findings_by_severity(self) -> dict[str, int]:
        counts = Counter(
            f.severity.value for r in self.conversation_results for f in r.findings
        )
        return dict(counts)

    @property
    def findings_by_rule(self) -> dict[str, int]:
        counts = Counter(f.rule_id for r in self.conversation_results for f in r.findings)
        return dict(sorted(counts.items()))
