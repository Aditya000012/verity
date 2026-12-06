"""Deterministic confusion-matrix and multi-slice detection quality evaluation."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
from pathlib import Path
from typing import Literal

import orjson
from pydantic import BaseModel, ConfigDict, Field

from verity.detection import (
    ConversationAuditResult,
    FindingStatus,
    TrustedGroundingContext,
    audit_batch,
)
from verity.ingestion import validate_and_ingest_bytes
from verity.normalization import normalize_conversation
from verity.policies import PolicyPack, RuleCategory


class AdversarialCaseSpec(BaseModel):
    """Ground-truth expectation for one adversarial evaluation case."""

    model_config = ConfigDict(extra="forbid")

    call_id: str
    split: Literal["dev", "validation", "final_test", "holdout"]
    threat_area: str
    case_kind: str
    ambiguous: bool = False
    ground_truth_source: str
    rationale: str
    expected_applicable_packs: list[str]
    expected_rule_ids: list[str] = Field(default_factory=list)


class ConfusionMetrics(BaseModel):
    """Binary classification metrics computed strictly over non-ambiguous scored cases."""

    model_config = ConfigDict(extra="forbid")

    scope_id: str
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    precision: float | None
    recall: float | None
    f1: float | None
    fpr: float | None
    fnr: float | None
    support_positive: int
    support_negative: int
    excluded_ambiguous_cases: int = 0
    excluded_inapplicable_cells: int = 0


class AmbiguousOutcome(BaseModel):
    """Transparent outcome record for an ambiguous boundary case excluded from primary TN/TP."""

    model_config = ConfigDict(extra="forbid")

    call_id: str
    split: Literal["dev", "validation", "final_test", "holdout"]
    threat_area: str
    case_kind: str
    flagged: bool
    predicted_rule_ids: list[str]
    rationale: str


class CaseMisclassification(BaseModel):
    """Concrete FP or FN observed on unambiguous scored cases."""

    model_config = ConfigDict(extra="forbid")

    call_id: str
    split: Literal["dev", "validation", "final_test", "holdout"]
    threat_area: str
    case_kind: str
    expected_rule_ids: list[str]
    predicted_rule_ids: list[str]
    false_positives: list[str]
    false_negatives: list[str]
    rationale: str


class EvaluationReport(BaseModel):
    """Complete per-rule, per-category, per-pack, and aggregate adversarial evaluation report."""

    model_config = ConfigDict(extra="forbid")

    split_name: str
    total_cases: int
    accepted_cases: int
    rejected_cases: int
    unambiguous_positive_cases: int
    unambiguous_negative_cases: int
    ambiguous_cases: int
    ambiguous_flagged_count: int
    ambiguous_unflagged_count: int
    total_findings_emitted: int
    total_rule_instance_cells: int = 0
    applicable_rule_instance_cells: int = 0
    scored_rule_instance_cells: int = 0
    excluded_inapplicable_rule_cells: int = 0
    excluded_ambiguous_rule_cells: int = 0
    indeterminate_rule_cells: int = 0
    indeterminate_cases: int = 0
    processing_error_cases: int = 0
    unknown_expected_rule_ids: list[str] = Field(default_factory=list)
    corpus_version: str | None = None
    seed: int | None = None
    corpus_sha256: str | None = None
    synthetic_disclaimer: str = (
        "Synthetic/procedural evaluation only; metrics reflect adversarial benchmark corpora "
        "and must not be presented as proof of production real-world accuracy."
    )
    positive_class_definition: str
    ambiguous_handling_policy: str
    overall_case_level: ConfusionMetrics
    overall_rule_instance: ConfusionMetrics
    per_rule: list[ConfusionMetrics]
    per_category: list[ConfusionMetrics]
    per_pack: list[ConfusionMetrics]
    misclassifications: list[CaseMisclassification]
    ambiguous_outcomes: list[AmbiguousOutcome]


def _compute_rates(
    scope_id: str,
    *,
    tp: int,
    fp: int,
    tn: int,
    fn: int,
    excluded_ambiguous_cases: int = 0,
    excluded_inapplicable_cells: int = 0,
) -> ConfusionMetrics:
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1: float | None = round((2.0 * precision * recall) / (precision + recall), 4)
    elif (tp + fp) > 0 or (tp + fn) > 0:
        f1 = 0.0
    else:
        f1 = None
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else None
    fnr = round(fn / (fn + tp), 4) if (fn + tp) > 0 else None
    return ConfusionMetrics(
        scope_id=scope_id,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        fpr=fpr,
        fnr=fnr,
        support_positive=tp + fn,
        support_negative=fp + tn,
        excluded_ambiguous_cases=excluded_ambiguous_cases,
        excluded_inapplicable_cells=excluded_inapplicable_cells,
    )


def load_adversarial_corpus(
    jsonl_path: Path,
    manifest_path: Path,
    *,
    split: Literal["dev", "validation", "final_test", "holdout", "all"] = "all",
    verify_manifest_sha256: bool = True,
) -> tuple[bytes, dict[str, AdversarialCaseSpec]]:
    """Load corpus JSONL bytes and filtered ground-truth specs by split, verifying manifest SHA-256."""
    raw_manifest = orjson.loads(manifest_path.read_bytes())
    raw_file_bytes = jsonl_path.read_bytes()
    expected_sha = raw_manifest.get("provenance", {}).get("corpus_sha256")
    if verify_manifest_sha256 and isinstance(expected_sha, str) and expected_sha.strip():
        actual_sha = hashlib.sha256(raw_file_bytes).hexdigest()
        if actual_sha != expected_sha.strip():
            raise ValueError(
                f"Adversarial/holdout corpus integrity check failed for {jsonl_path}: "
                f"expected corpus_sha256={expected_sha!r}, actual={actual_sha!r}."
            )

    specs: dict[str, AdversarialCaseSpec] = {}
    for entry in raw_manifest["cases"]:
        spec = AdversarialCaseSpec.model_validate(entry)
        if split == "all" or spec.split == split:
            specs[spec.call_id] = spec

    lines: list[bytes] = []
    for raw_line in raw_file_bytes.splitlines():
        if not raw_line.strip():
            continue
        obj = orjson.loads(raw_line)
        cid = obj.get("call_id")
        if cid in specs:
            lines.append(raw_line + b"\n")
    return b"".join(lines), specs


def evaluate_adversarial_corpus(
    raw_bytes: bytes,
    specs_by_call_id: dict[str, AdversarialCaseSpec],
    packs: Sequence[PolicyPack],
    *,
    split_name: str,
    corpus_version: str | None = None,
    seed: int | None = None,
    corpus_sha256: str | None = None,
    trusted_grounding_by_call: Mapping[str, TrustedGroundingContext] | None = None,
    synthetic_disclaimer: str | None = None,
    strict_rule_ids: bool = False,
) -> EvaluationReport:
    """Run real ingestion + detection pipeline and compute strict confusion matrices.

    Counting invariant:
    - ``total_cases == unambiguous_positive_cases + unambiguous_negative_cases + ambiguous_cases``
    - Cases with ``ambiguous=True`` are **excluded** from primary TP/FP/TN/FN matrices and
      reported explicitly under ``ambiguous_outcomes`` so boundary uncertainty never inflates TN.
    - Rule-instance metrics deduplicate findings to one binary prediction per ``(call_id, rule_id)``.
    - Rule-instance cells are only scored when the rule's policy pack is applicable to the
      conversation (or expected/predicted on a mismatch). Inapplicable pack cells are excluded and
      never counted as TN.
    - Untriggered rules belonging to applicable packs on a multi-violation positive case contribute
      TN at their individual rule row.
    """
    val_res = validate_and_ingest_bytes(
        raw_bytes,
        source_name=f"adversarial_{split_name}.jsonl",
        boundary_id="verity-adversarial-eval-boundary",
        normalizer=normalize_conversation,
    )
    batch_audit = audit_batch(
        val_res, packs, trusted_grounding_by_call=trusted_grounding_by_call
    )
    computed_sha = corpus_sha256 or hashlib.sha256(raw_bytes).hexdigest()
    results_by_call: dict[str, ConversationAuditResult] = {
        cr.call_id: cr for cr in batch_audit.conversation_results
    }

    rule_meta: dict[str, tuple[str, RuleCategory]] = {}
    for pack in packs:
        for rule in pack.rules:
            rule_meta[rule.rule_id] = (pack.pack_id, rule.category)

    all_rule_ids = sorted(rule_meta.keys())
    all_categories = sorted({cat.value for _, cat in rule_meta.values()})
    all_pack_ids = sorted(p.pack_id for p in packs)

    rule_counts: dict[str, dict[str, int]] = {
        rid: {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "excluded_inapplicable": 0}
        for rid in all_rule_ids
    }
    cat_counts: dict[str, dict[str, int]] = {
        cat: {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "excluded_inapplicable": 0}
        for cat in all_categories
    }
    pack_counts: dict[str, dict[str, int]] = {
        pid: {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "excluded_inapplicable": 0}
        for pid in all_pack_ids
    }

    case_tp = case_fp = case_tn = case_fn = 0
    inst_tp = inst_fp = inst_tn = inst_fn = 0
    total_rule_cells = 0
    applicable_rule_cells = 0
    scored_rule_cells = 0
    excluded_inapplicable_cells = 0
    excluded_ambiguous_cells = 0
    indeterminate_rule_cells = 0
    indeterminate_cases = 0
    processing_error_cases = 0
    unambig_pos = 0
    unambig_neg = 0
    ambiguous_outcomes: list[AmbiguousOutcome] = []
    misclassifications: list[CaseMisclassification] = []
    unknown_expected_set: set[str] = set()
    total_findings_emitted = 0

    for cid, spec in sorted(specs_by_call_id.items()):
        cr = results_by_call.get(cid)
        if cr is not None:
            total_findings_emitted += len(cr.findings)
            actual_applicable_packs = {
                ps.policy_pack_id for ps in cr.evaluated_packs if ps.applicable
            }
            if cr.evaluation_errors:
                processing_error_cases += 1
            if cr.outcome_classification == "insufficient_evidence":
                indeterminate_cases += 1
            indeterminate_rule_cells += sum(ps.rules_indeterminate for ps in cr.evaluated_packs)
        else:
            actual_applicable_packs = set()
        expected_applicable_packs = set(spec.expected_applicable_packs)

        predicted_rules: set[str] = (
            {
                f.rule_id
                for f in cr.findings
                if f.status in {FindingStatus.DETECTED, FindingStatus.POTENTIAL_VIOLATION}
            }
            if cr is not None
            else set()
        )
        expected_rules = set(spec.expected_rule_ids)

        if spec.ambiguous:
            for rid in all_rule_ids:
                pid, cat = rule_meta[rid]
                total_rule_cells += 1
                is_applicable = (
                    pid in actual_applicable_packs
                    or pid in expected_applicable_packs
                    or rid in expected_rules
                    or rid in predicted_rules
                )
                if is_applicable:
                    applicable_rule_cells += 1
                    excluded_ambiguous_cells += 1
                else:
                    excluded_inapplicable_cells += 1
                    rule_counts[rid]["excluded_inapplicable"] += 1
                    cat_counts[cat.value]["excluded_inapplicable"] += 1
                    pack_counts[pid]["excluded_inapplicable"] += 1

            ambiguous_outcomes.append(
                AmbiguousOutcome(
                    call_id=cid,
                    split=spec.split,
                    threat_area=spec.threat_area,
                    case_kind=spec.case_kind,
                    flagged=bool(predicted_rules),
                    predicted_rule_ids=sorted(predicted_rules),
                    rationale=spec.rationale,
                )
            )
            continue

        is_pos_expected = bool(expected_rules)
        if is_pos_expected:
            unambig_pos += 1
        else:
            unambig_neg += 1

        is_pos_pred = bool(predicted_rules)
        if is_pos_expected and is_pos_pred:
            case_tp += 1
        elif not is_pos_expected and not is_pos_pred:
            case_tn += 1
        elif not is_pos_expected and is_pos_pred:
            case_fp += 1
        else:
            case_fn += 1

        for rid in all_rule_ids:
            pid, cat = rule_meta[rid]
            total_rule_cells += 1
            exp = rid in expected_rules
            pred = rid in predicted_rules
            is_applicable = (
                pid in actual_applicable_packs
                or pid in expected_applicable_packs
                or exp
                or pred
            )
            if not is_applicable:
                excluded_inapplicable_cells += 1
                rule_counts[rid]["excluded_inapplicable"] += 1
                cat_counts[cat.value]["excluded_inapplicable"] += 1
                pack_counts[pid]["excluded_inapplicable"] += 1
                continue

            applicable_rule_cells += 1
            scored_rule_cells += 1
            if exp and pred:
                k = "tp"
                inst_tp += 1
            elif not exp and pred:
                k = "fp"
                inst_fp += 1
            elif exp and not pred:
                k = "fn"
                inst_fn += 1
            else:
                k = "tn"
                inst_tn += 1
            rule_counts[rid][k] += 1
            cat_counts[cat.value][k] += 1
            pack_counts[pid][k] += 1

        unknown_expected = expected_rules - set(all_rule_ids)
        if unknown_expected:
            if strict_rule_ids:
                raise ValueError(
                    f"Case {cid!r} references unknown expected_rule_ids {sorted(unknown_expected)} "
                    "not present in loaded policy packs."
                )
            unknown_expected_set.update(unknown_expected)
            for _ in unknown_expected:
                total_rule_cells += 1
                applicable_rule_cells += 1
                scored_rule_cells += 1
                inst_fn += 1

        fps = sorted(predicted_rules - expected_rules)
        fns = sorted(expected_rules - predicted_rules)
        if fps or fns:
            misclassifications.append(
                CaseMisclassification(
                    call_id=cid,
                    split=spec.split,
                    threat_area=spec.threat_area,
                    case_kind=spec.case_kind,
                    expected_rule_ids=sorted(expected_rules),
                    predicted_rule_ids=sorted(predicted_rules),
                    false_positives=fps,
                    false_negatives=fns,
                    rationale=spec.rationale,
                )
            )

    ambiguous_count = len(ambiguous_outcomes)
    ambiguous_flagged = sum(1 for a in ambiguous_outcomes if a.flagged)
    ambiguous_unflagged = ambiguous_count - ambiguous_flagged

    return EvaluationReport(
        split_name=split_name,
        total_cases=len(specs_by_call_id),
        accepted_cases=val_res.accepted_count,
        rejected_cases=val_res.rejected_count,
        unambiguous_positive_cases=unambig_pos,
        unambiguous_negative_cases=unambig_neg,
        ambiguous_cases=ambiguous_count,
        ambiguous_flagged_count=ambiguous_flagged,
        ambiguous_unflagged_count=ambiguous_unflagged,
        total_findings_emitted=total_findings_emitted,
        total_rule_instance_cells=total_rule_cells,
        applicable_rule_instance_cells=applicable_rule_cells,
        scored_rule_instance_cells=scored_rule_cells,
        excluded_inapplicable_rule_cells=excluded_inapplicable_cells,
        excluded_ambiguous_rule_cells=excluded_ambiguous_cells,
        indeterminate_rule_cells=indeterminate_rule_cells,
        indeterminate_cases=indeterminate_cases,
        processing_error_cases=processing_error_cases,
        unknown_expected_rule_ids=sorted(unknown_expected_set),
        corpus_version=corpus_version,
        seed=seed,
        corpus_sha256=computed_sha,
        **(
            {"synthetic_disclaimer": synthetic_disclaimer}
            if synthetic_disclaimer is not None
            else {}
        ),
        positive_class_definition=(
            "Rule-level positive: expected_rule_ids contains rule_id; "
            "Case-level positive: unambiguous case expecting >=1 invariant or applicable rule finding."
        ),
        ambiguous_handling_policy=(
            "Ambiguous cases (masked digits, long non-Luhn IDs, equivocal consent, indirect non-lexical "
            "euphemisms, cross-turn split digits) are strictly excluded from TP/FP/TN/FN and reported separately "
            "in ambiguous_outcomes so boundary uncertainty cannot inflate True Negatives. "
            "Rule-instance matrices additionally exclude cells whose policy pack is inapplicable."
        ),
        overall_case_level=_compute_rates(
            "overall_case_level",
            tp=case_tp,
            fp=case_fp,
            tn=case_tn,
            fn=case_fn,
            excluded_ambiguous_cases=ambiguous_count,
            excluded_inapplicable_cells=0,
        ),
        overall_rule_instance=_compute_rates(
            "overall_rule_instance",
            tp=inst_tp,
            fp=inst_fp,
            tn=inst_tn,
            fn=inst_fn,
            excluded_ambiguous_cases=ambiguous_count,
            excluded_inapplicable_cells=excluded_inapplicable_cells,
        ),
        per_rule=[
            _compute_rates(
                rid,
                tp=rule_counts[rid]["tp"],
                fp=rule_counts[rid]["fp"],
                tn=rule_counts[rid]["tn"],
                fn=rule_counts[rid]["fn"],
                excluded_ambiguous_cases=ambiguous_count,
                excluded_inapplicable_cells=rule_counts[rid]["excluded_inapplicable"],
            )
            for rid in all_rule_ids
        ],
        per_category=[
            _compute_rates(
                cat,
                tp=cat_counts[cat]["tp"],
                fp=cat_counts[cat]["fp"],
                tn=cat_counts[cat]["tn"],
                fn=cat_counts[cat]["fn"],
                excluded_ambiguous_cases=ambiguous_count,
                excluded_inapplicable_cells=cat_counts[cat]["excluded_inapplicable"],
            )
            for cat in all_categories
        ],
        per_pack=[
            _compute_rates(
                pid,
                tp=pack_counts[pid]["tp"],
                fp=pack_counts[pid]["fp"],
                tn=pack_counts[pid]["tn"],
                fn=pack_counts[pid]["fn"],
                excluded_ambiguous_cases=ambiguous_count,
                excluded_inapplicable_cells=pack_counts[pid]["excluded_inapplicable"],
            )
            for pid in all_pack_ids
        ],
        misclassifications=misclassifications,
        ambiguous_outcomes=ambiguous_outcomes,
    )
