"""Precision, recall, F1, FPR, FNR, and confusion-matrix evaluator for VERITY adversarial corpora."""

from verity.evaluation.holdout_suite import (
    HoldoutCorpusBundle,
    build_independent_holdout_bundle,
    evaluate_independent_holdout,
)
from verity.evaluation.metrics import (
    AdversarialCaseSpec,
    AmbiguousOutcome,
    CaseMisclassification,
    ConfusionMetrics,
    EvaluationReport,
    evaluate_adversarial_corpus,
    load_adversarial_corpus,
)
from verity.evaluation.phase3_suite import (
    ProceduralSuiteBundle,
    build_phase3_procedural_corpus,
)

__all__ = [
    "AdversarialCaseSpec",
    "AmbiguousOutcome",
    "CaseMisclassification",
    "ConfusionMetrics",
    "EvaluationReport",
    "HoldoutCorpusBundle",
    "ProceduralSuiteBundle",
    "build_independent_holdout_bundle",
    "build_phase3_procedural_corpus",
    "evaluate_adversarial_corpus",
    "evaluate_independent_holdout",
    "load_adversarial_corpus",
]
