"""Precision, recall, F1, FPR, FNR, and confusion-matrix evaluator for VERITY adversarial corpora."""

from verity.evaluation.metrics import (
    AdversarialCaseSpec,
    AmbiguousOutcome,
    CaseMisclassification,
    ConfusionMetrics,
    EvaluationReport,
    evaluate_adversarial_corpus,
    load_adversarial_corpus,
)

__all__ = [
    "AdversarialCaseSpec",
    "AmbiguousOutcome",
    "CaseMisclassification",
    "ConfusionMetrics",
    "EvaluationReport",
    "evaluate_adversarial_corpus",
    "load_adversarial_corpus",
]
