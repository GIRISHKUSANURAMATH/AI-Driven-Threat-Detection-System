"""Evaluation metrics. All functions are pure: arrays in, plain dictionaries out."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    precision_recall_curve,
    precision_recall_fscore_support,
    roc_auc_score,
)


def _r(value: float) -> float:
    return round(float(value), 6)


def binary_metrics(
    y_true: np.ndarray, scores: np.ndarray, threshold: float
) -> dict[str, Any]:
    """Attack-vs-benign metrics. ``y_true`` is 1 for attack; higher score = more attack-like."""
    y_true = np.asarray(y_true).astype(int)
    predicted = (np.asarray(scores) >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, predicted, labels=[0, 1]).ravel()
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    both_classes = len(np.unique(y_true)) == 2
    return {
        "threshold": _r(threshold),
        "accuracy": _r((tp + tn) / max(1, tp + tn + fp + fn)),
        "precision": _r(precision),
        "recall": _r(recall),
        "f1": _r(f1),
        "false_positive_rate": _r(fp / (fp + tn)) if (fp + tn) else None,
        "false_negative_rate": _r(fn / (fn + tp)) if (fn + tp) else None,
        "roc_auc": _r(roc_auc_score(y_true, scores)) if both_classes else None,
        "pr_auc": _r(average_precision_score(y_true, scores)) if both_classes else None,
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


SMALL_CLASS_ROWS = 30


def subset_multiclass_metrics(
    y_true: np.ndarray, y_pred: np.ndarray, class_names: list[str]
) -> dict[str, Any]:
    """Multiclass metrics for a subset that may lack some classes entirely.

    A class with no rows in the subset has no recall, so it is reported as absent
    (metrics ``None``) and left out of the macro averages instead of counting as zero.
    Classes with fewer than ``SMALL_CLASS_ROWS`` rows are listed: their scores are unstable.
    """
    labels = list(range(len(class_names)))
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, zero_division=0
    )
    present = [i for i in labels if support[i] > 0]
    absent = [class_names[i] for i in labels if support[i] == 0]
    weights = support[present] / max(1, support[present].sum())
    return {
        "accuracy": _r(accuracy_score(y_true, y_pred)),
        "macro_averaged_over_classes": [class_names[i] for i in present],
        "macro_precision": _r(precision[present].mean()),
        "macro_recall": _r(recall[present].mean()),
        "macro_f1": _r(f1[present].mean()),
        "weighted_f1": _r(float((f1[present] * weights).sum())),
        "classes_absent": absent,
        "classes_with_few_rows": {
            class_names[i]: int(support[i]) for i in present if support[i] < SMALL_CLASS_ROWS
        },
        "per_class": {
            name: (
                {"precision": None, "recall": None, "f1": None, "support": 0}
                if support[i] == 0
                else {
                    "precision": _r(precision[i]),
                    "recall": _r(recall[i]),
                    "f1": _r(f1[i]),
                    "support": int(support[i]),
                }
            )
            for i, name in enumerate(class_names)
        },
    }


def evaluate_subset(
    y_true: np.ndarray,
    probabilities: np.ndarray,
    class_names: list[str],
    normal_index: int,
    threshold: float,
) -> dict[str, Any]:
    """Diagnostic metrics on a subset of rows; safe for empty or single-class subsets."""
    y_true = np.asarray(y_true)
    if len(y_true) == 0:
        return {"rows": 0, "note": "No rows in this subset; nothing to evaluate."}
    attack_score = 1.0 - probabilities[:, normal_index]
    return {
        "rows": int(len(y_true)),
        "multiclass": subset_multiclass_metrics(y_true, probabilities.argmax(axis=1), class_names),
        "binary_at_tuned_threshold": binary_metrics(
            (y_true != normal_index).astype(int), attack_score, threshold
        ),
    }


def multiclass_metrics(
    y_true: np.ndarray, y_pred: np.ndarray, class_names: list[str]
) -> dict[str, Any]:
    labels = list(range(len(class_names)))
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, zero_division=0
    )
    macro = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, average="macro", zero_division=0
    )
    weighted = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, average="weighted", zero_division=0
    )
    return {
        "accuracy": _r(accuracy_score(y_true, y_pred)),
        "balanced_accuracy": _r(balanced_accuracy_score(y_true, y_pred)),
        "macro_precision": _r(macro[0]),
        "macro_recall": _r(macro[1]),
        "macro_f1": _r(macro[2]),
        "weighted_f1": _r(weighted[2]),
        "per_class": {
            name: {
                "precision": _r(precision[i]),
                "recall": _r(recall[i]),
                "f1": _r(f1[i]),
                "support": int(support[i]),
            }
            for i, name in enumerate(class_names)
        },
        "confusion_matrix": {
            "labels": class_names,
            "rows_true_cols_predicted": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
        },
    }


def best_f1_threshold(y_true: np.ndarray, scores: np.ndarray) -> float:
    """Score threshold with the highest F1. Call on validation data only."""
    precision, recall, thresholds = precision_recall_curve(y_true, scores)
    if len(thresholds) == 0:
        return 0.5
    denominator = precision[:-1] + recall[:-1]
    f1 = np.divide(
        2 * precision[:-1] * recall[:-1],
        denominator,
        out=np.zeros_like(denominator),
        where=denominator > 0,
    )
    return float(thresholds[int(np.argmax(f1))])


def evaluate_classifier(
    y_true: np.ndarray,
    probabilities: np.ndarray,
    class_names: list[str],
    normal_index: int,
    threshold: float,
) -> dict[str, Any]:
    """Multiclass metrics from argmax, binary metrics from 1 - P(Normal)."""
    y_true = np.asarray(y_true)
    attack_score = 1.0 - probabilities[:, normal_index]
    is_attack = (y_true != normal_index).astype(int)
    return {
        "multiclass": multiclass_metrics(y_true, probabilities.argmax(axis=1), class_names),
        "binary_at_0.5": binary_metrics(is_attack, attack_score, 0.5),
        "binary_at_tuned_threshold": binary_metrics(is_attack, attack_score, threshold),
    }
