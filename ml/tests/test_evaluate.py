from __future__ import annotations

import numpy as np

from threat_ml.evaluate import (
    best_f1_threshold,
    binary_metrics,
    evaluate_subset,
    multiclass_metrics,
    subset_multiclass_metrics,
)
from threat_ml.models import dampened_class_weights


def test_binary_metrics_match_hand_computation():
    y = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    scores = np.array([0.1, 0.2, 0.6, 0.3, 0.9, 0.8, 0.4, 0.7])
    m = binary_metrics(y, scores, 0.5)
    assert m["confusion"] == {"tn": 3, "fp": 1, "fn": 1, "tp": 3}
    assert m["precision"] == 0.75 and m["recall"] == 0.75 and m["f1"] == 0.75
    assert m["false_positive_rate"] == 0.25 and m["false_negative_rate"] == 0.25
    assert m["roc_auc"] == 0.9375


def test_binary_metrics_with_single_class_do_not_crash():
    m = binary_metrics(np.zeros(4), np.array([0.1, 0.2, 0.9, 0.3]), 0.5)
    assert m["roc_auc"] is None and m["false_negative_rate"] is None
    assert m["false_positive_rate"] == 0.25


def test_multiclass_metrics_report_every_class():
    m = multiclass_metrics(np.array([0, 0, 1, 1, 2]), np.array([0, 1, 1, 1, 0]), ["a", "b", "c"])
    assert m["accuracy"] == 0.6
    assert m["per_class"]["c"] == {"precision": 0.0, "recall": 0.0, "f1": 0.0, "support": 1}
    assert m["confusion_matrix"]["rows_true_cols_predicted"] == [[1, 1, 0], [0, 2, 0], [1, 0, 0]]


def test_best_threshold_separates_perfectly_separable_scores():
    y = np.array([0, 0, 0, 1, 1])
    scores = np.array([0.1, 0.2, 0.3, 0.6, 0.9])
    threshold = best_f1_threshold(y, scores)
    assert 0.3 < threshold <= 0.6


def test_dampened_weights_favour_rare_classes_with_mean_one():
    y = np.array([0] * 90 + [1] * 10)
    w = dampened_class_weights(y)
    assert np.isclose(w.mean(), 1.0)
    assert np.isclose(w[-1] / w[0], 3.0)  # sqrt(90 / 10)


def test_subset_metrics_report_absent_classes_instead_of_scoring_them_zero():
    y_true = np.array([0, 0, 0, 1, 1])  # class "c" has no rows
    y_pred = np.array([0, 0, 1, 1, 2])
    m = subset_multiclass_metrics(y_true, y_pred, ["a", "b", "c"])
    assert m["classes_absent"] == ["c"]
    assert m["macro_averaged_over_classes"] == ["a", "b"]
    assert m["per_class"]["c"] == {"precision": None, "recall": None, "f1": None, "support": 0}
    # Macro recall is the mean over present classes only: (2/3 + 1/2) / 2.
    assert abs(m["macro_recall"] - (2 / 3 + 1 / 2) / 2) < 1e-6
    assert m["classes_with_few_rows"] == {"a": 3, "b": 2}


def test_subset_evaluation_handles_empty_and_single_class_subsets():
    names = ["Attack", "Normal"]
    empty = evaluate_subset(np.array([], dtype=int), np.empty((0, 2)), names, 1, 0.5)
    assert empty == {"rows": 0, "note": "No rows in this subset; nothing to evaluate."}
    proba = np.array([[0.9, 0.1], [0.2, 0.8], [0.7, 0.3]])
    only_attacks = evaluate_subset(np.array([0, 0, 0]), proba, names, 1, 0.5)
    assert only_attacks["rows"] == 3
    assert only_attacks["multiclass"]["classes_absent"] == ["Normal"]
    binary = only_attacks["binary_at_tuned_threshold"]
    assert binary["roc_auc"] is None and binary["false_positive_rate"] is None
    assert binary["recall"] == round(2 / 3, 6)
