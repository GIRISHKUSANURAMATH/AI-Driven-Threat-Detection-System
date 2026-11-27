"""Candidate classifiers and how each one is fitted."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from xgboost import XGBClassifier

from .config import TrainingConfig


def dampened_class_weights(y: np.ndarray) -> np.ndarray:
    """Per-row weights proportional to 1/sqrt(class frequency), mean 1.

    Full inverse-frequency weights would give the rarest class (about 100 rows)
    a weight above 100 and make boosting chase noise; the square root is a
    common compromise.
    """
    classes, counts = np.unique(y, return_counts=True)
    weight_of = dict(zip(classes, (len(y) / (len(classes) * counts)) ** 0.5, strict=True))
    weights = np.array([weight_of[label] for label in y], dtype="float64")
    return weights / weights.mean()


def _fit_logreg(cfg: TrainingConfig, X: np.ndarray, y: np.ndarray, Xv: Any, yv: Any) -> Any:
    model = LogisticRegression(
        max_iter=cfg.logreg_max_iter, class_weight="balanced", random_state=cfg.seed
    )
    return model.fit(X, y)


def _fit_random_forest(cfg: TrainingConfig, X: np.ndarray, y: np.ndarray, Xv: Any, yv: Any) -> Any:
    model = RandomForestClassifier(
        n_estimators=cfg.rf_trees,
        min_samples_leaf=cfg.rf_min_samples_leaf,
        class_weight="balanced_subsample",
        n_jobs=cfg.n_jobs,
        random_state=cfg.seed,
    )
    return model.fit(X, y)


def _fit_xgboost(
    cfg: TrainingConfig, X: np.ndarray, y: np.ndarray, Xv: np.ndarray, yv: np.ndarray
) -> Any:
    # Early stopping watches the validation split, never the test set.
    model = XGBClassifier(
        n_estimators=cfg.xgb_rounds,
        learning_rate=cfg.xgb_learning_rate,
        max_depth=cfg.xgb_max_depth,
        subsample=0.8,
        colsample_bytree=0.8,
        tree_method="hist",
        eval_metric="mlogloss",
        early_stopping_rounds=cfg.xgb_early_stopping,
        n_jobs=cfg.n_jobs,
        random_state=cfg.seed,
    )
    return model.fit(
        X, y, sample_weight=dampened_class_weights(y), eval_set=[(Xv, yv)], verbose=False
    )


FITTERS: dict[str, Callable[..., Any]] = {
    "logistic_regression": _fit_logreg,
    "random_forest": _fit_random_forest,
    "xgboost": _fit_xgboost,
}

DESCRIPTIONS: dict[str, str] = {
    "logistic_regression": "Linear baseline; shows how much the tree models add.",
    "random_forest": "Bagged trees; robust default for tabular flow features.",
    "xgboost": "Gradient-boosted trees with early stopping on the validation split.",
}


def fit_timed(
    name: str, cfg: TrainingConfig, X: np.ndarray, y: np.ndarray, Xv: np.ndarray, yv: np.ndarray
) -> tuple[Any, float]:
    started = time.perf_counter()
    model = FITTERS[name](cfg, X, y, Xv, yv)
    return model, time.perf_counter() - started
