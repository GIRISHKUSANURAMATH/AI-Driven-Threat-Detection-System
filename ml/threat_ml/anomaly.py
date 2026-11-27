"""Unsupervised anomaly detection with an Isolation Forest fitted on benign traffic."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import IsolationForest


@dataclass
class AnomalyDetector:
    """Isolation Forest plus the benign reference distribution used to read its scores.

    ``percentile`` answers "this flow looks more unusual than what share of
    benign validation traffic?" on a 0-100 scale, which is easier to act on
    than a raw isolation score.
    """

    model: IsolationForest
    benign_quantiles: np.ndarray  # raw-score quantiles 0..100 of benign validation flows
    threshold_percentile: float

    def raw_score(self, X: np.ndarray) -> np.ndarray:
        return -self.model.score_samples(X)

    def percentile(self, X: np.ndarray) -> np.ndarray:
        return np.interp(self.raw_score(X), self.benign_quantiles, np.arange(101.0))

    def is_anomalous(self, X: np.ndarray) -> np.ndarray:
        return self.percentile(X) >= self.threshold_percentile


def fit_anomaly_detector(
    X_train_benign: np.ndarray,
    X_validation_benign: np.ndarray,
    *,
    trees: int,
    benign_quantile: float,
    seed: int,
    n_jobs: int,
) -> AnomalyDetector:
    if len(X_train_benign) == 0 or len(X_validation_benign) == 0:
        raise ValueError("Anomaly detection needs benign rows in training and validation data")
    model = IsolationForest(n_estimators=trees, random_state=seed, n_jobs=n_jobs)
    model.fit(X_train_benign)
    quantiles = np.quantile(-model.score_samples(X_validation_benign), np.linspace(0, 1, 101))
    # np.interp needs strictly increasing x; nudge ties apart.
    quantiles = np.maximum.accumulate(quantiles + np.arange(101) * 1e-12)
    return AnomalyDetector(model, quantiles, threshold_percentile=benign_quantile * 100.0)
