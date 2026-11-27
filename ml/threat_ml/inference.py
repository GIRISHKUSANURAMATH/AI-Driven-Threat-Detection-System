"""Inference engine: turns flow records into detection results."""

from __future__ import annotations

import numpy as np
import pandas as pd

from . import schema
from .data import clean_features
from .registry import ModelBundle

VERDICT_BENIGN = "benign"
VERDICT_SUSPICIOUS = "suspicious"
VERDICT_ATTACK = "attack"

RESULT_COLUMNS = [
    "verdict",
    "predicted_category",
    "attack_score",
    "category_confidence",
    "anomaly_percentile",
    "is_anomalous",
]


class DetectionEngine:
    """Hybrid detector combining the supervised classifier and the anomaly detector.

    Verdicts are model predictions, not confirmed incidents:

    * ``attack``     - the classifier's attack score reached the tuned threshold.
    * ``suspicious`` - the classifier saw nothing, but the flow is unusual
                       compared with benign training traffic (possible unknown threat).
    * ``benign``     - neither model flagged the flow.

    ``attack_score`` is 1 - P(Normal) from the classifier. It ranks flows; it is
    not the probability that a real attack happened.
    """

    def __init__(self, bundle: ModelBundle) -> None:
        self.bundle = bundle

    def analyze(self, flows: pd.DataFrame) -> pd.DataFrame:
        missing = [c for c in schema.ALL_FEATURES if c not in flows.columns]
        if missing:
            raise ValueError(f"Missing feature columns: {missing}")
        if flows.empty:
            return pd.DataFrame(columns=RESULT_COLUMNS, index=flows.index)
        bundle = self.bundle
        cleaned, _ = clean_features(flows[schema.ALL_FEATURES])
        features = bundle.preprocessor.transform(cleaned)
        probabilities = bundle.classifier.predict_proba(features)

        attack_score = 1.0 - probabilities[:, bundle.normal_index]
        is_attack = attack_score >= bundle.attack_threshold
        attack_only = probabilities.copy()
        attack_only[:, bundle.normal_index] = -1.0
        best_attack = attack_only.argmax(axis=1)
        names = np.asarray(bundle.class_names, dtype=object)
        category = np.where(is_attack, names[best_attack], schema.NORMAL_CLASS)
        confidence = np.where(
            is_attack,
            probabilities[np.arange(len(probabilities)), best_attack],
            probabilities[:, bundle.normal_index],
        )

        percentile = bundle.anomaly.percentile(features)
        anomalous = percentile >= bundle.anomaly.threshold_percentile
        verdict = np.where(
            is_attack, VERDICT_ATTACK, np.where(anomalous, VERDICT_SUSPICIOUS, VERDICT_BENIGN)
        )
        return pd.DataFrame(
            {
                "verdict": verdict,
                "predicted_category": category,
                "attack_score": np.round(attack_score, 6),
                "category_confidence": np.round(confidence, 6),
                "anomaly_percentile": np.round(percentile, 2),
                "is_anomalous": anomalous,
            },
            index=flows.index,
        )
