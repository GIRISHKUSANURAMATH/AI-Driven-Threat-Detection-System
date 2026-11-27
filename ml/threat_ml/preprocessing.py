"""Feature preprocessing as a single scikit-learn transformer.

The transformer is fitted on the training split only and then frozen inside
the saved model, so validation, test and live data all pass through exactly
the statistics learned from training data.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

from . import schema


def log1p_non_negative(values: np.ndarray) -> np.ndarray:
    """log(1 + x) with negatives clipped to zero. Tames heavy-tailed flow counters."""
    return np.log1p(np.clip(values, 0.0, None))


class FrameCoercer(BaseEstimator, TransformerMixin):
    """Select the model's input columns and force stable dtypes.

    Lets the saved pipeline accept any DataFrame that has the feature columns,
    whatever dtypes the CSV reader or the API produced.
    """

    def fit(self, X: pd.DataFrame, y: Any = None) -> FrameCoercer:
        self._check(X)
        self.n_features_in_ = len(schema.MODEL_FEATURES)
        return self

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        self._check(X)
        out = pd.DataFrame(index=X.index)
        for column in schema.CATEGORICAL_FEATURES:
            values = X[column].astype(object)
            out[column] = values.where(pd.notna(values), np.nan)
        for column in schema.MODEL_NUMERIC_FEATURES:
            out[column] = pd.to_numeric(X[column], errors="coerce").astype("float64")
        return out

    @staticmethod
    def _check(X: pd.DataFrame) -> None:
        if not isinstance(X, pd.DataFrame):
            raise TypeError("Expected a pandas DataFrame of flow features")
        missing = [c for c in schema.MODEL_FEATURES if c not in X.columns]
        if missing:
            raise ValueError(f"Missing feature columns: {missing}")


class CorrelationFilter(BaseEstimator, TransformerMixin):
    """Unsupervised feature selection for numeric columns.

    Drops constant columns, then drops the later column of any pair whose
    absolute Pearson correlation exceeds the threshold. Uses no labels.
    """

    def __init__(self, threshold: float = 0.98) -> None:
        self.threshold = threshold

    def fit(self, X: np.ndarray, y: Any = None) -> CorrelationFilter:
        data = np.asarray(X, dtype="float64")
        n_columns = data.shape[1]
        varying = data.std(axis=0) > 0
        keep = np.zeros(n_columns, dtype=bool)
        if varying.any():
            idx = np.flatnonzero(varying)
            corr = np.abs(np.corrcoef(data[:, idx], rowvar=False)).reshape(len(idx), len(idx))
            selected: list[int] = []
            for position in range(len(idx)):
                if all(corr[position, other] <= self.threshold for other in selected):
                    selected.append(position)
            keep[idx[selected]] = True
        self.keep_mask_ = keep
        self.n_features_in_ = n_columns
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        return np.asarray(X, dtype="float64")[:, self.keep_mask_]

    def get_feature_names_out(self, input_features: Any = None) -> np.ndarray:
        names = np.asarray(
            input_features
            if input_features is not None
            else [f"x{i}" for i in range(self.n_features_in_)],
            dtype=object,
        )
        return names[self.keep_mask_]


def build_preprocessor(
    *, correlation_threshold: float = 0.98, min_category_frequency: int = 50
) -> Pipeline:
    numeric = Pipeline(
        [
            ("impute", SimpleImputer(strategy="median")),
            ("select", CorrelationFilter(threshold=correlation_threshold)),
            ("log", FunctionTransformer(log1p_non_negative, feature_names_out="one-to-one")),
            ("scale", StandardScaler()),
        ]
    )
    categorical = Pipeline(
        [
            ("impute", SimpleImputer(strategy="constant", fill_value="missing")),
            (
                "encode",
                OneHotEncoder(
                    handle_unknown="infrequent_if_exist",
                    min_frequency=min_category_frequency,
                    sparse_output=False,
                    dtype=np.float64,
                ),
            ),
        ]
    )
    columns = ColumnTransformer(
        [
            ("num", numeric, schema.MODEL_NUMERIC_FEATURES),
            ("cat", categorical, schema.CATEGORICAL_FEATURES),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )
    return Pipeline([("coerce", FrameCoercer()), ("columns", columns)])


def feature_names(preprocessor: Pipeline) -> list[str]:
    return [str(n) for n in preprocessor.named_steps["columns"].get_feature_names_out()]
