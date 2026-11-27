"""Training configuration and project paths."""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _default_jobs() -> int:
    return max(1, min(8, (os.cpu_count() or 2) - 1))


@dataclass(frozen=True)
class Paths:
    root: Path = PROJECT_ROOT

    @property
    def raw_data(self) -> Path:
        return self.root / "data" / "raw"

    @property
    def models(self) -> Path:
        return self.root / "models"

    @property
    def reports(self) -> Path:
        return self.root / "reports"

    @property
    def logs(self) -> Path:
        return self.root / "logs"


@dataclass(frozen=True)
class TrainingConfig:
    seed: int = 42
    validation_fraction: float = 0.2
    # Preprocessing
    correlation_threshold: float = 0.98
    min_category_frequency: int = 50
    # Models
    n_jobs: int = field(default_factory=_default_jobs)
    logreg_max_iter: int = 300
    rf_trees: int = 300
    rf_min_samples_leaf: int = 2
    xgb_rounds: int = 600
    xgb_early_stopping: int = 30
    xgb_max_depth: int = 8
    xgb_learning_rate: float = 0.1
    # Anomaly detection
    iforest_trees: int = 200
    anomaly_benign_quantile: float = 0.95
    # Which validation metric picks the deployed classifier
    selection_metric: str = "macro_f1"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def quick(cls) -> TrainingConfig:
        """Small settings for automated tests. Never used for reported results."""
        return cls(logreg_max_iter=100, rf_trees=30, xgb_rounds=40, xgb_early_stopping=10,
                   iforest_trees=50, min_category_frequency=5, n_jobs=2)
