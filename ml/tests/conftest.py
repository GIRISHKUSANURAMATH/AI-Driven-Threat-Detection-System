from __future__ import annotations

import logging
from collections.abc import Iterator
from pathlib import Path

import pandas as pd
import pytest

from threat_ml.config import Paths, TrainingConfig
from threat_ml.synthetic import generate
from threat_ml.train import run_training


@pytest.fixture(autouse=True)
def isolated_project_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Point the training CLI at a temporary folder so tests never touch the project's logs."""
    monkeypatch.setattr("threat_ml.train.Paths", lambda: Paths(root=tmp_path))
    yield tmp_path
    root = logging.getLogger()
    for handler in [h for h in root.handlers if isinstance(h, logging.FileHandler)]:
        root.removeHandler(handler)
        handler.close()  # release the temporary log file (required on Windows)


@pytest.fixture(scope="session")
def raw_train() -> pd.DataFrame:
    return generate(3000, seed=1)


@pytest.fixture(scope="session")
def raw_test() -> pd.DataFrame:
    return generate(1200, seed=2)


@pytest.fixture(scope="session")
def trained(tmp_path_factory: pytest.TempPathFactory, raw_train, raw_test) -> dict:
    root: Path = tmp_path_factory.mktemp("run")
    result = run_training(
        raw_train, raw_test, TrainingConfig.quick(),
        models_dir=root / "models", reports_dir=root / "reports", data_source="synthetic",
    )
    result["root"] = root
    return result
