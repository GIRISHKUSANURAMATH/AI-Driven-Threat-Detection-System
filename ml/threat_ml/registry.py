"""Model persistence: versioned bundles on disk plus a pointer to the active one."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
from sklearn.pipeline import Pipeline

from .anomaly import AnomalyDetector

BUNDLE_FILE = "bundle.joblib"
METADATA_FILE = "metadata.json"
POINTER_FILE = "current.json"


class ModelNotFoundError(FileNotFoundError):
    """Raised when no trained model is available."""


@dataclass
class ModelBundle:
    """Everything inference needs, saved as one unit so the parts cannot drift apart."""

    preprocessor: Pipeline
    classifier: Any
    class_names: list[str]
    normal_index: int
    attack_threshold: float
    anomaly: AnomalyDetector
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def version(self) -> str:
        return str(self.metadata.get("version", "unknown"))


def save_bundle(bundle: ModelBundle, models_dir: Path, *, activate: bool = True) -> Path:
    target = models_dir / bundle.version
    target.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, target / BUNDLE_FILE, compress=3)
    (target / METADATA_FILE).write_text(json.dumps(bundle.metadata, indent=2), encoding="utf-8")
    if activate:
        pointer = {"version": bundle.version}
        (models_dir / POINTER_FILE).write_text(json.dumps(pointer, indent=2), encoding="utf-8")
    return target


def load_bundle(models_dir: Path, version: str | None = None) -> ModelBundle:
    """Load a bundle. Only load files this project produced: joblib runs code on load."""
    if version is None:
        pointer = models_dir / POINTER_FILE
        if not pointer.is_file():
            raise ModelNotFoundError(f"No active model in {models_dir}. Train one first.")
        version = str(json.loads(pointer.read_text(encoding="utf-8"))["version"])
    path = models_dir / version / BUNDLE_FILE
    if not path.is_file():
        raise ModelNotFoundError(f"Model bundle not found: {path}")
    bundle = joblib.load(path)
    if not isinstance(bundle, ModelBundle):
        raise TypeError(f"{path} is not a ModelBundle")
    return bundle


def list_versions(models_dir: Path) -> list[dict[str, Any]]:
    versions = []
    for meta in sorted(models_dir.glob(f"*/{METADATA_FILE}")):
        versions.append(json.loads(meta.read_text(encoding="utf-8")))
    return versions
