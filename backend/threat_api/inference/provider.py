"""Load the active model once, verify it, and give the API one way to run inference.

The API never touches ``threat_ml`` directly. It holds one ``ModelProvider``:

* ``LoadedModel``      - the active bundle passed every check; ``analyze()`` delegates
                         to ``threat_ml.inference.DetectionEngine.analyze()``.
* ``UnavailableModel`` - nothing loaded yet, or loading was refused; ``analyze()``
                         raises ``ModelUnavailable`` (HTTP 503).

``load_active_model()`` never raises. It reads ``models/current.json`` (never writes
it), validates the version name and folder, loads the bundle with the ML package's
own ``registry.load_bundle()``, checks that the bundle, its ``metadata.json`` and
this code's feature schema agree, and runs a self-test on a fixed synthetic probe.
Any failure gives an ``UnavailableModel`` with a problem code; the API keeps
running without detection.

Results returned to clients carry problem codes and fixed messages only: no file
paths, exception text or library internals. Details go to the server log.

Security: loading a joblib bundle executes code from it. Only folders named like a
version (``YYYYMMDD-HHMMSS-name``) directly inside the configured models folder
are loaded, symbolic links are refused, and no endpoint accepts model uploads.
The models folder must stay writable only by its owner.
"""

from __future__ import annotations

import json
import logging
import math
import numbers
import platform
import re
import threading
import time
import warnings
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Protocol

from ..core.errors import AppError

if TYPE_CHECKING:
    import pandas as pd

logger = logging.getLogger(__name__)

POINTER_FILE = "current.json"
BUNDLE_FILE = "bundle.joblib"
METADATA_FILE = "metadata.json"
VERSION_PATTERN = re.compile(r"[0-9]{8}-[0-9]{6}-[a-z0-9_]{1,40}")
MAX_POINTER_BYTES = 4096
MAX_METADATA_BYTES = 1_048_576
MAX_BUNDLE_BYTES = 2 * 1024**3
PROBE_ROWS = 32
PROBE_SEED = 20261118
# Library versions recorded in metadata["environment"] and compared at load time.
TRACKED_LIBRARIES = ("threat_ml", "numpy", "pandas", "scikit_learn", "xgboost", "joblib")

Status = Literal["not_loaded", "ready", "unavailable", "closed"]

# Problem codes and the fixed, path-free messages shown to administrators.
PROBLEMS: dict[str, str] = {
    "not_loaded": "The model has not been loaded.",
    "disabled": "Loading the model at start-up is turned off.",
    "no_active_model": "No active model is configured (models/current.json is missing).",
    "invalid_pointer": "The active-model pointer (models/current.json) is unreadable.",
    "invalid_version_name": "The active-model pointer names an invalid version.",
    "version_folder_missing": "The active model version's folder was not found.",
    "bundle_missing": "The active model version has no bundle file.",
    "metadata_missing": "The active model version has no metadata file.",
    "metadata_invalid": "The active model's metadata file is unreadable or incomplete.",
    "load_failed": "The model bundle could not be loaded (corrupted or unreadable).",
    "incompatible": "The model bundle is incompatible with this version of the system.",
    "self_test_failed": "The model failed its start-up self-test.",
    "unexpected_error": "An unexpected error occurred while loading the model.",
}

_REQUIRED_METADATA: dict[str, type | tuple[type, ...]] = {
    "version": str,
    "created_at_utc": str,
    "selected_model": str,
    "attack_threshold": (int, float),
    "anomaly_threshold_percentile": (int, float),
    "class_names": list,
    "input_features": list,
    "model_input_columns": list,
    "environment": dict,
}


class ModelUnavailable(AppError):
    def __init__(self) -> None:
        super().__init__(503, "model_unavailable", "The detection model is not available.")


class ModelOutputInvalid(AppError):
    def __init__(self) -> None:
        super().__init__(
            500, "model_output_invalid", "The detection model returned invalid output."
        )


@dataclass(frozen=True)
class Check:
    """One verification step. ``detail`` never contains file paths or secrets."""

    name: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class ModelInfo:
    version: str
    selected_model: str
    created_at_utc: str
    data_source: str
    attack_threshold: float
    anomaly_threshold_percentile: float
    class_names: tuple[str, ...]
    input_features: tuple[str, ...]
    model_input_column_count: int
    environment_differences: tuple[str, ...]
    load_seconds: float
    # Values of proto/service/state seen when the model was trained, after the
    # training normalisation (stripped, lower-case, service "-" -> "none").
    # Empty if they could not be read from the bundle; never blocks loading.
    known_categories: tuple[tuple[str, frozenset[str]], ...] = ()

    def known_values(self, column: str) -> frozenset[str] | None:
        """Known values of one categorical column, or None if unknown."""
        return dict(self.known_categories).get(column)


@dataclass(frozen=True)
class AnalysisOutput:
    """Inference results plus the version of the model that produced them."""

    model_version: str
    results: pd.DataFrame


class ModelProvider(Protocol):
    @property
    def status(self) -> Status: ...
    @property
    def problem(self) -> str | None: ...
    @property
    def info(self) -> ModelInfo | None: ...
    @property
    def checks(self) -> tuple[Check, ...]: ...
    @property
    def ready(self) -> bool: ...
    def analyze(self, flows: pd.DataFrame) -> AnalysisOutput: ...
    def close(self) -> None: ...


@dataclass
class UnavailableModel:
    """No model: every analyze() call is refused with HTTP 503."""

    problem_code: str = "not_loaded"
    check_results: tuple[Check, ...] = ()
    state: Status = "not_loaded"

    @property
    def status(self) -> Status:
        return self.state

    @property
    def problem(self) -> str | None:
        return self.problem_code

    @property
    def info(self) -> ModelInfo | None:
        return None

    @property
    def checks(self) -> tuple[Check, ...]:
        return self.check_results

    @property
    def ready(self) -> bool:
        return False

    def analyze(self, flows: pd.DataFrame) -> AnalysisOutput:
        raise ModelUnavailable()

    def close(self) -> None:
        return None


@dataclass
class LoadedModel:
    """A verified model. Inference calls are serialised with a lock."""

    engine: Any  # threat_ml.inference.DetectionEngine
    model_info: ModelInfo
    check_results: tuple[Check, ...]
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _closed: bool = False

    @property
    def status(self) -> Status:
        return "closed" if self._closed else "ready"

    @property
    def problem(self) -> str | None:
        return "not_loaded" if self._closed else None

    @property
    def info(self) -> ModelInfo | None:
        return None if self._closed else self.model_info

    @property
    def checks(self) -> tuple[Check, ...]:
        return self.check_results

    @property
    def ready(self) -> bool:
        return not self._closed

    def analyze(self, flows: pd.DataFrame) -> AnalysisOutput:
        """Run the detection engine. ``flows`` must hold the 42 feature columns.

        Raises ValueError for missing columns (from the engine), ModelUnavailable
        after close(), and ModelOutputInvalid if the output breaks its contract.
        """
        with self._lock:
            if self._closed:
                raise ModelUnavailable()
            results = self.engine.analyze(flows)
        problem = output_problem(results, len(flows), self.model_info.class_names)
        if problem is not None:
            logger.error("Model %s returned invalid output: %s", self.model_info.version, problem)
            raise ModelOutputInvalid()
        return AnalysisOutput(model_version=self.model_info.version, results=results)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self.engine = None  # release the model's memory


# --- Output contract ---------------------------------------------------------

RESULT_COLUMNS = (
    "verdict",
    "predicted_category",
    "attack_score",
    "category_confidence",
    "anomaly_percentile",
    "is_anomalous",
)
VERDICTS = frozenset({"attack", "suspicious", "benign"})


def output_problem(results: Any, rows: int, class_names: Sequence[str]) -> str | None:
    """Why the engine's output breaks its contract, or None if it is valid."""
    columns = tuple(getattr(results, "columns", ()))
    if columns != RESULT_COLUMNS:
        return f"unexpected columns {columns}"
    if len(results) != rows:
        return f"{len(results)} result rows for {rows} input rows"
    if rows == 0:
        return None
    if not set(results["verdict"]).issubset(VERDICTS):
        return "unknown verdict values"
    if not set(results["predicted_category"]).issubset(set(class_names)):
        return "unknown category values"
    for column, low, high in (
        ("attack_score", 0.0, 1.0),
        ("category_confidence", 0.0, 1.0),
        ("anomaly_percentile", 0.0, 100.0),
    ):
        values = results[column].to_numpy(dtype=float)
        if not all(math.isfinite(v) and low <= v <= high for v in values):
            return f"{column} outside [{low}, {high}] or not finite"
    if str(results["is_anomalous"].dtype) != "bool":
        return "is_anomalous is not boolean"
    return None


# --- Loading -----------------------------------------------------------------


class _Refused(Exception):
    def __init__(self, problem: str, check: str, detail: str) -> None:
        super().__init__(detail)
        self.problem = problem
        self.check = check
        self.detail = detail


def _read_small_json(path: Path, limit: int, problem: str, check: str) -> Any:
    if path.is_symlink() or not path.is_file():
        raise _Refused(problem, check, "file missing or not a regular file")
    if path.stat().st_size > limit:
        raise _Refused(problem, check, f"file larger than {limit} bytes")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        raise _Refused(problem, check, "file is not valid UTF-8 JSON") from None


def read_active_version(models_dir: Path) -> str:
    """The version named by current.json, validated. Raises _Refused otherwise."""
    pointer = models_dir / POINTER_FILE
    if not pointer.exists() and not pointer.is_symlink():
        raise _Refused("no_active_model", "pointer", "current.json not found")
    data = _read_small_json(pointer, MAX_POINTER_BYTES, "invalid_pointer", "pointer")
    version = data.get("version") if isinstance(data, dict) else None
    if not isinstance(version, str):
        raise _Refused("invalid_pointer", "pointer", "no 'version' string in current.json")
    if not VERSION_PATTERN.fullmatch(version):
        raise _Refused("invalid_version_name", "pointer", "version name has an invalid format")
    return version


def active_version_or_none(models_dir: Path) -> str | None:
    try:
        return read_active_version(models_dir)
    except _Refused:
        return None


def version_folder(models_dir: Path, version: str) -> Path | None:
    """The folder of a version if it is a real directory directly inside models_dir."""
    if not VERSION_PATTERN.fullmatch(version):
        return None
    folder = models_dir / version
    if folder.is_symlink() or not folder.is_dir():
        return None
    try:
        if folder.resolve().parent != models_dir.resolve():
            return None
    except OSError:
        return None
    return folder


def _check_metadata(folder: Path, version: str) -> dict[str, Any]:
    metadata = _read_small_json(
        folder / METADATA_FILE, MAX_METADATA_BYTES, "metadata_invalid", "metadata"
    )
    if not isinstance(metadata, dict):
        raise _Refused("metadata_invalid", "metadata", "metadata is not a JSON object")
    for key, kind in _REQUIRED_METADATA.items():
        if not isinstance(metadata.get(key), kind) or isinstance(metadata.get(key), bool):
            raise _Refused("metadata_invalid", "metadata", f"field '{key}' missing or wrong type")
    if metadata["version"] != version:
        raise _Refused("metadata_invalid", "metadata", "metadata version differs from the pointer")
    return metadata


def _load(models_dir: Path, version: str) -> tuple[Any, list[str]]:
    """Load the bundle with the ML package's loader, capturing warnings."""
    from threat_ml.registry import ModelBundle, load_bundle  # imported only when loading

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        try:
            bundle = load_bundle(models_dir, version)
        except Exception as exc:
            logger.error("Loading model %s failed: %s", version, type(exc).__name__)
            raise _Refused("load_failed", "bundle", type(exc).__name__) from None
    names = sorted({w.category.__name__ for w in caught})
    if "InconsistentVersionWarning" in names:
        raise _Refused(
            "incompatible", "bundle", "saved with a different scikit-learn version"
        )
    if not isinstance(bundle, ModelBundle):  # load_bundle checks too
        raise _Refused("load_failed", "bundle", "file does not hold a ModelBundle")
    return bundle, names


def _check_bundle(bundle: Any, metadata: dict[str, Any], version: str) -> list[Check]:
    from threat_ml import schema

    checks: list[Check] = []

    def require(name: str, ok: bool, detail: str) -> None:
        if not ok:
            raise _Refused("incompatible", name, detail)
        checks.append(Check(name, True, detail))

    require("metadata_match", bundle.metadata == metadata,
            "metadata embedded in the bundle equals metadata.json")
    require("version", bundle.version == version, f"bundle version {version}")
    names = bundle.class_names
    require(
        "classes",
        isinstance(names, list)
        and len(names) >= 2
        and all(isinstance(n, str) for n in names)
        and len(set(names)) == len(names)
        and names == metadata["class_names"]
        and isinstance(bundle.normal_index, int)
        and 0 <= bundle.normal_index < len(names)
        and names[bundle.normal_index] == schema.NORMAL_CLASS,
        f"{len(names)} classes, '{schema.NORMAL_CLASS}' at the recorded index",
    )
    threshold = (
        float(bundle.attack_threshold)
        if isinstance(bundle.attack_threshold, numbers.Real)
        else math.nan
    )
    require(
        "attack_threshold",
        math.isfinite(threshold)
        and 0.0 < threshold < 1.0
        and threshold == metadata["attack_threshold"],
        f"attack threshold {threshold:.7f} matches metadata",
    )
    anomaly = bundle.anomaly
    quantiles = getattr(anomaly, "benign_quantiles", None)
    require(
        "anomaly_detector",
        quantiles is not None
        and getattr(quantiles, "shape", None) == (101,)
        and all(math.isfinite(float(q)) for q in quantiles)
        and all(float(a) <= float(b) for a, b in zip(quantiles[:-1], quantiles[1:], strict=True))
        and 0.0 <= float(anomaly.threshold_percentile) <= 100.0
        and float(anomaly.threshold_percentile) == float(metadata["anomaly_threshold_percentile"]),
        f"anomaly threshold percentile {float(anomaly.threshold_percentile):g}",
    )
    require(
        "feature_schema",
        metadata["input_features"] == schema.MODEL_FEATURES,
        f"{len(schema.MODEL_FEATURES)} input features match this system's schema",
    )
    columns = metadata["model_input_columns"]
    classifier = bundle.classifier
    n_in = getattr(classifier, "n_features_in_", len(columns))
    n_classes = len(getattr(classifier, "classes_", names))
    require(
        "classifier",
        callable(getattr(classifier, "predict_proba", None))
        and len(columns) > 0
        and n_in == len(columns)
        and n_classes == len(names),
        f"{type(classifier).__name__}: {len(columns)} model inputs, {n_classes} classes",
    )
    return checks


def environment_differences(recorded: dict[str, Any]) -> list[str]:
    """Library versions that differ from those the model was trained with."""
    import joblib
    import numpy
    import pandas
    import sklearn
    import threat_ml
    import xgboost

    running = {
        "threat_ml": threat_ml.__version__,
        "numpy": numpy.__version__,
        "pandas": pandas.__version__,
        "scikit_learn": sklearn.__version__,
        "xgboost": xgboost.__version__,
        "joblib": joblib.__version__,
    }
    differences = [
        f"{name}: trained with {recorded.get(name)}, running {running[name]}"
        for name in TRACKED_LIBRARIES
        if str(recorded.get(name)) != running[name]
    ]
    trained_python = str(recorded.get("python", ""))
    if trained_python.split(".")[:2] != platform.python_version().split(".")[:2]:
        differences.append(
            f"python: trained with {trained_python}, running {platform.python_version()}"
        )
    return differences


def _self_test(engine: Any, bundle: Any, columns: int) -> Check:
    """Run the engine on a fixed synthetic probe and check the output contract.

    The probe is random synthetic data: this proves the model runs and returns
    well-formed results. It says nothing about detection accuracy.
    """
    from threat_ml import schema
    from threat_ml.data import clean_features
    from threat_ml.synthetic import generate

    probe = generate(PROBE_ROWS, seed=PROBE_SEED)[schema.ALL_FEATURES]
    try:
        cleaned, _ = clean_features(probe)
        width = bundle.preprocessor.transform(cleaned).shape[1]
        first = engine.analyze(probe)
        second = engine.analyze(probe)
    except Exception as exc:
        logger.error("Model self-test raised %s", type(exc).__name__)
        raise _Refused("self_test_failed", "self_test", type(exc).__name__) from None
    if width != columns:
        raise _Refused("self_test_failed", "self_test", f"preprocessor gives {width} columns")
    problem = output_problem(first, PROBE_ROWS, bundle.class_names)
    if problem is not None:
        raise _Refused("self_test_failed", "self_test", problem)
    if not first.equals(second):
        raise _Refused("self_test_failed", "self_test", "results differ between two runs")
    return Check(
        "self_test", True, f"{PROBE_ROWS} synthetic probe rows scored twice, identical results"
    )


def known_categories(bundle: Any) -> tuple[tuple[str, frozenset[str]], ...]:
    """Categorical values the fitted one-hot encoder saw in training (best effort).

    The encoder sits inside a column transformer, which knows the column names;
    the encoder itself only receives an array. Returns () if the layout is not
    the expected one, so callers simply cannot say whether a value is new.
    """
    from threat_ml import schema

    wanted = set(schema.CATEGORICAL_FEATURES)
    found: dict[str, frozenset[str]] = {}
    pending: list[Any] = [bundle.preprocessor]
    visited = 0
    while pending and visited < 200:  # bounded walk over pipelines and column transformers
        node = pending.pop()
        visited += 1
        pending.extend(step for _, step in getattr(node, "steps", ()))
        for _, transformer, columns in getattr(node, "transformers_", ()):
            steps = [s for _, s in getattr(transformer, "steps", ())] or [transformer]
            encoder = next((s for s in steps if type(s).__name__ == "OneHotEncoder"), None)
            if encoder is None or not isinstance(columns, (list, tuple)):
                continue
            for name, values in zip(columns, getattr(encoder, "categories_", ()), strict=False):
                if name in wanted:
                    found[str(name)] = frozenset(str(v) for v in values)
    if set(found) != wanted:
        return ()
    return tuple(sorted(found.items()))


def load_active_model(models_dir: Path) -> ModelProvider:
    """Load and verify the active model. Never raises; see the module docstring."""
    started = time.perf_counter()
    checks: list[Check] = []
    try:
        version = read_active_version(models_dir)
        checks.append(Check("pointer", True, f"active version {version}"))
        folder = version_folder(models_dir, version)
        if folder is None:
            raise _Refused("version_folder_missing", "version_folder", "folder not found")
        bundle_path = folder / BUNDLE_FILE
        if bundle_path.is_symlink() or not bundle_path.is_file():
            raise _Refused("bundle_missing", "bundle", "bundle.joblib not found")
        if bundle_path.stat().st_size > MAX_BUNDLE_BYTES:
            raise _Refused("load_failed", "bundle", "bundle file is unreasonably large")
        if not (folder / METADATA_FILE).exists():
            raise _Refused("metadata_missing", "metadata", "metadata.json not found")
        metadata = _check_metadata(folder, version)
        checks.append(Check("metadata", True, "metadata.json is complete"))
        bundle, warning_names = _load(models_dir, version)
        checks.append(
            Check(
                "bundle",
                True,
                "loaded" + (f" with warnings: {', '.join(warning_names)}" if warning_names else ""),
            )
        )
        checks.extend(_check_bundle(bundle, metadata, version))
        differences = environment_differences(metadata["environment"])
        checks.append(
            Check(
                "environment",
                True,
                "library versions match training"
                if not differences
                else "differs from training: " + "; ".join(differences),
            )
        )
        from threat_ml.inference import DetectionEngine

        engine = DetectionEngine(bundle)
        checks.append(_self_test(engine, bundle, len(metadata["model_input_columns"])))
    except _Refused as refused:
        checks.append(Check(refused.check, False, refused.detail))
        logger.error(
            "Model unavailable (%s): %s check failed: %s",
            refused.problem,
            refused.check,
            refused.detail,
        )
        return UnavailableModel(refused.problem, tuple(checks), "unavailable")
    except Exception as exc:  # anything not anticipated above
        logger.exception("Unexpected error while loading the model")
        checks.append(Check("unexpected", False, type(exc).__name__))
        return UnavailableModel("unexpected_error", tuple(checks), "unavailable")

    seconds = round(time.perf_counter() - started, 2)
    info = ModelInfo(
        version=version,
        selected_model=str(metadata["selected_model"]),
        created_at_utc=str(metadata["created_at_utc"]),
        data_source=str(metadata.get("data_source", "unknown")),
        attack_threshold=float(bundle.attack_threshold),
        anomaly_threshold_percentile=float(bundle.anomaly.threshold_percentile),
        class_names=tuple(bundle.class_names),
        input_features=tuple(metadata["input_features"]),
        model_input_column_count=len(metadata["model_input_columns"]),
        environment_differences=tuple(differences),
        load_seconds=seconds,
        known_categories=known_categories(bundle),
    )
    logger.info("Model ready: %s (%s), loaded in %.1f s", version, info.selected_model, seconds)
    for difference in differences:
        logger.warning("Model environment differs from training: %s", difference)
    return LoadedModel(engine=engine, model_info=info, check_results=tuple(checks))
