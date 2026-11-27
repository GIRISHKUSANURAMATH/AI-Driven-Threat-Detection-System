"""The model provider: loading, verification, delegation and every refusal path.

All models here are trained on SYNTHETIC data in a temporary folder (see
conftest.synthetic_model_tree). Their scores mean nothing about detection quality.
"""

from __future__ import annotations

import json
import os
import threading
import warnings
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import pytest
from threat_ml import schema
from threat_ml.inference import DetectionEngine
from threat_ml.registry import load_bundle
from threat_ml.synthetic import generate

from threat_api.inference import provider as provider_module
from threat_api.inference.provider import (
    PROBLEMS,
    RESULT_COLUMNS,
    LoadedModel,
    ModelOutputInvalid,
    ModelUnavailable,
    UnavailableModel,
    load_active_model,
    output_problem,
)

# --- helpers -----------------------------------------------------------------


def tree_state(root: Path) -> list[tuple[str, int, int, str]]:
    return sorted(
        (str(p.relative_to(root)), p.stat().st_size, p.stat().st_mtime_ns, p.read_bytes().hex())
        for p in root.rglob("*")
        if p.is_file()
    )


def flows(rows: int = 25, seed: int = 7) -> pd.DataFrame:
    return generate(rows, seed=seed)[schema.ALL_FEATURES]


def paths(models: Path, version: str) -> tuple[Path, Path, Path]:
    folder = models / version
    return models / "current.json", folder / "bundle.joblib", folder / "metadata.json"


def rewrite(models: Path, version: str, change: Any, *, metadata_too: bool = True) -> None:
    """Load the bundle, apply ``change(bundle)``, save it (and matching metadata)."""
    _, bundle_file, metadata_file = paths(models, version)
    bundle = joblib.load(bundle_file)
    change(bundle)
    joblib.dump(bundle, bundle_file)
    if metadata_too:
        metadata_file.write_text(json.dumps(bundle.metadata), encoding="utf-8")


def refused(models: Path, problem: str, check: str | None = None) -> UnavailableModel:
    result = load_active_model(models)
    assert isinstance(result, UnavailableModel), [c for c in result.checks]
    assert result.status == "unavailable" and not result.ready and result.info is None
    assert result.problem == problem
    assert problem in PROBLEMS
    failed = [c for c in result.checks if not c.passed]
    assert len(failed) == 1 and result.checks[-1] is failed[0]
    if check is not None:
        assert failed[0].name == check
    for item in result.checks:  # details never reveal where the files are
        assert str(models) not in item.detail
        assert "/" not in item.detail and "\\" not in item.detail
    with pytest.raises(ModelUnavailable):
        result.analyze(flows())
    return result


# --- a valid model -----------------------------------------------------------


def test_a_valid_model_loads_and_passes_every_check(model_tree: Path, model_version: str) -> None:
    models = model_tree / "models"
    loaded = load_active_model(models)
    assert isinstance(loaded, LoadedModel)
    assert loaded.status == "ready" and loaded.ready and loaded.problem is None
    names = [c.name for c in loaded.checks]
    assert names == [
        "pointer", "metadata", "bundle", "metadata_match", "version", "classes",
        "attack_threshold", "anomaly_detector", "feature_schema", "classifier",
        "environment", "self_test",
    ]
    assert all(c.passed for c in loaded.checks)
    metadata = json.loads(paths(models, model_version)[2].read_text())
    info = loaded.info
    assert info is not None
    assert info.version == model_version
    assert info.attack_threshold == metadata["attack_threshold"]
    assert list(info.class_names) == metadata["class_names"]
    assert list(info.input_features) == schema.MODEL_FEATURES
    assert info.model_input_column_count == len(metadata["model_input_columns"])
    assert info.environment_differences == ()
    assert info.load_seconds >= 0


def test_loading_never_writes_anything(model_tree: Path) -> None:
    before = tree_state(model_tree)
    load_active_model(model_tree / "models").close()
    assert tree_state(model_tree) == before  # current.json and the bundle untouched


def test_analyze_delegates_to_the_detection_engine_exactly(model_tree: Path) -> None:
    models = model_tree / "models"
    loaded = load_active_model(models)
    batch = flows(40)
    output = loaded.analyze(batch)
    direct = DetectionEngine(load_bundle(models)).analyze(batch)
    pd.testing.assert_frame_equal(output.results, direct)
    assert output.model_version == loaded.info.version  # type: ignore[union-attr]
    assert tuple(output.results.columns) == RESULT_COLUMNS
    assert list(output.results.index) == list(batch.index)


def test_analyze_handles_empty_input_and_rejects_missing_columns(model_tree: Path) -> None:
    loaded = load_active_model(model_tree / "models")
    empty = loaded.analyze(flows().iloc[0:0])
    assert len(empty.results) == 0
    with pytest.raises(ValueError, match="Missing feature columns"):
        loaded.analyze(flows().drop(columns=["proto"]))


def test_concurrent_analysis_is_safe_and_consistent(model_tree: Path) -> None:
    loaded = load_active_model(model_tree / "models")
    batch = flows(30)
    expected = loaded.analyze(batch).results
    results: list[pd.DataFrame] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            results.append(loaded.analyze(batch).results)
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == [] and len(results) == 8
    assert all(result.equals(expected) for result in results)


def test_close_releases_the_model(model_tree: Path) -> None:
    loaded = load_active_model(model_tree / "models")
    assert isinstance(loaded, LoadedModel)
    loaded.close()
    assert loaded.status == "closed" and not loaded.ready and loaded.info is None
    assert loaded.engine is None
    with pytest.raises(ModelUnavailable):
        loaded.analyze(flows())
    loaded.close()  # idempotent


def test_invalid_engine_output_is_refused_at_runtime(
    model_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    loaded = load_active_model(model_tree / "models")
    assert isinstance(loaded, LoadedModel)
    good = loaded.engine.analyze

    def broken(frame: pd.DataFrame) -> pd.DataFrame:
        result = good(frame)
        result["attack_score"] = 7.0
        return result

    monkeypatch.setattr(loaded.engine, "analyze", broken)
    with pytest.raises(ModelOutputInvalid):
        loaded.analyze(flows())


def test_environment_differences_are_reported_but_do_not_block(
    model_tree: Path, model_version: str
) -> None:
    models = model_tree / "models"
    rewrite(models, model_version, lambda b: b.metadata["environment"].update(xgboost="0.0.1"))
    loaded = load_active_model(models)
    assert loaded.ready and loaded.info is not None
    assert loaded.info.environment_differences == ("xgboost: trained with 0.0.1, running 3.2.0",)
    environment = next(c for c in loaded.checks if c.name == "environment")
    assert environment.passed and "0.0.1" in environment.detail


def test_load_warnings_are_recorded(model_tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import threat_ml.registry as registry

    original = registry.load_bundle

    def noisy(models_dir: Path, version: str | None = None) -> Any:
        warnings.warn("old format", DeprecationWarning, stacklevel=1)
        return original(models_dir, version)

    monkeypatch.setattr(registry, "load_bundle", noisy)
    loaded = load_active_model(model_tree / "models")
    assert loaded.ready
    bundle_check = next(c for c in loaded.checks if c.name == "bundle")
    assert bundle_check.detail == "loaded with warnings: DeprecationWarning"


# --- refusals: the pointer -----------------------------------------------------


def test_missing_models_folder(tmp_path: Path) -> None:
    refused(tmp_path / "does not exist", "no_active_model", "pointer")


def test_missing_pointer(model_tree: Path) -> None:
    (model_tree / "models" / "current.json").unlink()
    refused(model_tree / "models", "no_active_model", "pointer")


@pytest.mark.parametrize(
    "content",
    ["not json", "[]", '{"version": 5}', '{"other": "x"}', "\xff\xfe", "{" + " " * 5000 + "}"],
)
def test_unreadable_pointer(model_tree: Path, content: str) -> None:
    (model_tree / "models" / "current.json").write_text(content, encoding="latin-1")
    refused(model_tree / "models", "invalid_pointer", "pointer")


@pytest.mark.parametrize(
    "version",
    ["../outside", "..", "20261112-095831-XGB", "20261112-095831-xgboost/..", "C:\\x",
     "20261112095831xgboost", "", "20261112-095831-" + "a" * 41],
)
def test_pointer_with_an_unsafe_or_invalid_version_name(model_tree: Path, version: str) -> None:
    (model_tree / "models" / "current.json").write_text(json.dumps({"version": version}))
    refused(model_tree / "models", "invalid_version_name", "pointer")


def test_pointer_to_a_missing_version(model_tree: Path) -> None:
    (model_tree / "models" / "current.json").write_text('{"version": "20990101-000000-xgboost"}')
    refused(model_tree / "models", "version_folder_missing", "version_folder")


def test_a_linked_version_folder_is_refused(model_tree: Path, model_version: str) -> None:
    models = model_tree / "models"
    link = models / "20990101-000000-linked"
    try:
        link.symlink_to(models / model_version, target_is_directory=True)
    except OSError:
        pytest.skip("creating symbolic links is not permitted here")
    (models / "current.json").write_text(json.dumps({"version": link.name}))
    refused(models, "version_folder_missing", "version_folder")


# --- refusals: files -------------------------------------------------------------


def test_missing_bundle(model_tree: Path, model_version: str) -> None:
    paths(model_tree / "models", model_version)[1].unlink()
    refused(model_tree / "models", "bundle_missing", "bundle")


def test_missing_metadata(model_tree: Path, model_version: str) -> None:
    paths(model_tree / "models", model_version)[2].unlink()
    refused(model_tree / "models", "metadata_missing", "metadata")


@pytest.mark.parametrize(
    "change",
    [
        lambda m: "not json at all",
        lambda m: json.dumps([m]),
        lambda m: json.dumps({k: v for k, v in m.items() if k != "class_names"}),
        lambda m: json.dumps({**m, "attack_threshold": "0.5"}),
        lambda m: json.dumps({**m, "attack_threshold": True}),
        lambda m: json.dumps({**m, "version": "20990101-000000-other"}),
    ],
    ids=["not-json", "not-object", "missing-field", "wrong-type", "bool-number", "version"],
)
def test_invalid_metadata(model_tree: Path, model_version: str, change: Any) -> None:
    metadata_file = paths(model_tree / "models", model_version)[2]
    metadata = json.loads(metadata_file.read_text())
    metadata_file.write_text(change(metadata))
    refused(model_tree / "models", "metadata_invalid", "metadata")


@pytest.mark.parametrize(
    "content",
    [b"", b"definitely not a joblib file", os.urandom(4096)],
    ids=["empty", "text", "random"],
)
def test_corrupted_bundle(model_tree: Path, model_version: str, content: bytes) -> None:
    paths(model_tree / "models", model_version)[1].write_bytes(content)
    refused(model_tree / "models", "load_failed", "bundle")


def test_truncated_bundle(model_tree: Path, model_version: str) -> None:
    bundle_file = paths(model_tree / "models", model_version)[1]
    data = bundle_file.read_bytes()
    bundle_file.write_bytes(data[: len(data) // 2])
    refused(model_tree / "models", "load_failed", "bundle")


def test_a_bundle_that_is_not_a_model_bundle(model_tree: Path, model_version: str) -> None:
    joblib.dump({"not": "a bundle"}, paths(model_tree / "models", model_version)[1])
    refused(model_tree / "models", "load_failed", "bundle")


def test_a_scikit_learn_version_warning_makes_the_model_incompatible(
    model_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threat_ml.registry as registry
    from sklearn.exceptions import InconsistentVersionWarning

    original = registry.load_bundle

    def mismatched(models_dir: Path, version: str | None = None) -> Any:
        warnings.warn(
            InconsistentVersionWarning(
                estimator_name="Pipeline", current_sklearn_version="1.9.1",
                original_sklearn_version="1.0.0",
            ),
            stacklevel=1,
        )
        return original(models_dir, version)

    monkeypatch.setattr(registry, "load_bundle", mismatched)
    refused(model_tree / "models", "incompatible", "bundle")


# --- refusals: compatibility -------------------------------------------------


def test_metadata_file_that_differs_from_the_bundle(model_tree: Path, model_version: str) -> None:
    metadata_file = paths(model_tree / "models", model_version)[2]
    metadata = json.loads(metadata_file.read_text())
    metadata["attack_threshold"] = 0.123
    metadata_file.write_text(json.dumps(metadata))
    refused(model_tree / "models", "incompatible", "metadata_match")


@pytest.mark.parametrize("threshold", [0.0, 1.0, 1.5, -0.2])
def test_attack_threshold_out_of_range(
    model_tree: Path, model_version: str, threshold: float
) -> None:
    def change(bundle: Any) -> None:
        bundle.attack_threshold = threshold
        bundle.metadata["attack_threshold"] = threshold

    rewrite(model_tree / "models", model_version, change)
    refused(model_tree / "models", "incompatible", "attack_threshold")


@pytest.mark.parametrize(
    "change",
    [
        lambda b: setattr(b, "normal_index", (b.normal_index + 1) % len(b.class_names)),
        lambda b: setattr(b, "normal_index", 99),
        lambda b: (b.class_names.__setitem__(b.normal_index, "Benign"),
                   b.metadata.__setitem__("class_names", list(b.class_names))),
        lambda b: (b.class_names.append(b.class_names[0]),
                   b.metadata.__setitem__("class_names", list(b.class_names))),
        lambda b: b.metadata.__setitem__("class_names", list(reversed(b.class_names))),
    ],
    ids=["normal-index-wrong", "normal-index-out-of-range", "no-normal-class", "duplicate",
         "metadata-order"],
)
def test_inconsistent_classes(model_tree: Path, model_version: str, change: Any) -> None:
    rewrite(model_tree / "models", model_version, change)
    refused(model_tree / "models", "incompatible", "classes")


@pytest.mark.parametrize(
    "change",
    [
        lambda b: setattr(b.anomaly, "threshold_percentile", 150.0),
        lambda b: setattr(b.anomaly, "benign_quantiles", np.arange(50.0)),
        lambda b: setattr(b.anomaly, "benign_quantiles", np.arange(101.0)[::-1].copy()),
        lambda b: b.metadata.__setitem__("anomaly_threshold_percentile", 90.0),
    ],
    ids=["percentile-range", "quantile-count", "quantiles-decreasing", "metadata-differs"],
)
def test_inconsistent_anomaly_detector(model_tree: Path, model_version: str, change: Any) -> None:
    rewrite(model_tree / "models", model_version, change)
    refused(model_tree / "models", "incompatible", "anomaly_detector")


def test_feature_schema_mismatch(model_tree: Path, model_version: str) -> None:
    rewrite(
        model_tree / "models",
        model_version,
        lambda b: b.metadata.__setitem__("input_features", b.metadata["input_features"][:-1]),
    )
    refused(model_tree / "models", "incompatible", "feature_schema")


def test_classifier_input_width_mismatch(model_tree: Path, model_version: str) -> None:
    rewrite(
        model_tree / "models",
        model_version,
        lambda b: b.metadata.__setitem__(
            "model_input_columns", b.metadata["model_input_columns"] + ["extra"]
        ),
    )
    refused(model_tree / "models", "incompatible", "classifier")


def test_classifier_without_probabilities(model_tree: Path, model_version: str) -> None:
    from sklearn.preprocessing import StandardScaler  # has no predict_proba

    def change(bundle: Any) -> None:
        bundle.classifier = StandardScaler()

    rewrite(model_tree / "models", model_version, change, metadata_too=False)
    refused(model_tree / "models", "incompatible", "classifier")


# --- refusals: self-test and unexpected errors --------------------------------


def test_self_test_catches_bad_output(model_tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def wrong(self: Any, frame: pd.DataFrame) -> pd.DataFrame:
        return pd.DataFrame({"verdict": ["attack"] * len(frame)})

    monkeypatch.setattr(DetectionEngine, "analyze", wrong)
    refused(model_tree / "models", "self_test_failed", "self_test")


def test_self_test_catches_nondeterministic_output(
    model_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = DetectionEngine.analyze
    calls = {"n": 0}

    def drifting(self: Any, frame: pd.DataFrame) -> pd.DataFrame:
        result = original(self, frame)
        calls["n"] += 1
        result["attack_score"] = (result["attack_score"] * 0.5 * calls["n"]).clip(0, 1)
        return result

    monkeypatch.setattr(DetectionEngine, "analyze", drifting)
    refused(model_tree / "models", "self_test_failed", "self_test")


def test_self_test_catches_engine_exceptions(
    model_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(self: Any, frame: pd.DataFrame) -> pd.DataFrame:
        raise RuntimeError("secret internal detail /home/x")

    monkeypatch.setattr(DetectionEngine, "analyze", explode)
    result = refused(model_tree / "models", "self_test_failed", "self_test")
    assert result.checks[-1].detail == "RuntimeError"  # no message text


def test_unexpected_errors_never_escape(
    model_tree: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def explode(recorded: Any) -> list[str]:
        raise RuntimeError("boom")

    monkeypatch.setattr(provider_module, "environment_differences", explode)
    result = refused(model_tree / "models", "unexpected_error", "unexpected")
    assert result.checks[-1].detail == "RuntimeError"
    assert "Unexpected error while loading the model" in caplog.text


# --- output contract -----------------------------------------------------------


def _good_output(rows: int = 3) -> pd.DataFrame:
    return pd.DataFrame(
        {
            "verdict": ["attack", "benign", "suspicious"][:rows],
            "predicted_category": ["DoS", "Normal", "Normal"][:rows],
            "attack_score": [0.9, 0.1, 0.2][:rows],
            "category_confidence": [0.8, 0.9, 0.7][:rows],
            "anomaly_percentile": [50.0, 10.0, 99.0][:rows],
            "is_anomalous": [False, False, True][:rows],
        }
    )


CLASSES = ("DoS", "Normal")


def test_valid_output_passes() -> None:
    assert output_problem(_good_output(), 3, CLASSES) is None
    assert output_problem(_good_output().iloc[0:0], 0, CLASSES) is None


@pytest.mark.parametrize(
    ("change", "fragment"),
    [
        (lambda f: f.drop(columns=["is_anomalous"]), "columns"),
        (lambda f: f[list(reversed(f.columns))], "columns"),
        (lambda f: f.iloc[:2], "result rows"),
        (lambda f: f.assign(verdict=["attack", "maybe", "benign"]), "verdict"),
        (lambda f: f.assign(predicted_category=["DoS", "Worms", "Normal"]), "category"),
        (lambda f: f.assign(attack_score=[0.1, 1.5, 0.2]), "attack_score"),
        (lambda f: f.assign(attack_score=[0.1, float("nan"), 0.2]), "attack_score"),
        (lambda f: f.assign(category_confidence=[-0.1, 0.5, 0.5]), "category_confidence"),
        (lambda f: f.assign(anomaly_percentile=[10.0, 101.0, 5.0]), "anomaly_percentile"),
        (lambda f: f.assign(is_anomalous=[0, 1, 0]), "boolean"),
        (lambda f: "not a frame", "columns"),
    ],
)
def test_invalid_output_is_described(change: Any, fragment: str) -> None:
    problem = output_problem(change(_good_output()), 3, CLASSES)
    assert problem is not None and fragment in problem
