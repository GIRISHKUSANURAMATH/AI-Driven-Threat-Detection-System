"""Round 1 controlled experiments on training weights, TTL features and a binary classifier.

Run with ``python -m threat_ml.experiments``. The round is a pre-registered comparison:
its configuration is frozen in ``plan.json`` before any model is fitted, the selection
is frozen in ``selection.json`` before the test partition is opened, and every variant
is reported whether or not it helped.

Execution order (see ``run_round``):

1. ``plan.json``      - training CSV hash, seed, variant definitions. Nothing about test data.
2. Training stage     - split, preprocessing and fits use the training CSV only.
3. Baseline gate      - E0 must reproduce the stored XGBoost baseline, or the run stops.
4. ``selection.json`` - validation results and the selected variant. Deterministic bytes.
5. Test stage         - only now is the test CSV opened, hashed and scored.
6. ``results.json`` / ``results.md``.

This module never saves a model bundle and never writes outside its own output folder.
The existing training workflow (``train.py`` and the modules it uses) is not modified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import platform
import sys
import time
from dataclasses import dataclass, fields
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn
import xgboost
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.pipeline import Pipeline
from xgboost import XGBClassifier

from . import __version__, data, schema
from .config import Paths, TrainingConfig
from .evaluate import (
    SMALL_CLASS_ROWS,
    best_f1_threshold,
    binary_metrics,
    evaluate_classifier,
    evaluate_subset,
)
from .models import dampened_class_weights
from .preprocessing import CorrelationFilter, build_preprocessor, feature_names

logger = logging.getLogger("threat_ml.experiments")

ROUND_NAME = "round1"
TTL_FEATURES: tuple[str, ...] = ("sttl", "dttl", "ct_state_ttl")
BASELINE_ID = "E0"
BASELINE_SOURCE_FILES = (
    "train.py", "data.py", "models.py", "preprocessing.py", "evaluate.py", "config.py",
    "schema.py",
)  # fmt: skip
POINTER_FILE = "current.json"

DISCLOSURE = (
    "DISCLOSURE: the hypotheses tested in this round were formed after inspecting the first "
    "model's confusion matrices on the published test partition and the benign traffic in "
    "that partition. The test results below are therefore not a blind confirmation. Models "
    "were selected on validation data only, the selection was frozen before the test "
    "partition was opened, and every predefined variant is reported, including those that "
    "did not help."
)
E7_NOTE = (
    "E7 is DIAGNOSTIC ONLY. It cannot be selected. Validation data share the training file's "
    "TTL distribution, so validation cannot judge this variant, and choosing it because of its "
    "test result would turn the test partition into a tuning set."
)
E9_NOTE = (
    "E9 is a SEPARATE TRACK. It predicts attack versus benign only, so it is not comparable "
    "on the 10-class metric and cannot be selected in this round."
)


class ExperimentError(RuntimeError):
    """The round cannot proceed safely (integrity check failed, output exists, ...)."""


class BaselineGateError(ExperimentError):
    """E0 did not reproduce the stored baseline, or there is no baseline to compare with."""


@dataclass(frozen=True)
class Variant:
    id: str
    title: str
    target: str  # "multiclass" or "binary"
    weights: str  # see training_weights()
    drop_features: tuple[str, ...]
    selectable: bool
    role: str


VARIANTS: tuple[Variant, ...] = (
    Variant("E0", "Baseline: current dampened class weights", "multiclass", "class_dampened",
            (), True, "control"),
    Variant("E1", "No class weights", "multiclass", "none", (), True, "candidate"),
    Variant("E2", "Full inverse-frequency class weights", "multiclass", "class_balanced",
            (), True, "candidate"),
    Variant("E3", "Repeat-count weights", "multiclass", "repeat", (), True, "candidate"),
    Variant("E4", "Repeat-count x current class weights (exploratory)", "multiclass",
            "repeat_x_class_dampened", (), True, "candidate"),
    Variant("E7", "TTL features removed (diagnostic only)", "multiclass", "class_dampened",
            TTL_FEATURES, False, "diagnostic_only"),
    Variant("E9", "Direct attack-vs-benign classifier (separate track)", "binary", "none",
            (), False, "separate_track"),
)  # fmt: skip
SELECTABLE_IDS: tuple[str, ...] = tuple(v.id for v in VARIANTS if v.selectable)
SELECTION_RULE = (
    "Highest unweighted validation macro-F1 among "
    + ", ".join(SELECTABLE_IDS)
    + "; ties go to the earlier ID."
)


# --------------------------------------------------------------------------- hashing / IO


def sha256_file(path: Path) -> str:
    return data.sha256_of(path)


def canonical_json(payload: Any) -> str:
    return json.dumps(payload, indent=2, sort_keys=True)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _write_new_file(path: Path, text: str) -> str:
    """Write a file that must not exist yet; verify it by reading it back. Returns its hash."""
    if path.exists():
        raise ExperimentError(f"Refusing to overwrite {path}")
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    if path.read_text(encoding="utf-8") != text:
        raise ExperimentError(f"{path} did not read back as written")
    return sha256_text(text)


def _array_hash(values: np.ndarray) -> str:
    return hashlib.sha256(np.round(np.asarray(values, dtype="float64"), 12).tobytes()).hexdigest()


# --------------------------------------------------------------------------- repeat counts


def split_integrity(
    train_fit: pd.DataFrame, validation: pd.DataFrame, training_file_rows: pd.DataFrame
) -> dict[str, int]:
    """Check that every original training row belongs to exactly one side of the split.

    Raises ``ExperimentError`` if a feature group is on both sides, or if an original row
    belongs to neither. Uses the training file only.
    """
    features = schema.MODEL_FEATURES
    combined = pd.concat(
        [train_fit[features], validation[features], training_file_rows[features]],
        ignore_index=True,
    )
    groups = data.feature_group_ids(combined)
    fit_groups = groups[: len(train_fit)]
    validation_groups = groups[len(train_fit) : len(train_fit) + len(validation)]
    raw_groups = groups[len(train_fit) + len(validation) :]
    both = np.intersect1d(fit_groups, validation_groups)
    in_fit = np.isin(raw_groups, fit_groups)
    in_validation = np.isin(raw_groups, validation_groups)
    report = {
        "feature_groups_on_both_sides": int(len(both)),
        "training_file_rows": int(len(training_file_rows)),
        "training_file_rows_in_train_fit_groups": int(in_fit.sum()),
        "training_file_rows_in_validation_groups": int(in_validation.sum()),
        "training_file_rows_in_neither": int((~in_fit & ~in_validation).sum()),
    }
    if report["feature_groups_on_both_sides"] or report["training_file_rows_in_neither"]:
        raise ExperimentError(f"Split integrity check failed: {report}")
    return report


def repeat_counts(rows: pd.DataFrame, training_file_rows: pd.DataFrame) -> np.ndarray:
    """How often each row of ``rows`` occurs in the original training file.

    A row's count is the number of original training-file rows with the same values in
    every ``schema.MODEL_FEATURES`` column AND the same ``attack_cat``. Original rows whose
    feature group does not occur in ``rows`` are discarded before counting, so rows that
    belong to the other side of the split can never contribute.

    Deliberately takes no validation or test argument: call it once with ``train_fit`` for
    training weights and, separately, once with ``validation`` for the report-only score.
    """
    features, label = schema.MODEL_FEATURES, schema.CATEGORY_COLUMN
    combined = pd.concat([rows[features], training_file_rows[features]], ignore_index=True)
    groups = data.feature_group_ids(combined)
    row_groups, raw_groups = groups[: len(rows)], groups[len(rows) :]
    keep = np.isin(raw_groups, row_groups)
    table = pd.DataFrame(
        {"group": raw_groups[keep], "label": training_file_rows[label].to_numpy()[keep]}
    )
    counted = table.groupby(["group", "label"]).size()
    keys = pd.MultiIndex.from_arrays([row_groups, rows[label].to_numpy()])
    counts = counted.reindex(keys).to_numpy(dtype="float64")
    if np.isnan(counts).any():
        missing = int(np.isnan(counts).sum())
        raise ExperimentError(f"{missing} rows have no matching row in the training file")
    return counts


def validation_diagnostic_counts(
    validation: pd.DataFrame, training_file_rows: pd.DataFrame
) -> np.ndarray:
    """REPORT ONLY: repeat counts of validation rows, from validation feature groups only.

    Kept separate from the training-weight calculation. The result feeds the
    frequency-weighted validation score and nothing else.
    """
    return repeat_counts(validation, training_file_rows)


def training_weights(scheme: str, categories: np.ndarray, counts: np.ndarray) -> np.ndarray:
    """Per-row training weights with mean 1. ``categories`` and ``counts`` are train_fit only."""
    categories = np.asarray(categories)
    if scheme == "none":
        weights = np.ones(len(categories), dtype="float64")
    elif scheme == "class_dampened":
        # The baseline's own function, returned as is (it already has mean 1). Dividing by
        # the mean again would change the last bit and E0 would no longer be the baseline.
        return dampened_class_weights(categories)
    elif scheme == "class_balanced":
        names, sizes = np.unique(categories, return_counts=True)
        per_class = dict(zip(names, len(categories) / (len(names) * sizes), strict=True))
        weights = np.array([per_class[name] for name in categories], dtype="float64")
    elif scheme == "repeat":
        weights = np.asarray(counts, dtype="float64").copy()
    elif scheme == "repeat_x_class_dampened":
        weights = np.asarray(counts, dtype="float64") * dampened_class_weights(categories)
    else:
        raise ExperimentError(f"Unknown weight scheme: {scheme}")
    return weights / weights.mean()


def weight_summary(
    weights: np.ndarray, categories: np.ndarray, conflict_rows: np.ndarray
) -> dict[str, Any]:
    total = float(weights.sum())
    per_class = pd.Series(weights).groupby(np.asarray(categories)).sum() / total
    return {
        "sha256": _array_hash(weights),
        "mean": round(float(weights.mean()), 9),
        "min": round(float(weights.min()), 6),
        "max": round(float(weights.max()), 6),
        "effective_sample_size": round(total**2 / float((weights**2).sum()), 1),
        "weight_share_by_class": {str(k): round(float(v), 6) for k, v in per_class.items()},
        "weight_share_in_conflicting_groups": round(float(weights[conflict_rows].sum()) / total, 6),
    }


def conflict_mask(frame: pd.DataFrame) -> np.ndarray:
    """True for rows whose feature group carries more than one attack category."""
    table = pd.DataFrame(
        {
            "group": data.feature_group_ids(frame),
            "label": frame[schema.CATEGORY_COLUMN].to_numpy(),
        }
    )
    labels_per_group = table.groupby("group")["label"].nunique()
    return (table["group"].map(labels_per_group) > 1).to_numpy()


# --------------------------------------------------------------------------- features (E7)


def ttl_removed_columns(
    preprocessor: Pipeline, train_fit: pd.DataFrame, correlation_threshold: float
) -> list[int]:
    """Indices of transformed columns to keep when the three TTL features are removed.

    Removing transformed columns equals removing the raw features only if feature selection
    would have kept the same other features without them. That is verified here on train_fit
    and the run stops if it does not hold.
    """
    names = feature_names(preprocessor)
    missing = [name for name in TTL_FEATURES if names.count(name) != 1]
    if missing:
        raise ExperimentError(f"TTL features not present as single model inputs: {missing}")
    numeric_kept = [n for n in names if n in schema.MODEL_NUMERIC_FEATURES]
    coerced = preprocessor.named_steps["coerce"].transform(train_fit)
    numeric_pipeline = preprocessor.named_steps["columns"].named_transformers_["num"]
    imputed = numeric_pipeline.named_steps["impute"].transform(
        coerced[schema.MODEL_NUMERIC_FEATURES]
    )
    others = [c for c in schema.MODEL_NUMERIC_FEATURES if c not in TTL_FEATURES]
    positions = [schema.MODEL_NUMERIC_FEATURES.index(c) for c in others]
    selector = CorrelationFilter(threshold=correlation_threshold).fit(imputed[:, positions])
    kept_without_ttl = [c for c, keep in zip(others, selector.keep_mask_, strict=True) if keep]
    expected = [n for n in numeric_kept if n not in TTL_FEATURES]
    if kept_without_ttl != expected:
        raise ExperimentError(
            "Removing the TTL features would change feature selection for other columns "
            f"(expected {expected}, got {kept_without_ttl}); E7 is not a clean ablation."
        )
    return [i for i, name in enumerate(names) if name not in TTL_FEATURES]


# --------------------------------------------------------------------------- baseline gate


def load_baseline_reference(
    models_dir: Path, reports_dir: Path
) -> tuple[dict[str, Any] | None, str]:
    """Read the stored baseline (read-only). Returns (reference, reason-if-missing)."""
    pointer = models_dir / POINTER_FILE
    evaluation_path = reports_dir / "model_evaluation.json"
    if not pointer.is_file():
        return None, f"no active model pointer at {pointer}"
    version = str(json.loads(pointer.read_text(encoding="utf-8"))["version"])
    metadata_path = models_dir / version / "metadata.json"
    if not metadata_path.is_file() or not evaluation_path.is_file():
        return None, f"missing {metadata_path} or {evaluation_path}"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    evaluation = json.loads(evaluation_path.read_text(encoding="utf-8"))
    if evaluation.get("model_version") != version:
        return None, "reports/model_evaluation.json does not describe the active model"
    candidate = evaluation.get("candidates", {}).get("xgboost")
    if candidate is None:
        return None, "the stored evaluation has no XGBoost result"
    validation = candidate["validation"]["multiclass"]
    return {
        "model_version": version,
        "config": metadata["config"],
        "source_files": metadata.get("source_files", {}),
        "train_fit_rows": metadata["split_rows"]["train_fit_rows"],
        "validation_rows": metadata["split_rows"]["validation_rows"],
        "model_input_columns": metadata["model_input_columns"],
        "boosting_rounds": candidate.get("boosting_rounds_used"),
        "attack_threshold_6dp": candidate["tuned_attack_threshold"],
        "validation_macro_f1": validation["macro_f1"],
        "validation_confusion_matrix": validation["confusion_matrix"]["rows_true_cols_predicted"],
        "environment": metadata.get("environment", {}),
    }, ""


def config_from_reference(reference: dict[str, Any] | None) -> TrainingConfig:
    """Use the stored baseline's settings (including its thread count) for every variant."""
    if reference is None:
        return TrainingConfig()
    known = {f.name for f in fields(TrainingConfig)}
    return TrainingConfig(**{k: v for k, v in reference["config"].items() if k in known})


def check_baseline(
    reference: dict[str, Any] | None, missing_reason: str, observed: dict[str, Any]
) -> dict[str, Any]:
    """Compare E0 with the stored baseline. Exact match required on every checked item."""
    if reference is None:
        return {"status": "no_reference", "reason": missing_reason, "mismatches": [],
                "observed": observed}  # fmt: skip
    mismatches: list[dict[str, Any]] = []

    def compare(item: str, expected: Any, actual: Any) -> None:
        if expected != actual:
            mismatches.append({"item": item, "stored_baseline": expected, "this_run": actual})

    stored_hash = reference["source_files"].get(observed["training_csv_name"], {}).get("sha256")
    if stored_hash is not None:
        compare("training_csv_sha256", stored_hash, observed["training_csv_sha256"])
    compare("train_fit_rows", reference["train_fit_rows"], observed["train_fit_rows"])
    compare("validation_rows", reference["validation_rows"], observed["validation_rows"])
    compare("model_input_columns", reference["model_input_columns"],
            observed["model_input_columns"])  # fmt: skip
    compare("boosting_rounds", reference["boosting_rounds"], observed["boosting_rounds"])
    compare("attack_threshold_6dp", reference["attack_threshold_6dp"],
            observed["attack_threshold_6dp"])  # fmt: skip
    compare("validation_macro_f1", reference["validation_macro_f1"],
            observed["validation_macro_f1"])  # fmt: skip
    compare("validation_confusion_matrix", reference["validation_confusion_matrix"],
            observed["validation_confusion_matrix"])  # fmt: skip
    environment = {
        key: {"stored_baseline": reference["environment"].get(key), "this_run": value}
        for key, value in observed["environment"].items()
        if reference["environment"].get(key) != value
    }
    return {
        "status": "passed" if not mismatches else "failed",
        "baseline_model_version": reference["model_version"],
        "training_csv_hash_checked": stored_hash is not None,
        "mismatches": mismatches,
        "environment_differences": environment,
        "observed": observed,
    }


# --------------------------------------------------------------------------- fitting


def fit_variant_model(
    cfg: TrainingConfig,
    target: str,
    X: np.ndarray,
    y: np.ndarray,
    weights: np.ndarray,
    X_validation: np.ndarray,
    y_validation: np.ndarray,
) -> XGBClassifier:
    """XGBoost with the baseline's parameters. Early stopping watches unweighted validation."""
    model = XGBClassifier(
        n_estimators=cfg.xgb_rounds,
        learning_rate=cfg.xgb_learning_rate,
        max_depth=cfg.xgb_max_depth,
        subsample=0.8,
        colsample_bytree=0.8,
        tree_method="hist",
        eval_metric="mlogloss" if target == "multiclass" else "logloss",
        early_stopping_rounds=cfg.xgb_early_stopping,
        n_jobs=cfg.n_jobs,
        random_state=cfg.seed,
    )
    return model.fit(
        X, y, sample_weight=weights, eval_set=[(X_validation, y_validation)], verbose=False
    )


def model_parameters(model: XGBClassifier) -> dict[str, Any]:
    wanted = ("n_estimators", "learning_rate", "max_depth", "subsample", "colsample_bytree",
              "tree_method", "eval_metric", "early_stopping_rounds", "n_jobs", "random_state",
              "objective")  # fmt: skip
    parameters = model.get_params()
    return {name: parameters.get(name) for name in wanted}


def _attack_scores(variant: Variant, model: XGBClassifier, X: np.ndarray, normal: int) -> Any:
    probabilities = model.predict_proba(X)
    if variant.target == "binary":
        return probabilities, probabilities[:, 1]
    return probabilities, 1.0 - probabilities[:, normal]


def weighted_validation_report(
    variant: Variant,
    y: np.ndarray,
    probabilities: np.ndarray,
    attack_score: np.ndarray,
    normal: int,
    threshold: float,
    row_weights: np.ndarray,
) -> dict[str, Any]:
    """REPORT ONLY: validation metrics with each row counted as often as it was published."""
    is_attack = (y != normal).astype(int)
    flagged = (attack_score >= threshold).astype(int)
    matrix = confusion_matrix(is_attack, flagged, labels=[0, 1], sample_weight=row_weights)
    (tn, fp), (fn, tp) = matrix
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    report: dict[str, Any] = {
        "rows_represented": round(float(row_weights.sum()), 1),
        "binary_precision": round(float(precision), 6),
        "binary_recall": round(float(recall), 6),
        "binary_false_positive_rate": round(float(fp / (fp + tn)), 6) if (fp + tn) else None,
    }
    if variant.target == "multiclass":
        predicted = probabilities.argmax(axis=1)
        labels = list(range(probabilities.shape[1]))
        macro = precision_recall_fscore_support(
            y, predicted, labels=labels, average="macro", zero_division=0,
            sample_weight=row_weights,
        )  # fmt: skip
        report["macro_f1"] = round(float(macro[2]), 6)
        report["accuracy"] = round(
            float(accuracy_score(y, predicted, sample_weight=row_weights)), 6
        )
    return report


def select_variant(validation_macro_f1: dict[str, float]) -> dict[str, Any]:
    """Pick the variant. Reads unweighted validation macro-F1 of selectable variants only."""
    scores = {vid: validation_macro_f1[vid] for vid in SELECTABLE_IDS}
    selected = max(SELECTABLE_IDS, key=lambda vid: scores[vid])  # max keeps the earliest on ties
    return {
        "selected_variant": selected,
        "rule": SELECTION_RULE,
        "metric": "validation macro-F1 (unweighted)",
        "scores": scores,
        "not_eligible": [v.id for v in VARIANTS if not v.selectable],
    }


# --------------------------------------------------------------------------- stages


@dataclass
class TrainingStage:
    """Everything produced before the test partition is opened."""

    cfg: TrainingConfig
    train_fit: pd.DataFrame
    preprocessor: Pipeline
    class_names: list[str]
    normal_index: int
    models: dict[str, XGBClassifier]
    columns: dict[str, list[int]]
    thresholds: dict[str, float]
    timings: dict[str, float]
    plan_sha256: str
    selection: dict[str, Any]
    selection_sha256: str


def build_plan(train_csv: Path, cfg: TrainingConfig, reference: dict[str, Any] | None,
               allow_baseline_mismatch: bool) -> dict[str, Any]:  # fmt: skip
    package = Path(__file__).resolve().parent
    return {
        "round": ROUND_NAME,
        "disclosure": DISCLOSURE,
        "training_file": {
            "name": train_csv.name,
            "sha256": sha256_file(train_csv),
            "bytes": train_csv.stat().st_size,
        },
        "seed": cfg.seed,
        "validation_fraction": cfg.validation_fraction,
        "training_config": cfg.to_dict(),
        "xgboost_parameters_common": {
            "n_estimators": cfg.xgb_rounds, "learning_rate": cfg.xgb_learning_rate,
            "max_depth": cfg.xgb_max_depth, "subsample": 0.8, "colsample_bytree": 0.8,
            "tree_method": "hist", "early_stopping_rounds": cfg.xgb_early_stopping,
            "early_stopping_data": "validation split, unweighted",
            "n_jobs": cfg.n_jobs, "random_state": cfg.seed,
        },  # fmt: skip
        "threshold_rule": "attack-score threshold with the best F1 on the validation split",
        "selection_rule": SELECTION_RULE,
        "repeat_count_cap": None,
        "frequency_weighted_validation_score": "report only; never used for any decision",
        "variants": [
            {
                "id": v.id, "title": v.title, "target": v.target, "training_weights": v.weights,
                "raw_features_removed": list(v.drop_features),
                "raw_input_features": len(schema.MODEL_FEATURES) - len(v.drop_features),
                "selectable": v.selectable, "role": v.role,
            }
            for v in VARIANTS
        ],  # fmt: skip
        "raw_model_input_features": schema.MODEL_FEATURES,
        "features_excluded_from_all_variants": schema.EXCLUDED_FEATURES,
        "baseline_reference": None if reference is None else {
            key: reference[key]
            for key in ("model_version", "train_fit_rows", "validation_rows", "boosting_rounds",
                        "attack_threshold_6dp", "validation_macro_f1")
        },  # fmt: skip
        "allow_baseline_mismatch": allow_baseline_mismatch,
        "baseline_source_sha256": {
            name: sha256_file(package / name) for name in BASELINE_SOURCE_FILES
        },
        "environment": _environment(),
    }


def _environment() -> dict[str, str]:
    return {
        "threat_ml": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "numpy": np.__version__,
        "pandas": pd.__version__,
        "scikit_learn": sklearn.__version__,
        "xgboost": xgboost.__version__,
        "joblib": joblib.__version__,
    }


def run_training_stage(
    train_csv: Path,
    output_dir: Path,
    *,
    models_dir: Path,
    reports_dir: Path,
    allow_baseline_mismatch: bool = False,
) -> TrainingStage:
    """Stages 1-4. Takes no test path: the test partition cannot influence anything here."""
    reference, missing_reason = load_baseline_reference(models_dir, reports_dir)
    cfg = config_from_reference(reference)
    plan_text = canonical_json(build_plan(train_csv, cfg, reference, allow_baseline_mismatch))
    plan_sha256 = _write_new_file(output_dir / "plan.json", plan_text)
    logger.info("plan.json written (%s)", plan_sha256[:12])

    train_raw = data.load_csv(train_csv)
    train_fit, validation, training_report = data.prepare_training(
        train_raw, seed=cfg.seed, validation_fraction=cfg.validation_fraction
    )
    training_file_rows, _ = data.clean_labelled(train_raw, "training set")
    integrity = split_integrity(train_fit, validation, training_file_rows)

    class_names = sorted(train_fit[schema.CATEGORY_COLUMN].unique())
    if schema.NORMAL_CLASS not in class_names:
        raise data.DatasetError("Training data contains no benign rows")
    normal = class_names.index(schema.NORMAL_CLASS)
    index = {name: i for i, name in enumerate(class_names)}
    train_categories = train_fit[schema.CATEGORY_COLUMN].to_numpy()
    y_train = np.array([index[c] for c in train_categories], dtype="int64")
    y_validation = validation[schema.CATEGORY_COLUMN].map(index).to_numpy(dtype="int64")

    # Training weights: train_fit rows and their own original rows only.
    train_counts = repeat_counts(train_fit, training_file_rows)
    train_conflicts = conflict_mask(train_fit)
    # Report-only diagnostic counts: validation rows and their own original rows only.
    validation_counts = validation_diagnostic_counts(validation, training_file_rows)

    preprocessor = build_preprocessor(
        correlation_threshold=cfg.correlation_threshold,
        min_category_frequency=cfg.min_category_frequency,
    )
    X_train = preprocessor.fit_transform(train_fit)
    X_validation = preprocessor.transform(validation)
    names = feature_names(preprocessor)
    all_columns = list(range(len(names)))

    models: dict[str, XGBClassifier] = {}
    columns: dict[str, list[int]] = {}
    thresholds: dict[str, float] = {}
    timings: dict[str, float] = {}
    records: dict[str, dict[str, Any]] = {}
    report_only: dict[str, dict[str, Any]] = {}
    gate: dict[str, Any] = {}

    for variant in VARIANTS:
        keep = (
            ttl_removed_columns(preprocessor, train_fit, cfg.correlation_threshold)
            if variant.drop_features
            else all_columns
        )
        weights = training_weights(variant.weights, train_categories, train_counts)
        target_train = y_train if variant.target == "multiclass" else (y_train != normal) * 1
        target_validation = (
            y_validation if variant.target == "multiclass" else (y_validation != normal) * 1
        )
        logger.info("Fitting %s: %s", variant.id, variant.title)
        started = time.perf_counter()
        model = fit_variant_model(
            cfg, variant.target, X_train[:, keep], target_train, weights,
            X_validation[:, keep], target_validation,
        )  # fmt: skip
        timings[variant.id] = round(time.perf_counter() - started, 2)

        probabilities, attack_score = _attack_scores(
            variant, model, X_validation[:, keep], normal
        )
        is_attack = (y_validation != normal).astype(int)
        threshold = best_f1_threshold(is_attack, attack_score)
        if variant.target == "multiclass":
            metrics = evaluate_classifier(
                y_validation, probabilities, class_names, normal, threshold
            )
            validation_block: dict[str, Any] = {
                "macro_f1": metrics["multiclass"]["macro_f1"],
                "multiclass": metrics["multiclass"],
                "binary_at_tuned_threshold": metrics["binary_at_tuned_threshold"],
            }
        else:
            validation_block = {
                "macro_f1": None,
                "binary_at_tuned_threshold": binary_metrics(is_attack, attack_score, threshold),
            }
        models[variant.id], columns[variant.id], thresholds[variant.id] = model, keep, threshold
        records[variant.id] = {
            "title": variant.title,
            "role": variant.role,
            "selectable": variant.selectable,
            "target": variant.target,
            "raw_input_features": len(schema.MODEL_FEATURES) - len(variant.drop_features),
            "raw_features_removed": list(variant.drop_features),
            "transformed_input_columns": len(keep),
            "transformed_columns_removed": [names[i] for i in all_columns if i not in keep],
            "xgboost_parameters": model_parameters(model),
            "boosting_rounds": int(model.best_iteration) + 1,
            "attack_threshold": float(threshold),
            "training_weights": weight_summary(weights, train_categories, train_conflicts),
            "validation": validation_block,
        }
        report_only[variant.id] = weighted_validation_report(
            variant, y_validation, probabilities, attack_score, normal, threshold,
            validation_counts,
        )  # fmt: skip
        logger.info(
            "%s: %d rounds, validation macro-F1 %s",
            variant.id, records[variant.id]["boosting_rounds"], validation_block["macro_f1"],
        )  # fmt: skip

        if variant.id == BASELINE_ID:
            observed = {
                "training_csv_name": train_csv.name,
                "training_csv_sha256": sha256_file(train_csv),
                "train_fit_rows": int(len(train_fit)),
                "validation_rows": int(len(validation)),
                "model_input_columns": names,
                "boosting_rounds": records[BASELINE_ID]["boosting_rounds"],
                "attack_threshold_6dp": round(float(threshold), 6),
                "validation_macro_f1": validation_block["macro_f1"],
                "validation_confusion_matrix": validation_block["multiclass"][
                    "confusion_matrix"
                ]["rows_true_cols_predicted"],
                "environment": _environment(),
            }
            gate = check_baseline(reference, missing_reason, observed)
            if gate["status"] != "passed":
                if not allow_baseline_mismatch:
                    _write_new_file(output_dir / "baseline_gate.json", canonical_json(gate))
                    raise BaselineGateError(
                        f"Baseline gate {gate['status']}: E0 does not reproduce the stored "
                        f"baseline. See {output_dir / 'baseline_gate.json'}. No selection was "
                        "made and the test partition was not opened."
                    )
                gate["status"] += "_overridden"
                logger.warning("Baseline gate %s - continuing because the override flag is set",
                               gate["status"])  # fmt: skip
            gate.pop("observed", None)

    selection_decision = select_variant(
        {vid: records[vid]["validation"]["macro_f1"] for vid in SELECTABLE_IDS}
    )
    selection: dict[str, Any] = {
        "round": ROUND_NAME,
        "plan_sha256": plan_sha256,
        "baseline_gate": gate,
        "e0_is_stored_baseline": gate["status"] == "passed",
        "split": {
            "train_fit_rows": int(len(train_fit)),
            "validation_rows": int(len(validation)),
            "integrity": integrity,
            "conflicting_groups_in_training_pool": training_report["split"]["conflicting_groups"],
        },
        "preprocessing": {
            "transformed_input_columns": names,
            "sha256": sha256_text(canonical_json(
                {"columns": names, "correlation_threshold": cfg.correlation_threshold,
                 "min_category_frequency": cfg.min_category_frequency})),
        },  # fmt: skip
        "repeat_counts_train_fit": {
            "original_rows_represented": int(train_counts.sum()),
            "rows_with_count_1": int((train_counts == 1).sum()),
            "maximum": int(train_counts.max()),
            "cap": None,
        },
        "variants": records,
        "selection": selection_decision,
        "report_only": {
            "note": (
                "Frequency-weighted validation scores. Each validation row is weighted by how "
                "often it occurs in the original training file (validation groups only). "
                "Report only: not used for fitting, early stopping, thresholds or selection."
            ),
            "original_rows_represented": int(validation_counts.sum()),
            "frequency_weighted_validation": report_only,
        },
    }
    selection_sha256 = _write_new_file(output_dir / "selection.json", canonical_json(selection))
    logger.info("selection.json written (%s): selected %s", selection_sha256[:12],
                selection_decision["selected_variant"])  # fmt: skip
    return TrainingStage(
        cfg=cfg, train_fit=train_fit, preprocessor=preprocessor, class_names=class_names,
        normal_index=normal, models=models, columns=columns, thresholds=thresholds,
        timings=timings, plan_sha256=plan_sha256, selection=selection,
        selection_sha256=selection_sha256,
    )  # fmt: skip


def load_test_partition(test_csv: Path) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Open, hash and clean the test CSV. Called only after selection.json is on disk."""
    if not test_csv.is_file():
        raise data.DatasetError(f"Dataset file not found: {test_csv}")
    file_info = {
        "name": test_csv.name,
        "sha256": sha256_file(test_csv),
        "bytes": test_csv.stat().st_size,
    }
    test, report = data.clean_labelled(data.load_csv(test_csv), "testing set")
    return test, {**file_info, "rows": int(len(test)), "cleaning": report}


def _subset_binary(y_attack: np.ndarray, score: np.ndarray, threshold: float) -> dict[str, Any]:
    if len(y_attack) == 0:
        return {"rows": 0, "note": "No rows in this subset; nothing to evaluate."}
    return {"rows": int(len(y_attack)),
            "binary_at_tuned_threshold": binary_metrics(y_attack, score, threshold)}  # fmt: skip


def run_test_stage(stage: TrainingStage, test_csv: Path, output_dir: Path) -> dict[str, Any]:
    """Stages 5-6: evaluate every predefined variant on the test partition and report."""
    if not (output_dir / "selection.json").is_file():
        raise ExperimentError("selection.json must exist before the test partition is opened")
    test, test_info = load_test_partition(test_csv)
    index = {name: i for i, name in enumerate(stage.class_names)}
    unknown = sorted(set(test[schema.CATEGORY_COLUMN]) - set(index))
    if unknown:
        raise data.DatasetError(f"Classes absent from training data: {unknown}")
    y_test = test[schema.CATEGORY_COLUMN].map(index).to_numpy(dtype="int64")
    normal = stage.normal_index
    is_attack = (y_test != normal).astype(int)
    matched = data.rows_with_feature_match(test, stage.train_fit)
    distinct = data.first_occurrence_of_feature_rows(test)
    subsets = {
        "test_diagnostic_no_train_fit_match": ~matched,
        "test_diagnostic_distinct_feature_rows": distinct,
    }
    X_test = stage.preprocessor.transform(test)

    def counts(mask: np.ndarray) -> dict[str, int]:
        return {name: int((y_test[mask] == i).sum()) for i, name in enumerate(stage.class_names)}

    results: dict[str, Any] = {}
    for variant in VARIANTS:
        model, keep = stage.models[variant.id], stage.columns[variant.id]
        threshold = stage.thresholds[variant.id]
        probabilities, attack_score = _attack_scores(variant, model, X_test[:, keep], normal)
        entry: dict[str, Any] = {"training_seconds": stage.timings[variant.id]}
        if variant.target == "multiclass":
            entry["test"] = evaluate_classifier(
                y_test, probabilities, stage.class_names, normal, threshold
            )
            for key, mask in subsets.items():
                entry[key] = evaluate_subset(
                    y_test[mask], probabilities[mask], stage.class_names, normal, threshold
                )
        else:
            entry["test"] = {
                "binary_at_0.5": binary_metrics(is_attack, attack_score, 0.5),
                "binary_at_tuned_threshold": binary_metrics(is_attack, attack_score, threshold),
            }
            for key, mask in subsets.items():
                entry[key] = _subset_binary(is_attack[mask], attack_score[mask], threshold)
        results[variant.id] = entry

    full = np.ones(len(y_test), dtype=bool)
    payload: dict[str, Any] = {
        "round": ROUND_NAME,
        "written_at_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "disclosure": DISCLOSURE,
        "plan_sha256": stage.plan_sha256,
        "selection_sha256": stage.selection_sha256,
        "selected_variant": stage.selection["selection"]["selected_variant"],
        "baseline_gate_status": stage.selection["baseline_gate"]["status"],
        "notes": {"E7": E7_NOTE, "E9": E9_NOTE},
        "test_file": test_info,
        "test_evaluations": {
            "feature_identical_definition": data.FEATURE_IDENTICAL_DEFINITION,
            "primary": {"rows": int(len(y_test)), "class_counts": counts(full)},
            "test_diagnostic_no_train_fit_match": {
                "label": "DIAGNOSTIC SUBSET - not a replacement benchmark",
                "rows": int((~matched).sum()),
                "rows_excluded": int(matched.sum()),
                "class_counts": counts(~matched),
            },
            "test_diagnostic_distinct_feature_rows": {
                "label": "DIAGNOSTIC SUBSET - not a replacement benchmark",
                "rows": int(distinct.sum()),
                "rows_excluded": int((~distinct).sum()),
                "class_counts": counts(distinct),
            },
            "small_class_rows": SMALL_CLASS_ROWS,
        },
        "variants": {
            vid: {**stage.selection["variants"][vid], **results[vid]} for vid in results
        },
        "report_only_frequency_weighted_validation": stage.selection["report_only"],
    }
    _write_new_file(output_dir / "results.json", canonical_json(payload))
    _write_new_file(output_dir / "results.md", render_results(payload))
    logger.info("results written to %s", output_dir)
    return payload


# --------------------------------------------------------------------------- report


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.2f}%"


def render_results(payload: dict[str, Any]) -> str:
    variants = payload["variants"]
    selected = payload["selected_variant"]
    gate = payload["baseline_gate_status"]
    lines = [f"# Experiment {payload['round']}: results", "", f"> {payload['disclosure']}", ""]
    if gate != "passed":
        lines += [
            f"> **BASELINE GATE {gate.upper()}.** E0 is NOT the stored baseline in this run, so "
            "comparisons with E0 are not comparisons with the deployed model.",
            "",
        ]
    lines += [
        f"- Baseline gate: **{gate}**",
        f"- Selected on validation: **{selected}** (frozen in `selection.json`, "
        f"sha256 `{payload['selection_sha256'][:16]}...`, before the test file was opened)",
        f"- Test file: `{payload['test_file']['name']}`, sha256 "
        f"`{payload['test_file']['sha256'][:16]}...`, {payload['test_file']['rows']} rows",
        "- All seven predefined variants are reported below.",
        "",
        "## Validation (decisions are made here)",
        "",
        "| ID | Variant | Eligible | Rounds | Macro F1 (selection metric) | Attack recall | FPR | "
        "Macro F1, frequency-weighted (report only) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    weighted = payload["report_only_frequency_weighted_validation"][
        "frequency_weighted_validation"
    ]
    for vid, v in variants.items():
        b = v["validation"]["binary_at_tuned_threshold"]
        lines.append(
            f"| {vid}{' (selected)' if vid == selected else ''} | {v['title']} | "
            f"{'yes' if v['selectable'] else 'no'} | {v['boosting_rounds']} | "
            f"{_pct(v['validation']['macro_f1'])} | {_pct(b['recall'])} | "
            f"{_pct(b['false_positive_rate'])} | {_pct(weighted[vid].get('macro_f1'))} |"
        )
    lines += [
        "",
        "## Test partition, 10-class (primary evaluation, all published rows)",
        "",
        "| ID | Accuracy | Macro F1 | Weighted F1 | DoS F1 | Analysis F1 | Backdoor F1 | "
        "Normal recall |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for vid, v in variants.items():
        if v["target"] != "multiclass":
            continue
        m = v["test"]["multiclass"]
        per = m["per_class"]

        def f1(name: str, per: dict[str, Any] = per) -> str:
            return _pct(per[name]["f1"]) if name in per else "n/a"

        normal_recall = _pct(per["Normal"]["recall"]) if "Normal" in per else "n/a"
        lines.append(
            f"| {vid} | {_pct(m['accuracy'])} | {_pct(m['macro_f1'])} | {_pct(m['weighted_f1'])} "
            f"| {f1('DoS')} | {f1('Analysis')} | {f1('Backdoor')} | {normal_recall} |"
        )
    lines += [
        "",
        "## Test partition, attack vs benign (threshold tuned on validation)",
        "",
        "| ID | Threshold | Precision | Recall | F1 | FPR | FNR | ROC-AUC |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for vid, v in variants.items():
        b = v["test"]["binary_at_tuned_threshold"]
        lines.append(
            f"| {vid} | {b['threshold']:.4f} | {_pct(b['precision'])} | {_pct(b['recall'])} | "
            f"{_pct(b['f1'])} | {_pct(b['false_positive_rate'])} | "
            f"{_pct(b['false_negative_rate'])} | {b['roc_auc']} |"
        )
    for key, title in (
        ("test_diagnostic_no_train_fit_match",
         "Diagnostic subset: test rows with no feature-identical row in train_fit"),
        ("test_diagnostic_distinct_feature_rows",
         "Diagnostic subset: distinct test feature rows"),
    ):  # fmt: skip
        info = payload["test_evaluations"][key]
        lines += [
            "",
            f"## {title}",
            "",
            f"> {info['label']}. {info['rows']} rows scored, {info['rows_excluded']} excluded.",
            "",
            "| ID | Macro F1 (present classes) | Attack precision | Attack recall | FPR |",
            "|---|---|---|---|---|",
        ]
        for vid, v in variants.items():
            subset = v[key]
            if subset.get("rows", 0) == 0:
                lines.append(f"| {vid} | n/a | n/a | n/a | n/a |")
                continue
            b = subset["binary_at_tuned_threshold"]
            macro = subset["multiclass"]["macro_f1"] if "multiclass" in subset else None
            lines.append(
                f"| {vid} | {_pct(macro)} | {_pct(b['precision'])} | {_pct(b['recall'])} | "
                f"{_pct(b['false_positive_rate'])} |"
            )
    lines += [
        "",
        "## E7: TTL features removed (diagnostic only)",
        "",
        f"> {payload['notes']['E7']}",
        "",
        f"- Raw input features: {variants['E0']['raw_input_features']} in E0, "
        f"{variants['E7']['raw_input_features']} in E7 "
        f"(removed: {', '.join(variants['E7']['raw_features_removed'])}).",
        f"- Transformed model input columns: {variants['E0']['transformed_input_columns']} in "
        f"E0, {variants['E7']['transformed_input_columns']} in E7.",
        "",
        "## E9: direct attack-vs-benign classifier (separate track)",
        "",
        f"> {payload['notes']['E9']}",
        "",
        "## Training weights",
        "",
        "| ID | Scheme summary | Max weight | Effective sample size | "
        "Weight in conflicting groups |",
        "|---|---|---|---|---|",
    ]
    for vid, v in variants.items():
        w = v["training_weights"]
        lines.append(
            f"| {vid} | {v['title']} | {w['max']} | {w['effective_sample_size']} | "
            f"{_pct(w['weight_share_in_conflicting_groups'])} |"
        )
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- entry points


def new_output_dir(output_root: Path, stamp: str | None = None) -> Path:
    stamp = stamp or datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    output_dir = output_root / f"{ROUND_NAME}-{stamp}"
    try:
        output_dir.mkdir(parents=True, exist_ok=False)
    except FileExistsError as error:
        raise ExperimentError(f"Output folder already exists: {output_dir}") from error
    return output_dir


def run_round(
    train_csv: Path,
    test_csv: Path,
    *,
    output_root: Path,
    models_dir: Path,
    reports_dir: Path,
    allow_baseline_mismatch: bool = False,
    stamp: str | None = None,
) -> Path:
    """Run the whole round. ``test_csv`` is passed to the test stage only."""
    output_dir = new_output_dir(output_root, stamp)
    handler = logging.FileHandler(output_dir / "experiment.log", mode="x", encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    try:
        stage = run_training_stage(
            train_csv, output_dir, models_dir=models_dir, reports_dir=reports_dir,
            allow_baseline_mismatch=allow_baseline_mismatch,
        )  # fmt: skip
        run_test_stage(stage, test_csv, output_dir)
    finally:
        logger.removeHandler(handler)
        handler.close()
    return output_dir


def main(argv: list[str] | None = None) -> int:
    paths = Paths()
    parser = argparse.ArgumentParser(description="Round 1 controlled experiments (7 XGBoost fits)")
    parser.add_argument("--train", type=Path, default=paths.raw_data / "UNSW_NB15_training-set.csv")
    parser.add_argument("--test", type=Path, default=paths.raw_data / "UNSW_NB15_testing-set.csv")
    parser.add_argument("--allow-baseline-mismatch", action="store_true",
                        help="continue even if E0 does not reproduce the stored baseline; "
                             "the mismatch is recorded in every output")  # fmt: skip
    args = parser.parse_args(argv)
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(console)
    logger.setLevel(logging.INFO)
    try:
        if not args.train.is_file():
            print(f"Training file not found: {args.train}")
            return 2
        output_dir = run_round(
            args.train, args.test, output_root=paths.reports / "experiments",
            models_dir=paths.models, reports_dir=paths.reports,
            allow_baseline_mismatch=args.allow_baseline_mismatch,
        )  # fmt: skip
    except BaselineGateError as error:
        print(f"STOPPED: {error}")
        return 3
    except (ExperimentError, data.DatasetError) as error:
        print(f"STOPPED: {error}")
        return 2
    finally:
        logger.removeHandler(console)
    print(f"Round complete. Results: {output_dir / 'results.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
