"""Training workflow: prepare data, fit candidates, evaluate, select, persist.

Run with ``python -m threat_ml.train``. The test partition is read once per
model for the final numbers and never influences fitting, early stopping,
threshold tuning or model selection - those use the validation split.
"""

from __future__ import annotations

import argparse
import dataclasses
import gc
import json
import logging
import platform
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn
import xgboost

from . import __version__, data, schema
from .anomaly import AnomalyDetector, fit_anomaly_detector
from .config import Paths, TrainingConfig
from .evaluate import (
    SMALL_CLASS_ROWS,
    best_f1_threshold,
    binary_metrics,
    evaluate_classifier,
    evaluate_subset,
)
from .models import DESCRIPTIONS, FITTERS, fit_timed
from .preprocessing import build_preprocessor, feature_names
from .registry import ModelBundle, save_bundle

logger = logging.getLogger("threat_ml.train")

DOWNLOAD_HELP = """
The UNSW-NB15 partition files were not found.

1. Open the official dataset page: https://research.unsw.edu.au/projects/unsw-nb15-dataset
2. Follow its download link and open the folder "CSV Files" > "Training and Testing Sets".
3. Download UNSW_NB15_training-set.csv and UNSW_NB15_testing-set.csv.
4. Put both files in: {raw}

The dataset is free for academic research; see data/README.md for its terms.
"""


def _encode(labels: pd.Series, class_names: list[str]) -> np.ndarray:
    index = {name: i for i, name in enumerate(class_names)}
    unknown = sorted(set(labels) - set(index))
    if unknown:
        raise data.DatasetError(f"Classes absent from training data: {unknown}")
    return labels.map(index).to_numpy(dtype="int64")


def _flag_metrics(is_attack: np.ndarray, flagged: np.ndarray) -> dict[str, Any]:
    """Binary metrics for a yes/no decision that has no ranking score."""
    result = binary_metrics(is_attack, flagged.astype(float), 0.5)
    for key in ("threshold", "roc_auc", "pr_auc"):
        result.pop(key, None)
    return result


DIAGNOSTIC_KEY = "test_diagnostic_no_train_fit_match"
DIAGNOSTIC_LABEL = (
    "DIAGNOSTIC SUBSET - test rows with no feature-identical row in train_fit. "
    "Not a replacement benchmark: the primary result is the full published test partition."
)


DISTINCT_KEY = "test_diagnostic_distinct_feature_rows"
DISTINCT_LABEL = (
    "DIAGNOSTIC SUBSET - one row per distinct feature combination in the test partition "
    "(the first occurrence, with its own label). Not a replacement benchmark: the primary "
    "result is the full published test partition."
)


def _class_counts(y: np.ndarray, class_names: list[str]) -> dict[str, int]:
    return {name: int((y == i).sum()) for i, name in enumerate(class_names)}


def describe_test_evaluations(
    y_test: np.ndarray,
    matched_in_fit: np.ndarray,
    class_names: list[str],
    overlap: dict[str, Any],
    first_occurrence: np.ndarray | None = None,
    ceilings: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Describe the test evaluations: which rows each one scores, and why.

    Built from labels and feature masks only. No model output is involved.
    """
    kept = ~matched_in_fit
    kept_counts = _class_counts(y_test[kept], class_names)
    extra: dict[str, Any] = {}
    if first_occurrence is not None:
        distinct_counts = _class_counts(y_test[first_occurrence], class_names)
        extra["distinct_rows_diagnostic"] = {
            "name": "One row per distinct feature combination in the test partition",
            "label": DISTINCT_LABEL,
            "result_key": DISTINCT_KEY,
            "rows": int(first_occurrence.sum()),
            "rows_excluded": int((~first_occurrence).sum()),
            "class_counts": distinct_counts,
            "class_counts_excluded": _class_counts(y_test[~first_occurrence], class_names),
            "classes_absent": [n for n, c in distinct_counts.items() if c == 0],
            "classes_with_few_rows": {
                n: c for n, c in distinct_counts.items() if 0 < c < SMALL_CLASS_ROWS
            },
            "note": (
                "Where feature-identical test rows carry different labels, the kept row has "
                "the label of the first occurrence in the file."
            ),
        }
    if ceilings is not None:
        extra["label_conflict_ceilings"] = ceilings
    return {
        **extra,
        "feature_identical_definition": data.FEATURE_IDENTICAL_DEFINITION,
        "primary": {
            "name": "Published test partition (all cleaned rows)",
            "result_key": "test",
            "rows": int(len(y_test)),
            "class_counts": _class_counts(y_test, class_names),
        },
        "diagnostic": {
            "name": "Test rows with no feature-identical row in train_fit",
            "label": DIAGNOSTIC_LABEL,
            "result_key": DIAGNOSTIC_KEY,
            "rows": int(kept.sum()),
            "rows_excluded": int(matched_in_fit.sum()),
            "class_counts": kept_counts,
            "class_counts_excluded": _class_counts(y_test[matched_in_fit], class_names),
            "classes_absent": [n for n, c in kept_counts.items() if c == 0],
            "classes_with_few_rows": {
                n: c for n, c in kept_counts.items() if 0 < c < SMALL_CLASS_ROWS
            },
        },
        "validation_overlap": {
            "note": (
                "Reported separately. Validation rows are never fitted on, so test rows "
                "matching only validation stay in the diagnostic subset."
            ),
            **{k: overlap["versus_validation"][k] for k in (
                "shared_feature_groups", "validation_rows_matched", "test_rows_matched",
                "test_rows_matched_share")},
            "test_rows_matched_in_validation_only": overlap["versus_either"][
                "test_rows_matched_in_validation_only"
            ],
        },
    }


def _anomaly_report(
    detector: AnomalyDetector, X: np.ndarray, y: np.ndarray, class_names: list[str], normal: int
) -> dict[str, Any]:
    if len(y) == 0:
        return {"rows": 0, "note": "No rows in this subset; nothing to evaluate."}
    percentile = detector.percentile(X)
    report = binary_metrics((y != normal).astype(int), percentile, detector.threshold_percentile)
    report["rows"] = int(len(y))
    flagged = percentile >= detector.threshold_percentile
    report["flagged_share_by_class"] = {
        name: round(float(flagged[y == i].mean()), 6)
        for i, name in enumerate(class_names)
        if (y == i).any()
    }
    return report


def run_training(
    train_raw: pd.DataFrame,
    test_raw: pd.DataFrame,
    cfg: TrainingConfig,
    *,
    models_dir: Path,
    reports_dir: Path,
    data_source: str,
    source_files: dict[str, Any] | None = None,
    activate: bool = True,
) -> dict[str, Any]:
    """Train, evaluate and save a model bundle with its reports in ``reports_dir``.

    ``activate=False`` saves the bundle without changing ``models_dir/current.json``
    (a candidate; the training command always does this, see threat_ml.promote)."""
    started = time.perf_counter()
    prepared = data.prepare(
        train_raw,
        test_raw,
        seed=cfg.seed,
        validation_fraction=cfg.validation_fraction,
    )
    logger.info("Split sizes: %s", prepared.report["splits"])
    logger.info("Train/test overlap (reported only): %s", prepared.report["train_test_overlap"])

    class_names = sorted(prepared.train_fit[schema.CATEGORY_COLUMN].unique())
    if schema.NORMAL_CLASS not in class_names:
        raise data.DatasetError("Training data contains no benign rows")
    normal = class_names.index(schema.NORMAL_CLASS)
    y_train = _encode(prepared.train_fit[schema.CATEGORY_COLUMN], class_names)
    y_val = _encode(prepared.validation[schema.CATEGORY_COLUMN], class_names)
    y_test = _encode(prepared.test[schema.CATEGORY_COLUMN], class_names)

    # Preprocessing statistics come from the training split only.
    preprocessor = build_preprocessor(
        correlation_threshold=cfg.correlation_threshold,
        min_category_frequency=cfg.min_category_frequency,
    )
    X_train = preprocessor.fit_transform(prepared.train_fit)
    X_val = preprocessor.transform(prepared.validation)
    tick = time.perf_counter()
    X_test = preprocessor.transform(prepared.test)
    transform_seconds = time.perf_counter() - tick
    names = feature_names(preprocessor)
    kept_numeric = [n for n in names if n in schema.MODEL_NUMERIC_FEATURES]
    dropped = [c for c in schema.MODEL_NUMERIC_FEATURES if c not in kept_numeric]
    logger.info("Model input: %d columns; dropped by feature selection: %s", len(names), dropped)

    # Evaluation-only mask: which test rows have a feature-identical row in train_fit.
    # It selects rows for the diagnostic report and is used for nothing else.
    matched_in_fit = data.rows_with_feature_match(prepared.test, prepared.train_fit)
    diagnostic_rows = ~matched_in_fit
    # Evaluation-only mask: the first test row of every distinct feature combination.
    distinct_rows = data.first_occurrence_of_feature_rows(prepared.test)
    test_evaluations = describe_test_evaluations(
        y_test,
        matched_in_fit,
        class_names,
        prepared.report["train_test_overlap"],
        first_occurrence=distinct_rows,
        ceilings=prepared.report["label_conflict_ceilings"],
    )

    candidates: dict[str, dict[str, Any]] = {}
    thresholds: dict[str, float] = {}
    # Only the best model so far (by validation score) stays in memory.
    selected, best_model, best_score, best_test_proba = "", None, -1.0, None
    for name in FITTERS:
        logger.info("Training %s ...", name)
        model, seconds = fit_timed(name, cfg, X_train, y_train, X_val, y_val)
        # --- Decisions: validation data only. Nothing below this block may change them. ---
        val_proba = model.predict_proba(X_val)
        threshold = best_f1_threshold((y_val != normal).astype(int), 1.0 - val_proba[:, normal])
        validation_result = evaluate_classifier(y_val, val_proba, class_names, normal, threshold)
        score = validation_result["multiclass"][cfg.selection_metric]
        is_best = score > best_score
        thresholds[name] = threshold

        # --- Final evaluation on the test partition: reporting only. ---
        tick = time.perf_counter()
        test_proba = model.predict_proba(X_test)
        predict_seconds = time.perf_counter() - tick
        candidates[name] = {
            "description": DESCRIPTIONS[name],
            "training_seconds": round(seconds, 2),
            "inference_ms_per_1000_flows": round(
                (predict_seconds + transform_seconds) / len(X_test) * 1e6, 3
            ),
            "tuned_attack_threshold": round(threshold, 6),
            "validation": validation_result,
            "test": evaluate_classifier(y_test, test_proba, class_names, normal, threshold),
            DIAGNOSTIC_KEY: {
                "label": DIAGNOSTIC_LABEL,
                **evaluate_subset(
                    y_test[diagnostic_rows], test_proba[diagnostic_rows], class_names, normal,
                    threshold,
                ),
            },
            DISTINCT_KEY: {
                "label": DISTINCT_LABEL,
                **evaluate_subset(
                    y_test[distinct_rows], test_proba[distinct_rows], class_names, normal,
                    threshold,
                ),
            },
        }
        if name == "xgboost":
            candidates[name]["boosting_rounds_used"] = int(model.best_iteration) + 1
        logger.info(
            "%s: validation macro-F1 %.4f | test macro-F1 %.4f | %.1fs",
            name,
            candidates[name]["validation"]["multiclass"]["macro_f1"],
            candidates[name]["test"]["multiclass"]["macro_f1"],
            seconds,
        )
        if is_best:
            selected, best_model, best_score, best_test_proba = name, model, score, test_proba
        del model, val_proba, test_proba
        gc.collect()

    assert best_model is not None and best_test_proba is not None
    logger.info("Selected %s on validation %s", selected, cfg.selection_metric)

    logger.info("Training Isolation Forest on benign traffic ...")
    tick = time.perf_counter()
    detector = fit_anomaly_detector(
        X_train[y_train == normal],
        X_val[y_val == normal],
        trees=cfg.iforest_trees,
        benign_quantile=cfg.anomaly_benign_quantile,
        seed=cfg.seed,
        n_jobs=cfg.n_jobs,
    )
    anomaly = {
        "description": "Isolation Forest fitted on benign training flows only (no attack labels).",
        "training_seconds": round(time.perf_counter() - tick, 2),
        "threshold_percentile": detector.threshold_percentile,
        "validation": _anomaly_report(detector, X_val, y_val, class_names, normal),
        "test": _anomaly_report(detector, X_test, y_test, class_names, normal),
        DIAGNOSTIC_KEY: {
            "label": DIAGNOSTIC_LABEL,
            **_anomaly_report(
                detector, X_test[diagnostic_rows], y_test[diagnostic_rows], class_names, normal
            ),
        },
        DISTINCT_KEY: {
            "label": DISTINCT_LABEL,
            **_anomaly_report(
                detector, X_test[distinct_rows], y_test[distinct_rows], class_names, normal
            ),
        },
    }

    test_proba = best_test_proba
    clf_attack = (1.0 - test_proba[:, normal]) >= thresholds[selected]
    is_attack = (y_test != normal).astype(int)
    anomalous = detector.is_anomalous(X_test)
    hybrid = {
        "classifier_only": _flag_metrics(is_attack, clf_attack),
        "classifier_or_anomaly": _flag_metrics(is_attack, clf_attack | anomalous),
        "note": "classifier_or_anomaly counts 'suspicious' verdicts as flagged.",
    }
    unique = ~data.feature_hash(prepared.test).duplicated().to_numpy()
    unique_test = evaluate_classifier(
        y_test[unique], test_proba[unique], class_names, normal, thresholds[selected]
    )

    created = datetime.now(UTC)
    version = f"{created:%Y%m%d-%H%M%S}-{selected}"
    metadata: dict[str, Any] = {
        "version": version,
        "created_at_utc": created.isoformat(timespec="seconds"),
        "data_source": data_source,
        "source_files": source_files or {},
        "selected_model": selected,
        "selection_rule": f"highest validation {cfg.selection_metric}",
        "attack_threshold": thresholds[selected],
        "anomaly_threshold_percentile": detector.threshold_percentile,
        "class_names": class_names,
        "input_features": schema.MODEL_FEATURES,
        "excluded_features": schema.EXCLUDED_FEATURES,
        "features_dropped_by_selection": dropped,
        "model_input_columns": names,
        "config": cfg.to_dict(),
        "split_rows": prepared.report["splits"],
        "test_macro_f1": candidates[selected]["test"]["multiclass"]["macro_f1"],
        "environment": {
            "threat_ml": __version__,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "scikit_learn": sklearn.__version__,
            "xgboost": xgboost.__version__,
            "joblib": joblib.__version__,
        },
    }
    bundle = ModelBundle(
        preprocessor=preprocessor,
        classifier=best_model,
        class_names=class_names,
        normal_index=normal,
        attack_threshold=thresholds[selected],
        anomaly=detector,
        metadata=metadata,
    )
    bundle_dir = save_bundle(bundle, models_dir, activate=activate)

    evaluation = {
        "model_version": version,
        "data_source": data_source,
        "selected_model": selected,
        "test_evaluations": test_evaluations,
        "candidates": candidates,
        "anomaly_detector": anomaly,
        "hybrid_on_test": hybrid,
        "selected_model_on_unique_test_rows": {
            "rows": int(unique.sum()),
            "multiclass": {
                k: unique_test["multiclass"][k] for k in ("accuracy", "macro_f1", "weighted_f1")
            },
            "binary_at_tuned_threshold": unique_test["binary_at_tuned_threshold"],
        },
        "total_seconds": round(time.perf_counter() - started, 1),
    }
    reports_dir.mkdir(parents=True, exist_ok=True)
    _write_json(reports_dir / "dataset_report.json", prepared.report)
    _write_json(reports_dir / "model_evaluation.json", evaluation)
    (reports_dir / "model_comparison.md").write_text(
        render_comparison(evaluation, metadata), encoding="utf-8"
    )
    logger.info("Saved model %s to %s", version, bundle_dir)
    logger.info("Reports written to %s", reports_dir)
    return {"evaluation": evaluation, "metadata": metadata, "dataset_report": prepared.report}


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.2f}%"


def render_comparison(evaluation: dict[str, Any], metadata: dict[str, Any]) -> str:
    """Markdown summary generated from measured results only."""
    lines = [
        "# Model comparison",
        "",
        f"- Model version: `{evaluation['model_version']}`",
        f"- Data source: **{evaluation['data_source']}**",
        f"- Selected model: **{evaluation['selected_model']}** ({metadata['selection_rule']})",
        f"- Rows: {metadata['split_rows']}",
        "",
    ]
    if evaluation["data_source"] != "unsw-nb15":
        lines += ["> SYNTHETIC SMOKE RUN. These numbers are not detection performance.", ""]
    lines += [
        "## Independent test set, 10-class",
        "",
        "| Model | Accuracy | Macro P | Macro R | Macro F1 | Weighted F1 | Train s | ms/1k flows |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for name, result in evaluation["candidates"].items():
        m = result["test"]["multiclass"]
        lines.append(
            f"| {name} | {_pct(m['accuracy'])} | {_pct(m['macro_precision'])} | "
            f"{_pct(m['macro_recall'])} | {_pct(m['macro_f1'])} | {_pct(m['weighted_f1'])} | "
            f"{result['training_seconds']} | {result['inference_ms_per_1000_flows']} |"
        )
    lines += [
        "",
        "## Independent test set, attack vs benign (threshold tuned on validation)",
        "",
        "| Model | Threshold | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    rows = {n: r["test"]["binary_at_tuned_threshold"] for n, r in evaluation["candidates"].items()}
    rows["isolation_forest (unsupervised)"] = evaluation["anomaly_detector"]["test"]
    for name, b in rows.items():
        lines.append(
            f"| {name} | {b['threshold']:.4f} | {_pct(b['precision'])} | {_pct(b['recall'])} | "
            f"{_pct(b['f1'])} | {_pct(b['false_positive_rate'])} | "
            f"{_pct(b['false_negative_rate'])} | {b['roc_auc']} | {b['pr_auc']} |"
        )
    selected = evaluation["candidates"][evaluation["selected_model"]]["test"]["multiclass"]
    lines += [
        "",
        f"## Per-class results on the test set ({evaluation['selected_model']})",
        "",
        "| Class | Precision | Recall | F1 | Support | Flagged by anomaly detector |",
        "|---|---|---|---|---|---|",
    ]
    flagged = evaluation["anomaly_detector"]["test"]["flagged_share_by_class"]
    for name, c in selected["per_class"].items():
        lines.append(
            f"| {name} | {_pct(c['precision'])} | {_pct(c['recall'])} | {_pct(c['f1'])} | "
            f"{c['support']} | {_pct(flagged.get(name))} |"
        )
    lines += _render_diagnostic(evaluation)
    lines += _render_distinct_rows(evaluation)
    lines += _render_ceilings(evaluation)
    hybrid = evaluation["hybrid_on_test"]
    lines += [
        "",
        "## Hybrid decision on the test set",
        "",
        "| Rule | Precision | Recall | F1 | FPR | FNR |",
        "|---|---|---|---|---|---|",
    ]
    for rule in ("classifier_only", "classifier_or_anomaly"):
        h = hybrid[rule]
        lines.append(
            f"| {rule} | {_pct(h['precision'])} | {_pct(h['recall'])} | {_pct(h['f1'])} | "
            f"{_pct(h['false_positive_rate'])} | {_pct(h['false_negative_rate'])} |"
        )
    lines.append("")
    return "\n".join(lines)


def _render_diagnostic(evaluation: dict[str, Any]) -> list[str]:
    info = evaluation["test_evaluations"]
    primary, diagnostic = info["primary"], info["diagnostic"]
    validation = info["validation_overlap"]
    lines = [
        "",
        "## Diagnostic subset: test rows with no feature-identical row in train_fit",
        "",
        f"> {diagnostic['label']}",
        "",
        f"- {info['feature_identical_definition']}",
        f"- Primary evaluation: {primary['rows']} rows. Diagnostic subset: {diagnostic['rows']} "
        f"rows ({diagnostic['rows_excluded']} excluded because they match a train_fit row).",
        f"- Validation overlap, reported separately: {validation['test_rows_matched']} test rows "
        f"match a validation row ({validation['test_rows_matched_in_validation_only']} of them "
        "match validation only and remain in the diagnostic subset).",
        f"- Classes absent from the subset: {diagnostic['classes_absent'] or 'none'}. "
        f"Classes with fewer than {SMALL_CLASS_ROWS} rows: "
        f"{diagnostic['classes_with_few_rows'] or 'none'}.",
        "",
        "| Class | Primary rows | Diagnostic rows | Excluded |",
        "|---|---|---|---|",
    ]
    for name, count in primary["class_counts"].items():
        lines.append(
            f"| {name} | {count} | {diagnostic['class_counts'][name]} | "
            f"{diagnostic['class_counts_excluded'][name]} |"
        )
    if diagnostic["rows"] == 0:
        return lines + ["", "No rows remain in the diagnostic subset, so it was not scored."]
    lines += [
        "",
        "| Model | Accuracy | Macro F1 (present classes) | Weighted F1 | Attack precision | "
        "Attack recall | FPR | FNR |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for name, result in evaluation["candidates"].items():
        d = result[DIAGNOSTIC_KEY]
        m, b = d["multiclass"], d["binary_at_tuned_threshold"]
        lines.append(
            f"| {name} | {_pct(m['accuracy'])} | {_pct(m['macro_f1'])} | {_pct(m['weighted_f1'])} "
            f"| {_pct(b['precision'])} | {_pct(b['recall'])} | {_pct(b['false_positive_rate'])} | "
            f"{_pct(b['false_negative_rate'])} |"
        )
    return lines


def _subset_table(evaluation: dict[str, Any], key: str) -> list[str]:
    lines = [
        "",
        "| Model | Accuracy | Macro F1 (present classes) | Weighted F1 | Attack precision | "
        "Attack recall | FPR | FNR |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for name, result in evaluation["candidates"].items():
        m, b = result[key]["multiclass"], result[key]["binary_at_tuned_threshold"]
        lines.append(
            f"| {name} | {_pct(m['accuracy'])} | {_pct(m['macro_f1'])} | {_pct(m['weighted_f1'])} "
            f"| {_pct(b['precision'])} | {_pct(b['recall'])} | {_pct(b['false_positive_rate'])} | "
            f"{_pct(b['false_negative_rate'])} |"
        )
    return lines


def _render_distinct_rows(evaluation: dict[str, Any]) -> list[str]:
    info = evaluation["test_evaluations"].get("distinct_rows_diagnostic")
    if info is None:
        return []
    lines = [
        "",
        "## Diagnostic subset: distinct test feature rows",
        "",
        f"> {info['label']}",
        "",
        f"- {info['rows']} rows scored; {info['rows_excluded']} repeated rows excluded.",
        f"- {info['note']}",
        f"- Classes absent from the subset: {info['classes_absent'] or 'none'}. "
        f"Classes with fewer than {SMALL_CLASS_ROWS} rows: "
        f"{info['classes_with_few_rows'] or 'none'}.",
        "",
        "| Class | Distinct rows | Repeats excluded |",
        "|---|---|---|",
    ]
    for name, count in info["class_counts"].items():
        lines.append(f"| {name} | {count} | {info['class_counts_excluded'][name]} |")
    if info["rows"] == 0:
        return lines + ["", "No rows remain in this subset, so it was not scored."]
    return lines + _subset_table(evaluation, DISTINCT_KEY)


def _render_ceilings(evaluation: dict[str, Any]) -> list[str]:
    ceilings = evaluation["test_evaluations"].get("label_conflict_ceilings")
    if ceilings is None:
        return []
    lines = [
        "",
        "## Label-conflict ceilings (dataset property, not a model result)",
        "",
        f"- {ceilings['definition']}",
        "",
        "| Rows | Count | Rows in conflicting groups | 10-class accuracy ceiling | "
        "Attack-vs-benign accuracy ceiling |",
        "|---|---|---|---|---|",
    ]
    names = {
        "test": "Test partition (primary evaluation)",
        "test_rows_matching_train_fit": "Test rows with a feature-identical row in train_fit",
        "test_rows_not_matching_train_fit": "Test rows with no such row (diagnostic subset)",
        "validation": "Validation split",
    }
    for key, title in names.items():
        c = ceilings[key]
        if c["rows"] == 0:
            lines.append(f"| {title} | 0 | n/a | n/a | n/a |")
            continue
        lines.append(
            f"| {title} | {c['rows']} | {c['rows_in_conflicting_groups']} | "
            f"{_pct(c['multiclass_accuracy_ceiling'])} | {_pct(c['binary_accuracy_ceiling'])} |"
        )
    lines += [
        "",
        "Share of each class's test rows that sit in a feature group carrying more than one "
        "attack category:",
        "",
        "| Class | Test rows | In conflicting groups | Share |",
        "|---|---|---|---|",
    ]
    for name, row in ceilings["test"].get("per_class", {}).items():
        lines.append(
            f"| {name} | {row['rows']} | {row['rows_in_conflicting_groups']} | "
            f"{_pct(row['share'])} |"
        )
    return lines


def configure_logging(log_file: Path | None) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file, mode="w", encoding="utf-8"))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )


def main(argv: list[str] | None = None) -> int:
    paths = Paths()
    parser = argparse.ArgumentParser(description="Train and evaluate the threat detection models")
    parser.add_argument("--train", type=Path, default=paths.raw_data / "UNSW_NB15_training-set.csv")
    parser.add_argument("--test", type=Path, default=paths.raw_data / "UNSW_NB15_testing-set.csv")
    parser.add_argument("--synthetic", type=int, metavar="ROWS", default=0,
                        help="smoke run on generated data; results go to _synthetic_smoke folders")
    parser.add_argument("--quick", action="store_true", help="small models (tests only)")
    parser.add_argument("--jobs", type=int, default=0, help="worker threads (default: automatic)")
    parser.add_argument("--low-memory", action="store_true",
                        help="smaller Random Forest and 2 threads, for machines short on RAM")
    parser.add_argument("--check-only", action="store_true",
                        help="validate and clean the dataset, write the dataset report, then stop")
    args = parser.parse_args(argv)
    cfg = TrainingConfig.quick() if args.quick else TrainingConfig()
    if args.low_memory:
        cfg = dataclasses.replace(cfg, rf_trees=min(cfg.rf_trees, 120), n_jobs=2)
    if args.jobs > 0:
        cfg = dataclasses.replace(cfg, n_jobs=args.jobs)

    if args.synthetic:
        from .synthetic import generate

        configure_logging(paths.logs / "train_synthetic.log")
        logger.warning("SYNTHETIC smoke run: results are not detection performance")
        train_raw = generate(args.synthetic, seed=1)
        test_raw = generate(max(200, args.synthetic // 2), seed=2)
        models_dir = paths.models / "_synthetic_smoke"
        reports_dir = paths.reports / "_synthetic_smoke"
        source, files = "synthetic", {}
    else:
        configure_logging(paths.logs / "train.log")
        if not args.train.is_file() or not args.test.is_file():
            print(DOWNLOAD_HELP.format(raw=paths.raw_data))
            return 2
        logger.info("Reading %s and %s", args.train.name, args.test.name)
        train_raw, test_raw = data.load_csv(args.train), data.load_csv(args.test)
        # A real run never changes the active model or its reports: the new bundle is a
        # candidate in models\<version>\ with its reports in reports\candidates\<version>\.
        # Making it active is a separate, gated step: python -m threat_ml.promote.
        stamp = time.strftime("%Y%m%d-%H%M%S")
        models_dir, source = paths.models, "unsw-nb15"
        reports_dir = paths.reports / "candidates" / f"pending-{stamp}"
        files = {
            p.name: {"sha256": data.sha256_of(p), "bytes": p.stat().st_size}
            for p in (args.train, args.test)
        }
    try:
        if args.check_only:
            if not args.synthetic:
                reports_dir = reports_dir.with_name(reports_dir.name.replace("pending-", "check-"))
            prepared = data.prepare(train_raw, test_raw, seed=cfg.seed,
                                    validation_fraction=cfg.validation_fraction)
            reports_dir.mkdir(parents=True, exist_ok=True)
            check_path = reports_dir / "dataset_report.json"
            _write_json(check_path, prepared.report)
            logger.info("Dataset report written to %s", check_path)
            logger.info("Dataset is valid. Splits: %s", prepared.report["splits"])
            logger.info("Train/test overlap: %s", prepared.report["train_test_overlap"])
            return 0
        result = run_training(train_raw, test_raw, cfg, models_dir=models_dir,
                              reports_dir=reports_dir, data_source=source,
                              source_files=files, activate=bool(args.synthetic))
        if not args.synthetic:
            version = str(result["metadata"]["version"])
            final = reports_dir.with_name(version)
            reports_dir.replace(final)
            logger.info("CANDIDATE saved: models/%s, reports in %s", version, final)
            logger.info("The active model is unchanged. Compare and promote with: "
                        "python -m threat_ml.promote --version %s", version)
    except data.DatasetError as error:
        logger.error("Dataset problem: %s", error)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
