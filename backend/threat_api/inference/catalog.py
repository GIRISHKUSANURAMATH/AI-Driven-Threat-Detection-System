"""Read-only information about trained model versions, for the /models endpoints.

Only JSON files are read here (``metadata.json`` and the offline evaluation report);
no model bundle is ever loaded. Only an allowlist of fields is returned, so file
paths, hashes of the source datasets, the training machine's platform string and
other internals never leave the server.
"""

from __future__ import annotations

import json
import logging
import math
from pathlib import Path
from typing import Any

from .provider import (
    MAX_METADATA_BYTES,
    METADATA_FILE,
    VERSION_PATTERN,
    version_folder,
)

logger = logging.getLogger(__name__)

EVALUATION_FILE = "model_evaluation.json"
MAX_EVALUATION_BYTES = 20 * 1_048_576
MAX_LISTED_VERSIONS = 200
EVALUATION_SOURCE = (
    "Offline evaluation from the training run report (UNSW-NB15 partition files). "
    "Lab dataset results; not a measure of performance on other networks."
)


def _read_json(path: Path, limit: int) -> Any | None:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return None


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if math.isfinite(float(value)) else None


def _text(value: Any, limit: int = 64) -> str | None:
    return value[:limit] if isinstance(value, str) else None


def read_metadata(models_dir: Path, version: str) -> tuple[str, dict[str, Any] | None]:
    """(status, metadata) for one version: ok, missing, unreadable or version_mismatch."""
    folder = version_folder(models_dir, version)
    if folder is None:
        return "missing", None
    metadata = _read_json(folder / METADATA_FILE, MAX_METADATA_BYTES)
    if not isinstance(metadata, dict):
        return "unreadable", None
    if metadata.get("version") != version:
        return "version_mismatch", None
    return "ok", metadata


def summarize(version: str, status: str, metadata: dict[str, Any] | None) -> dict[str, Any]:
    meta = metadata or {}
    return {
        "version": version,
        "metadata_status": status,
        "created_at_utc": _text(meta.get("created_at_utc")),
        "selected_model": _text(meta.get("selected_model")),
        "data_source": _text(meta.get("data_source")),
        "test_macro_f1": _number(meta.get("test_macro_f1")),
    }


def list_versions(models_dir: Path) -> list[dict[str, Any]]:
    """Summaries of version folders directly inside models_dir, newest name first."""
    try:
        names = sorted(
            (p.name for p in models_dir.iterdir() if VERSION_PATTERN.fullmatch(p.name)),
            reverse=True,
        )
    except OSError:
        return []
    summaries = []
    for name in names[:MAX_LISTED_VERSIONS]:
        status, metadata = read_metadata(models_dir, name)
        if status == "missing":
            continue  # not a real folder (or a link): not a model version
        summaries.append(summarize(name, status, metadata))
    return summaries


def details(metadata: dict[str, Any]) -> dict[str, Any]:
    """The allowlisted descriptive fields of one version's metadata."""
    raw_split = metadata.get("split_rows")
    split: dict[str, Any] = raw_split if isinstance(raw_split, dict) else {}
    features = metadata.get("input_features")
    columns = metadata.get("model_input_columns")
    dropped = metadata.get("features_dropped_by_selection")
    excluded = metadata.get("excluded_features")

    def names(value: Any) -> list[str]:
        return [v for v in value if isinstance(v, str)][:200] if isinstance(value, list) else []

    return {
        "selection_rule": _text(metadata.get("selection_rule"), 120),
        "attack_threshold": _number(metadata.get("attack_threshold")),
        "anomaly_threshold_percentile": _number(metadata.get("anomaly_threshold_percentile")),
        "class_names": names(metadata.get("class_names")),
        "input_features": names(features),
        "model_input_column_count": len(columns) if isinstance(columns, list) else None,
        "features_dropped_by_selection": names(dropped),
        "excluded_features": names(excluded),
        "training_rows": {
            key: int(value)
            for key, value in split.items()
            if key in ("train_fit_rows", "validation_rows", "test_rows")
            and isinstance(value, int)
            and not isinstance(value, bool)
        },
    }


def evaluation(
    reports_dir: Path, version: str, min_precision: float
) -> dict[str, Any] | None:
    """Offline evaluation summary for ``version``, if the report belongs to it.

    The report file is rewritten by every training run, so it is used only when
    its ``model_version`` equals the requested version.
    """
    report = _read_json(reports_dir / EVALUATION_FILE, MAX_EVALUATION_BYTES)
    if not isinstance(report, dict) or report.get("model_version") != version:
        return None
    selected = report.get("selected_model")
    candidates = report.get("candidates")
    if not isinstance(selected, str) or not isinstance(candidates, dict):
        return None
    candidate = candidates.get(selected)
    if not isinstance(candidate, dict):
        return None
    try:
        validation = candidate["validation"]["multiclass"]
        test = candidate["test"]
        per_class = validation["per_class"]
        binary = test["binary_at_tuned_threshold"]
    except (KeyError, TypeError):
        logger.warning("Evaluation report for %s has an unexpected layout", version)
        return None

    categories = {}
    if not isinstance(per_class, dict) or not isinstance(binary, dict):
        return None
    for name, row in per_class.items():
        if not isinstance(name, str) or not isinstance(row, dict):
            continue
        precision = _number(row.get("precision"))
        categories[name[:64]] = {
            "validation_precision": precision,
            "validation_recall": _number(row.get("recall")),
            "validation_support": int(row["support"])
            if isinstance(row.get("support"), int) and not isinstance(row.get("support"), bool)
            else None,
            "reliability": "unknown"
            if precision is None
            else ("normal" if precision >= min_precision else "low"),
        }
    multiclass = test.get("multiclass", {}) if isinstance(test, dict) else {}
    return {
        "source": EVALUATION_SOURCE,
        "reliability_rule": (
            f"A category is 'low' reliability when its validation precision is below "
            f"{min_precision:g}. It is shown to analysts and never raises alert severity."
        ),
        "validation_macro_f1": _number(validation.get("macro_f1")),
        "test_macro_f1": _number(multiclass.get("macro_f1")),
        "test_accuracy": _number(multiclass.get("accuracy")),
        "test_binary_at_threshold": {
            key: _number(binary.get(key))
            for key in ("threshold", "precision", "recall", "false_positive_rate",
                        "false_negative_rate", "f1", "accuracy", "roc_auc")
        },
        "categories": categories,
        "test_categories": _test_categories(multiclass),
        "test_confusion_matrix": _confusion(multiclass),
    }


MAX_CLASSES = 64


def _test_categories(multiclass: Any) -> dict[str, dict[str, Any]]:
    per_class = multiclass.get("per_class") if isinstance(multiclass, dict) else None
    if not isinstance(per_class, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for name, row in list(per_class.items())[:MAX_CLASSES]:
        if not isinstance(name, str) or not isinstance(row, dict):
            continue
        support = row.get("support")
        out[name[:64]] = {
            "precision": _number(row.get("precision")),
            "recall": _number(row.get("recall")),
            "f1": _number(row.get("f1")),
            "support": support if isinstance(support, int) and not isinstance(support, bool)
            else None,
        }
    return out


def _confusion(multiclass: Any) -> dict[str, Any] | None:
    matrix = multiclass.get("confusion_matrix") if isinstance(multiclass, dict) else None
    if not isinstance(matrix, dict):
        return None
    labels, rows = matrix.get("labels"), matrix.get("rows_true_cols_predicted")
    if not (isinstance(labels, list) and isinstance(rows, list)) or \
            not 0 < len(labels) <= MAX_CLASSES or len(rows) != len(labels):
        return None
    if not all(isinstance(x, str) for x in labels):
        return None
    clean: list[list[int]] = []
    for row in rows:
        if not isinstance(row, list) or len(row) != len(labels) or \
                not all(isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in row):
            return None
        clean.append(row)
    return {"labels": [x[:64] for x in labels], "rows_true_cols_predicted": clean}
