"""Dataset loading, validation, cleaning and splitting.

Every step records what it changed in a report dictionary, so the numbers in
the dataset documentation come from the data and not from memory.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from . import schema

logger = logging.getLogger(__name__)


class DatasetError(ValueError):
    """Raised when a file cannot be used as UNSW-NB15 partition data."""


@dataclass
class PreparedData:
    train_fit: pd.DataFrame
    validation: pd.DataFrame
    test: pd.DataFrame
    report: dict[str, Any] = field(default_factory=dict)


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_csv(path: Path) -> pd.DataFrame:
    """Read a partition CSV and normalise its header."""
    if not path.is_file():
        raise DatasetError(f"Dataset file not found: {path}")
    frame = pd.read_csv(path, encoding="utf-8-sig", low_memory=False)
    frame.columns = [str(c).strip().lower().lstrip("\ufeff") for c in frame.columns]
    return frame


def validate_schema(frame: pd.DataFrame, name: str) -> None:
    missing = [c for c in schema.REQUIRED_COLUMNS if c not in frame.columns]
    if missing:
        raise DatasetError(
            f"{name}: missing required columns {missing}. "
            "Expected the UNSW-NB15 training/testing partition format."
        )
    if frame.empty:
        raise DatasetError(f"{name}: file contains no rows")


def clean_features(frame: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, int]]:
    """Normalise feature columns. Safe for unlabelled data, so inference reuses it.

    Unparseable and negative numeric values become missing; the model pipeline
    imputes them with statistics learned from training data only.
    """
    out = frame.copy()
    stats = {"non_numeric_values": 0, "negative_values": 0}
    for column in schema.CATEGORICAL_FEATURES:
        values = out[column].astype("string").str.strip().str.lower()
        values = values.replace({"": pd.NA, "nan": pd.NA})
        if column == "service":
            values = values.replace({"-": "none"})
        out[column] = values.astype(object).where(values.notna(), np.nan)
    for column in schema.NUMERIC_FEATURES:
        before_missing = int(out[column].isna().sum())
        numeric = pd.to_numeric(out[column], errors="coerce").astype("float64")
        numeric = numeric.replace([np.inf, -np.inf], np.nan)
        stats["non_numeric_values"] += int(numeric.isna().sum()) - before_missing
        negative = numeric < 0
        stats["negative_values"] += int(negative.sum())
        out[column] = numeric.mask(negative)
    return out, stats


def clean_labelled(frame: pd.DataFrame, name: str) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Clean one labelled partition and report every row removed."""
    validate_schema(frame, name)
    report: dict[str, Any] = {"rows_raw": int(len(frame))}
    extra = [c for c in frame.columns if c not in schema.REQUIRED_COLUMNS]
    report["dropped_columns"] = extra  # includes the row id, which must never be a feature

    out, stats = clean_features(frame[schema.REQUIRED_COLUMNS])
    report.update(stats)
    report["missing_feature_cells"] = int(out[schema.ALL_FEATURES].isna().sum().sum())

    label = pd.to_numeric(out[schema.LABEL_COLUMN], errors="coerce")
    category = out[schema.CATEGORY_COLUMN].astype("string").str.strip()
    category = category.mask(category == "")
    category = category.where(category.notna() | (label != 0), schema.NORMAL_CLASS)
    mapped = category.str.lower().map(schema.CATEGORY_ALIASES)
    unknown = sorted(set(category[mapped.isna() & category.notna()].tolist()))
    if unknown:
        raise DatasetError(f"{name}: unrecognised attack categories {unknown}")
    out[schema.CATEGORY_COLUMN] = mapped.astype(object)

    valid_label = label.isin([0, 1]) & mapped.notna()
    report["rows_missing_label"] = int((~valid_label).sum())
    consistent = (label == 0) == (mapped == schema.NORMAL_CLASS)
    report["rows_label_category_mismatch"] = int((valid_label & ~consistent).sum())
    out = out[valid_label & consistent].copy()
    out[schema.LABEL_COLUMN] = label[valid_label & consistent].astype("int64")
    out = out.reset_index(drop=True)
    report["rows_clean"] = int(len(out))
    return out, report


def feature_hash(frame: pd.DataFrame) -> pd.Series:
    """Row hash over the model's input features (labels and id excluded)."""
    return pd.util.hash_pandas_object(frame[schema.MODEL_FEATURES], index=False)


def drop_duplicates(frame: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, int]]:
    """Drop exact duplicates (same features and same category).

    Known limitation: this discards how often each row occurred. Where identical
    features carry several categories, the model no longer sees which label was
    the common one. Repeat-count sample weights could restore that; they are
    deliberately not implemented yet and are left as a separate experiment.
    """
    hashes = feature_hash(frame)
    keys = pd.DataFrame({"h": hashes.to_numpy(), "c": frame[schema.CATEGORY_COLUMN].to_numpy()})
    keep = ~keys.duplicated().to_numpy()
    out = frame[keep].reset_index(drop=True)
    kept_hashes = hashes[keep]
    conflicts = int(kept_hashes.duplicated(keep=False).sum())
    return out, {
        "duplicate_rows_removed": int((~keep).sum()),
        "rows_with_conflicting_labels": conflicts,
    }


def feature_group_ids(frame: pd.DataFrame) -> np.ndarray:
    """Exact group id per row: two rows share an id only if every model input feature is equal.

    Uses a real group-by (not a hash), so there is no collision risk. The row id and
    the labels play no part.
    """
    grouped = frame.groupby(schema.MODEL_FEATURES, sort=False, dropna=False)
    return grouped.ngroup().to_numpy()


def group_aware_split(
    frame: pd.DataFrame, *, seed: int, validation_fraction: float
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Split training data so feature-identical rows never straddle train and validation.

    Policy:

    * A *group* is the set of rows with identical model input features.
    * Rows that share features but carry different attack categories ("conflicting
      groups") are all kept with their original labels. Nothing is relabelled or
      dropped: the dataset gives no basis for deciding which label is right. The
      whole group goes to one side of the split.
    * Whole groups are sampled, stratified by one category per group. A conflicting
      group is filed under its rarest category, so scarce classes keep their share.
    * A category with a single group cannot be stratified; that group stays in
      training, and the category is reported as absent from validation.
    * If a category would otherwise exist only in validation, one of its groups is
      moved to training so the model can learn every class it is scored on.

    Only the training partition is used. The test partition never reaches this function.
    """
    groups = feature_group_ids(frame)
    category = frame[schema.CATEGORY_COLUMN].to_numpy()
    sizes = pd.Series(category).value_counts()
    rarity_order = sorted(sizes.index, key=lambda name: (int(sizes[name]), str(name)))
    rank_of = {name: rank for rank, name in enumerate(rarity_order)}

    table = pd.DataFrame({"group": groups, "rank": [rank_of[c] for c in category], "cat": category})
    per_group = table.groupby("group").agg(stratum=("rank", "min"), categories=("cat", "nunique"))
    group_ids = per_group.index.to_numpy()
    strata = per_group["stratum"].to_numpy()

    stratum_sizes = np.bincount(strata, minlength=len(rarity_order))
    splittable = stratum_sizes[strata] >= 2
    single_group_classes = [rarity_order[r] for r in np.flatnonzero(stratum_sizes == 1)]
    try:
        _, validation_groups = train_test_split(
            group_ids[splittable],
            test_size=validation_fraction,
            random_state=seed,
            stratify=strata[splittable],
        )
    except ValueError as error:
        message = f"Too few rows to build a stratified validation split: {error}"
        raise DatasetError(message) from error

    in_validation = np.isin(groups, validation_groups)
    moved: list[str] = []
    for name in sorted(set(category[in_validation]) - set(category[~in_validation])):
        rescue = groups[in_validation & (category == name)].min()
        in_validation[groups == rescue] = False
        moved.append(str(name))

    train_fit = frame[~in_validation].reset_index(drop=True)
    validation = frame[in_validation].reset_index(drop=True)

    conflicting = per_group.index[per_group["categories"] > 1].to_numpy()
    in_conflict = np.isin(groups, conflicting)
    conflict_rows = table[in_conflict]
    mixes_benign = conflict_rows.loc[conflict_rows["cat"] == schema.NORMAL_CLASS, "group"].nunique()
    train_counts = pd.Series(category[~in_validation]).value_counts()
    validation_counts = pd.Series(category[in_validation]).value_counts()
    per_class = {}
    for name in sorted(sizes.index):
        n_train, n_val = int(train_counts.get(name, 0)), int(validation_counts.get(name, 0))
        per_class[str(name)] = {
            "train_fit": n_train,
            "validation": n_val,
            "validation_share": round(n_val / (n_train + n_val), 4),
            "rows_in_conflicting_groups": int((conflict_rows["cat"] == name).sum()),
        }
    report: dict[str, Any] = {
        "strategy": "stratified sampling of whole feature-identical groups",
        "feature_groups": int(len(group_ids)),
        "conflicting_groups": int(len(conflicting)),
        "rows_in_conflicting_groups": int(in_conflict.sum()),
        "conflicting_groups_mixing_benign_and_attack": int(mixes_benign),
        "groups_on_both_sides": int(
            len(np.intersect1d(groups[in_validation], groups[~in_validation]))
        ),
        "validation_row_share": round(float(in_validation.mean()), 4),
        "single_group_classes_kept_in_training": [str(c) for c in single_group_classes],
        "classes_rescued_from_validation_only": moved,
        "classes_absent_from_validation": sorted(
            str(c) for c in set(category) - set(category[in_validation])
        ),
        "per_class": per_class,
    }
    return train_fit, validation, report


def observed_values(frame: pd.DataFrame, column: str) -> dict[str, int]:
    counts = frame[column].value_counts().sort_index()
    return {f"{value:g}": int(count) for value, count in counts.items()}


def outlier_analysis(frame: pd.DataFrame) -> dict[str, float]:
    """Share of rows outside 1.5 x IQR per numeric feature (analysis only).

    Outliers are not removed: in intrusion data the extreme flows are often the
    attacks. The numbers explain why the pipeline log-transforms heavy tails.
    """
    result: dict[str, float] = {}
    for column in schema.MODEL_NUMERIC_FEATURES:
        values = frame[column].dropna()
        if values.empty:
            continue
        q1, q3 = values.quantile([0.25, 0.75])
        spread = q3 - q1
        outside = (values < q1 - 1.5 * spread) | (values > q3 + 1.5 * spread)
        result[column] = round(float(outside.mean()), 4)
    return dict(sorted(result.items(), key=lambda kv: kv[1], reverse=True))


def class_counts(frame: pd.DataFrame) -> dict[str, int]:
    counts = frame[schema.CATEGORY_COLUMN].value_counts()
    return {str(k): int(v) for k, v in counts.items()}


def prepare_training(
    train_raw: pd.DataFrame, *, seed: int, validation_fraction: float
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Clean, de-duplicate and split the training partition.

    This function takes no test data, so nothing about the test partition can
    change which rows are trained on or validated against.
    """
    train, train_report = clean_labelled(train_raw, "training set")
    train, dup_report = drop_duplicates(train)
    train_report.update(dup_report)
    train_report["rows_in_training_pool"] = int(len(train))
    train_fit, validation, split_report = group_aware_split(
        train, seed=seed, validation_fraction=validation_fraction
    )
    return train_fit, validation, {"training_partition": train_report, "split": split_report}


FEATURE_IDENTICAL_DEFINITION = (
    "Two rows are feature-identical when every column in schema.MODEL_FEATURES (the model's "
    "inputs) is equal. The row id, the labels and the excluded columns "
    f"{schema.EXCLUDED_FEATURES} are not compared, so feature-identical rows can still "
    "differ in the original CSV."
)


def rows_with_feature_match(frame: pd.DataFrame, reference: pd.DataFrame) -> np.ndarray:
    """Boolean mask over ``frame``: True where a feature-identical row exists in ``reference``."""
    combined = pd.concat(
        [frame[schema.MODEL_FEATURES], reference[schema.MODEL_FEATURES]], ignore_index=True
    )
    groups = feature_group_ids(combined)
    return np.isin(groups[: len(frame)], groups[len(frame) :])


def _overlap_between(test: pd.DataFrame, reference: pd.DataFrame, name: str) -> dict[str, Any]:
    test_matched = rows_with_feature_match(test, reference)
    reference_matched = rows_with_feature_match(reference, test)
    shared_groups = int(len(np.unique(feature_group_ids(test[test_matched]))))
    by_class = test.loc[test_matched, schema.CATEGORY_COLUMN].value_counts()
    return {
        "shared_feature_groups": shared_groups,
        f"{name}_rows_matched": int(reference_matched.sum()),
        "test_rows_matched": int(test_matched.sum()),
        "test_rows_matched_share": round(float(test_matched.mean()), 4) if len(test) else 0.0,
        "test_rows_matched_by_class": {str(k): int(v) for k, v in by_class.items()},
    }


def train_test_overlap(
    train_fit: pd.DataFrame, validation: pd.DataFrame, test: pd.DataFrame
) -> dict[str, Any]:
    """Count feature-identical rows shared between the test partition and each training split.

    ``train_fit`` rows are what models are fitted on. ``validation`` rows are never
    fitted on; they steer early stopping, thresholds and model selection. The two
    comparisons are therefore reported separately, plus their union.

    Reporting only: the result is never used to add, drop or reweight any row.
    """
    in_fit = rows_with_feature_match(test, train_fit)
    in_validation = rows_with_feature_match(test, validation)
    either = in_fit | in_validation
    return {
        "definition": FEATURE_IDENTICAL_DEFINITION,
        "used_to_change_training_data": False,
        "test_rows": int(len(test)),
        "versus_train_fit": _overlap_between(test, train_fit, "train_fit"),
        "versus_validation": _overlap_between(test, validation, "validation"),
        "versus_either": {
            "shared_feature_groups": int(len(np.unique(feature_group_ids(test[either])))),
            "test_rows_matched": int(either.sum()),
            "test_rows_matched_share": round(float(either.mean()), 4) if len(test) else 0.0,
            "test_rows_matched_in_both": int((in_fit & in_validation).sum()),
            "test_rows_matched_in_validation_only": int((in_validation & ~in_fit).sum()),
        },
    }


def first_occurrence_of_feature_rows(frame: pd.DataFrame) -> np.ndarray:
    """Boolean mask: True for the first row of every feature-identical group in ``frame``."""
    return ~pd.Series(feature_group_ids(frame)).duplicated().to_numpy()


LABEL_CONFLICT_DEFINITION = (
    "A deterministic model gives feature-identical rows the same prediction. Where such rows "
    "carry different labels, at most the most frequent label in each feature group can be "
    "predicted correctly. The ceiling is that best case, summed over all groups, as a share of "
    "rows. It is an upper bound on accuracy for any model, not an expected score."
)


def label_conflict_ceiling(frame: pd.DataFrame) -> dict[str, Any]:
    """Accuracy ceilings implied by conflicting labels among feature-identical rows.

    Reporting only: reads labels, returns numbers, changes nothing.
    """
    rows = int(len(frame))
    if rows == 0:
        return {"rows": 0, "note": "No rows; no ceiling to compute."}
    table = pd.DataFrame(
        {
            "group": feature_group_ids(frame),
            "cat": frame[schema.CATEGORY_COLUMN].to_numpy(),
            "attack": (frame[schema.CATEGORY_COLUMN] != schema.NORMAL_CLASS).to_numpy(),
        }
    )

    def best_case(column: str) -> int:
        return int(table.groupby(["group", column]).size().groupby("group").max().sum())

    categories_per_group = table.groupby("group")["cat"].nunique()
    conflicting = categories_per_group.index[categories_per_group > 1]
    in_conflict = table["group"].isin(conflicting)
    class_rows = table["cat"].value_counts()
    class_conflict_rows = table.loc[in_conflict, "cat"].value_counts()
    return {
        "rows": rows,
        "feature_groups": int(len(categories_per_group)),
        "conflicting_groups": int(len(conflicting)),
        "rows_in_conflicting_groups": int(in_conflict.sum()),
        "rows_in_conflicting_groups_share": round(float(in_conflict.mean()), 4),
        "multiclass_correct_at_best": best_case("cat"),
        "multiclass_accuracy_ceiling": round(best_case("cat") / rows, 6),
        "binary_correct_at_best": best_case("attack"),
        "binary_accuracy_ceiling": round(best_case("attack") / rows, 6),
        "per_class": {
            str(name): {
                "rows": int(count),
                "rows_in_conflicting_groups": int(class_conflict_rows.get(name, 0)),
                "share": round(int(class_conflict_rows.get(name, 0)) / int(count), 4),
            }
            for name, count in class_rows.sort_index().items()
        },
    }


def label_conflict_report(
    train_fit: pd.DataFrame, validation: pd.DataFrame, test: pd.DataFrame
) -> dict[str, Any]:
    """Label-conflict ceilings for every split, and for the test rows by train_fit match."""
    matched = rows_with_feature_match(test, train_fit)
    return {
        "definition": LABEL_CONFLICT_DEFINITION,
        "used_to_change_training_data": False,
        "test": label_conflict_ceiling(test),
        "test_rows_matching_train_fit": label_conflict_ceiling(test[matched]),
        "test_rows_not_matching_train_fit": label_conflict_ceiling(test[~matched]),
        "validation": label_conflict_ceiling(validation),
        "train_fit": label_conflict_ceiling(train_fit),
    }


def prepare(
    train_raw: pd.DataFrame, test_raw: pd.DataFrame, *, seed: int, validation_fraction: float
) -> PreparedData:
    """Prepare all three splits.

    Test-set isolation: the training and validation data come from
    ``prepare_training``, which never receives the test partition. The test
    partition is cleaned (same rules, no statistics learned from it) and kept
    whole, duplicates included, for the final evaluation. Everything computed
    from both partitions together below is reporting only.
    """
    train_fit, validation, training = prepare_training(
        train_raw, seed=seed, validation_fraction=validation_fraction
    )
    test, test_report = clean_labelled(test_raw, "testing set")
    test_report["exact_duplicate_rows_kept"] = int(feature_hash(test).duplicated().sum())

    smaller_than_test = len(train_raw) < len(test_raw)
    if smaller_than_test:
        logger.warning(
            "The training file has fewer rows than the testing file. Some mirrors ship the "
            "two partitions with swapped names. The files are used exactly as given; check them."
        )
    overlap_val = int(feature_hash(validation).isin(set(feature_hash(train_fit).tolist())).sum())
    train_report = training["training_partition"]
    report: dict[str, Any] = {
        "training_file_smaller_than_testing_file": smaller_than_test,
        "training_partition": train_report,
        "testing_partition": test_report,
        "splits": {
            "train_fit_rows": int(len(train_fit)),
            "validation_rows": int(len(validation)),
            "test_rows": int(len(test)),
            "validation_rows_with_feature_twin_in_train_fit": overlap_val,
        },
        "validation_split": training["split"],
        "train_test_overlap": train_test_overlap(train_fit, validation, test),
        "label_conflict_ceilings": label_conflict_report(train_fit, validation, test),
        # Documented as a binary flag, but the files hold other values too. It is
        # used as an ordinary numeric feature, exactly as it appears in the data.
        "is_ftp_login_observed_values": {
            "training_partition": observed_values(train_raw, "is_ftp_login"),
            "testing_partition": observed_values(test_raw, "is_ftp_login"),
        },
        "class_counts": {
            "train_fit": class_counts(train_fit),
            "validation": class_counts(validation),
            "test": class_counts(test),
        },
        "outlier_share_train_fit": outlier_analysis(train_fit),
        "official_row_counts_match": bool(
            train_report["rows_raw"] == schema.OFFICIAL_TRAIN_ROWS
            and test_report["rows_raw"] == schema.OFFICIAL_TEST_ROWS
        ),
    }
    return PreparedData(train_fit=train_fit, validation=validation, test=test, report=report)
