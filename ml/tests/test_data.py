from __future__ import annotations

import inspect

import numpy as np
import pandas as pd
import pytest

from threat_ml import data, schema
from threat_ml.synthetic import generate


def test_missing_column_is_rejected(raw_train):
    with pytest.raises(data.DatasetError, match="missing required columns"):
        data.clean_labelled(raw_train.drop(columns=["sbytes"]), "t")


def test_empty_file_is_rejected(raw_train):
    with pytest.raises(data.DatasetError, match="no rows"):
        data.clean_labelled(raw_train.iloc[0:0], "t")


def test_cleaning_normalises_values():
    frame = generate(200, seed=3)
    frame.loc[0, "service"] = "-"
    frame.loc[1, "proto"] = "  TCP "
    frame.loc[2, "sbytes"] = -5
    frame["dur"] = frame["dur"].astype(object)
    frame.loc[3, "dur"] = "abc"
    frame.loc[4, ["attack_cat", "label"]] = ["Backdoors", 1]
    frame.loc[5, ["attack_cat", "label"]] = [" Normal ", 0]
    cleaned, report = data.clean_labelled(frame, "t")
    assert cleaned.loc[0, "service"] == "none"
    assert cleaned.loc[1, "proto"] == "tcp"
    assert np.isnan(cleaned.loc[2, "sbytes"])
    assert np.isnan(cleaned.loc[3, "dur"])
    assert cleaned.loc[4, "attack_cat"] == "Backdoor"
    assert cleaned.loc[5, "attack_cat"] == "Normal"
    assert report["negative_values"] == 1
    assert report["non_numeric_values"] == 1
    assert "id" in report["dropped_columns"] and "id" not in cleaned.columns


def test_label_category_mismatch_rows_are_dropped():
    frame = generate(200, seed=4)
    attack_row = frame.index[frame["label"] == 1][0]
    frame.loc[attack_row, "label"] = 0  # attack category but benign label
    cleaned, report = data.clean_labelled(frame, "t")
    assert report["rows_label_category_mismatch"] == 1
    assert len(cleaned) == 199


def test_blank_category_with_benign_label_becomes_normal():
    frame = generate(100, seed=5)
    row = frame.index[frame["label"] == 0][0]
    frame.loc[row, "attack_cat"] = np.nan
    cleaned, _ = data.clean_labelled(frame, "t")
    assert len(cleaned) == 100 and cleaned.loc[row, "attack_cat"] == "Normal"


def test_unknown_category_is_rejected():
    frame = generate(100, seed=5)
    frame.loc[frame.index[frame["label"] == 1][0], "attack_cat"] = "Ransomware"
    with pytest.raises(data.DatasetError, match="unrecognised attack categories"):
        data.clean_labelled(frame, "t")


def test_prepare_removes_duplicates_but_keeps_rows_shared_with_test(raw_train, raw_test):
    shared = raw_test.head(25)
    train = pd.concat([raw_train, raw_train.head(40), shared], ignore_index=True)
    prepared = data.prepare(train, raw_test, seed=0, validation_fraction=0.2)
    report = prepared.report["training_partition"]
    assert report["duplicate_rows_removed"] == 40
    assert report["rows_in_training_pool"] == len(raw_train) + 25
    assert prepared.report["splits"]["validation_rows_with_feature_twin_in_train_fit"] == 0
    assert len(prepared.test) == len(raw_test)  # test partition is never thinned
    # Rows that also occur in the test file stay in training; they are only counted.
    assert len(prepared.train_fit) + len(prepared.validation) == len(raw_train) + 25
    overlap = prepared.report["train_test_overlap"]
    assert overlap["used_to_change_training_data"] is False
    assert overlap["versus_either"]["shared_feature_groups"] == 25
    assert overlap["versus_either"]["test_rows_matched"] == 25
    assert (overlap["versus_train_fit"]["train_fit_rows_matched"]
            + overlap["versus_validation"]["validation_rows_matched"]) == 25


def test_splits_are_stratified_and_reproducible(raw_train, raw_test):
    a = data.prepare(raw_train, raw_test, seed=7, validation_fraction=0.2)
    b = data.prepare(raw_train, raw_test, seed=7, validation_fraction=0.2)
    pd.testing.assert_frame_equal(a.validation, b.validation)
    assert set(a.validation[schema.CATEGORY_COLUMN]) == set(a.train_fit[schema.CATEGORY_COLUMN])


def test_smaller_training_file_is_flagged_but_never_swapped(raw_train, raw_test):
    prepared = data.prepare(raw_test, raw_train, seed=0, validation_fraction=0.2)
    assert prepared.report["training_file_smaller_than_testing_file"] is True
    # The files are used as given: the size of the test file must not pick the training data.
    assert len(prepared.test) == len(raw_train)
    assert len(prepared.train_fit) + len(prepared.validation) == len(raw_test)


def test_load_csv_handles_bom_and_header_case(tmp_path, raw_test):
    path = tmp_path / "x.csv"
    frame = raw_test.head(20).rename(columns={"id": "ID", "proto": " Proto"})
    frame.to_csv(path, index=False, encoding="utf-8-sig")
    loaded = data.load_csv(path)
    assert list(loaded.columns[:2]) == ["id", "proto"]
    with pytest.raises(data.DatasetError, match="not found"):
        data.load_csv(tmp_path / "missing.csv")


# --- Group-aware validation split -------------------------------------------------


def _feature_keys(frame: pd.DataFrame) -> set[tuple]:
    """Exact feature tuples, computed independently of the pipeline's own grouping."""
    values = frame[schema.MODEL_FEATURES].astype(object).where(
        frame[schema.MODEL_FEATURES].notna(), None
    )
    return set(map(tuple, values.itertuples(index=False, name=None)))


def _with_conflicts(n_rows: int, n_conflicts: int, seed: int, to: str = "DoS") -> pd.DataFrame:
    """Synthetic data plus copies of attack rows relabelled to another attack category."""
    frame = generate(n_rows, seed=seed)
    donors = frame[(frame["label"] == 1) & (frame["attack_cat"] != to)].head(n_conflicts).copy()
    donors["attack_cat"] = to
    donors["id"] = range(len(frame) + 1, len(frame) + 1 + len(donors))
    return pd.concat([frame, donors], ignore_index=True)


def test_no_feature_group_crosses_train_validation_boundary(raw_test):
    train = _with_conflicts(3000, 150, seed=11)
    prepared = data.prepare(train, raw_test, seed=3, validation_fraction=0.2)
    assert not _feature_keys(prepared.train_fit) & _feature_keys(prepared.validation)
    split = prepared.report["validation_split"]
    assert split["groups_on_both_sides"] == 0
    assert prepared.report["splits"]["validation_rows_with_feature_twin_in_train_fit"] == 0


def test_boundary_holds_for_many_seeds(raw_test):
    train = _with_conflicts(1500, 120, seed=12)
    for seed in range(8):
        prepared = data.prepare(train, raw_test, seed=seed, validation_fraction=0.2)
        assert not _feature_keys(prepared.train_fit) & _feature_keys(prepared.validation)


def test_conflicting_labels_are_kept_together_and_reported(raw_test):
    train = _with_conflicts(3000, 150, seed=11)
    prepared = data.prepare(train, raw_test, seed=3, validation_fraction=0.2)
    split = prepared.report["validation_split"]
    assert split["conflicting_groups"] == 150
    assert split["rows_in_conflicting_groups"] == 300
    assert split["conflicting_groups_mixing_benign_and_attack"] == 0
    # Nothing was dropped or relabelled: both versions of every conflicting row survive.
    assert len(prepared.train_fit) + len(prepared.validation) == len(train)
    both = pd.concat([prepared.train_fit, prepared.validation])
    assert both[schema.MODEL_FEATURES].duplicated(keep=False).sum() == 300
    assert prepared.report["training_partition"]["rows_with_conflicting_labels"] == 300


def test_benign_versus_attack_conflicts_are_counted(raw_test):
    frame = generate(1500, seed=13)
    donors = frame[frame["label"] == 0].head(20).copy()
    donors[["attack_cat", "label"]] = ["Exploits", 1]
    train = pd.concat([frame, donors], ignore_index=True)
    prepared = data.prepare(train, raw_test, seed=0, validation_fraction=0.2)
    split = prepared.report["validation_split"]
    assert split["conflicting_groups_mixing_benign_and_attack"] == 20
    assert not _feature_keys(prepared.train_fit) & _feature_keys(prepared.validation)


def test_class_shares_are_preserved(raw_train, raw_test):
    prepared = data.prepare(raw_train, raw_test, seed=5, validation_fraction=0.2)
    split = prepared.report["validation_split"]
    assert abs(split["validation_row_share"] - 0.2) < 0.01
    for name, row in split["per_class"].items():
        assert row["train_fit"] > 0, name
        if row["train_fit"] + row["validation"] >= 30:
            assert 0.1 <= row["validation_share"] <= 0.3, name


def test_class_with_a_single_group_stays_in_training(raw_test):
    frame = generate(1500, seed=14)
    worms = frame[frame["attack_cat"] == "Worms"]
    train = pd.concat([frame[frame["attack_cat"] != "Worms"], worms.head(1)], ignore_index=True)
    prepared = data.prepare(train, raw_test, seed=0, validation_fraction=0.2)
    split = prepared.report["validation_split"]
    assert split["single_group_classes_kept_in_training"] == ["Worms"]
    assert "Worms" in split["classes_absent_from_validation"]
    assert (prepared.train_fit["attack_cat"] == "Worms").sum() == 1


def test_class_with_two_groups_is_split_without_error(raw_test):
    frame = generate(1500, seed=14)
    worms = frame[frame["attack_cat"] == "Worms"]
    train = pd.concat([frame[frame["attack_cat"] != "Worms"], worms.head(2)], ignore_index=True)
    prepared = data.prepare(train, raw_test, seed=0, validation_fraction=0.2)
    assert (prepared.train_fit["attack_cat"] == "Worms").sum() >= 1


def test_every_class_stays_trainable_when_it_only_occurs_in_conflicts(raw_test):
    # "Analysis" rows exist only as relabelled twins of rarer "Worms" rows, so their
    # groups are filed under Worms and could all land in validation.
    frame = generate(4000, seed=15)
    frame = frame[frame["attack_cat"] != "Analysis"]
    twins = frame[frame["attack_cat"] == "Worms"].head(6).copy()
    twins["attack_cat"] = "Analysis"
    train = pd.concat([frame, twins], ignore_index=True)
    for seed in range(12):
        prepared = data.prepare(train, raw_test, seed=seed, validation_fraction=0.5)
        assert "Analysis" in set(prepared.train_fit["attack_cat"]), seed
        assert not _feature_keys(prepared.train_fit) & _feature_keys(prepared.validation)


# --- Strict test-set isolation ------------------------------------------------------


def _test_variants(raw_train: pd.DataFrame, raw_test: pd.DataFrame) -> dict[str, pd.DataFrame]:
    """Very different test partitions; training data must be identical under all of them."""
    overlapping = pd.concat([raw_test, raw_train.head(500)], ignore_index=True)
    relabelled_twins = raw_train.head(300).copy()
    relabelled_twins[["attack_cat", "label"]] = ["Normal", 0]
    huge = pd.concat([generate(5000, seed=98), raw_train], ignore_index=True)
    distorted = generate(700, seed=99)
    distorted["sbytes"] = distorted["sbytes"] * 1000 + 7
    distorted["proto"] = "zzz"
    return {
        "other": generate(700, seed=99),
        "overlapping": overlapping,
        "only_training_rows": raw_train.copy(),
        "relabelled_twins": pd.concat([raw_test, relabelled_twins], ignore_index=True),
        "larger_than_training": huge,
        "distorted": distorted,
        "tiny": raw_test.head(3),
    }


def test_changing_the_test_partition_cannot_change_training_or_validation(raw_train, raw_test):
    baseline = data.prepare(raw_train, raw_test, seed=7, validation_fraction=0.2)
    for name, variant in _test_variants(raw_train, raw_test).items():
        other = data.prepare(raw_train, variant, seed=7, validation_fraction=0.2)
        pd.testing.assert_frame_equal(baseline.train_fit, other.train_fit, obj=name)
        pd.testing.assert_frame_equal(baseline.validation, other.validation, obj=name)
        assert baseline.report["training_partition"] == other.report["training_partition"], name
        assert baseline.report["validation_split"] == other.report["validation_split"], name


def test_training_preparation_has_no_access_to_test_data(raw_train):
    # Structural guarantee: the functions that build training data take no test argument.
    for function in (data.prepare_training, data.group_aware_split, data.drop_duplicates):
        parameters = set(inspect.signature(function).parameters)
        assert not {name for name in parameters if "test" in name}, function.__name__
    train_fit, validation, _ = data.prepare_training(raw_train, seed=7, validation_fraction=0.2)
    via_prepare = data.prepare(raw_train, raw_train.head(50), seed=7, validation_fraction=0.2)
    pd.testing.assert_frame_equal(train_fit, via_prepare.train_fit)
    pd.testing.assert_frame_equal(validation, via_prepare.validation)


def test_train_test_overlap_is_reported_exactly_and_changes_nothing(raw_train, raw_test):
    shared = raw_train.head(200).copy()
    shared["id"] = range(1, 201)
    test = pd.concat([raw_test, shared, shared.head(50)], ignore_index=True)
    prepared = data.prepare(raw_train, test, seed=7, validation_fraction=0.2)
    overlap = prepared.report["train_test_overlap"]
    assert overlap["used_to_change_training_data"] is False
    assert overlap["versus_either"]["shared_feature_groups"] == 200
    assert overlap["versus_either"]["test_rows_matched"] == 250
    assert (overlap["versus_train_fit"]["train_fit_rows_matched"]
            + overlap["versus_validation"]["validation_rows_matched"]) == 200
    assert len(prepared.test) == len(test)  # the test partition keeps every row, repeats included
    assert len(prepared.train_fit) + len(prepared.validation) == len(raw_train)


def test_no_overlap_is_reported_as_zero(raw_train, raw_test):
    overlap = data.prepare(raw_train, raw_test, seed=7, validation_fraction=0.2).report[
        "train_test_overlap"
    ]
    for comparison in ("versus_train_fit", "versus_validation", "versus_either"):
        assert overlap[comparison]["shared_feature_groups"] == 0
        assert overlap[comparison]["test_rows_matched"] == 0
    assert overlap["versus_train_fit"]["test_rows_matched_by_class"] == {}


def _as_test_rows(frame: pd.DataFrame, first_id: int) -> pd.DataFrame:
    out = frame.copy()
    out.insert(0, "id", range(first_id, first_id + len(out)))
    return out


def test_overlap_is_reported_separately_for_train_fit_and_validation(raw_train, raw_test):
    base = data.prepare(raw_train, raw_test, seed=7, validation_fraction=0.2)
    from_fit = _as_test_rows(base.train_fit.head(30), 10_000)
    from_validation = _as_test_rows(base.validation.head(20), 20_000)
    repeats = _as_test_rows(base.train_fit.head(5), 30_000)  # repeated rows, same 5 groups
    test = pd.concat([raw_test, from_fit, from_validation, repeats], ignore_index=True)
    prepared = data.prepare(raw_train, test, seed=7, validation_fraction=0.2)
    pd.testing.assert_frame_equal(base.train_fit, prepared.train_fit)
    pd.testing.assert_frame_equal(base.validation, prepared.validation)

    overlap = prepared.report["train_test_overlap"]
    fit, validation, either = (overlap[k] for k in
                               ("versus_train_fit", "versus_validation", "versus_either"))
    assert overlap["test_rows"] == len(test)
    assert (fit["shared_feature_groups"], fit["train_fit_rows_matched"]) == (30, 30)
    assert fit["test_rows_matched"] == 35  # 30 rows plus 5 repeats
    assert sum(fit["test_rows_matched_by_class"].values()) == 35
    assert (validation["shared_feature_groups"], validation["validation_rows_matched"]) == (20, 20)
    assert validation["test_rows_matched"] == 20
    assert either["shared_feature_groups"] == 50 and either["test_rows_matched"] == 55
    assert either["test_rows_matched_in_both"] == 0
    assert either["test_rows_matched_in_validation_only"] == 20
    assert "MODEL_FEATURES" in overlap["definition"]


def test_feature_match_ignores_id_labels_and_excluded_columns(raw_train):
    cleaned = data.clean_labelled(raw_train, "t")[0]
    reference = cleaned.head(50)
    probe = cleaned.iloc[[0, 1, 60, 61]].copy()
    probe.loc[probe.index[0], ["attack_cat", "label"]] = ["Normal", 0]  # label differs
    probe.loc[probe.index[1], schema.EXCLUDED_FEATURES] = [123456.0, 654321.0]  # excluded differ
    probe.loc[probe.index[3], "sbytes"] += 1
    mask = data.rows_with_feature_match(probe, reference)
    assert mask.tolist() == [True, True, False, False]
    assert data.rows_with_feature_match(probe, reference.head(0)).tolist() == [False] * 4
    assert data.rows_with_feature_match(probe.head(0), reference).tolist() == []


def test_group_ids_are_exact_and_ignore_id_and_labels():
    frame = data.clean_labelled(generate(300, seed=16), "t")[0]
    twin = frame.head(1).copy()
    twin["attack_cat"] = "DoS" if twin["attack_cat"].iloc[0] != "DoS" else "Generic"
    twin["label"] = 1
    near = frame.head(1).copy()
    near["sbytes"] = near["sbytes"] + 1
    ids = data.feature_group_ids(pd.concat([frame, twin, near], ignore_index=True))
    assert ids[300] == ids[0] and ids[301] != ids[0]
    assert len(set(ids)) == 301


def test_too_little_data_gives_a_clear_error(raw_test):
    with pytest.raises(data.DatasetError, match="Too few rows"):
        data.prepare(generate(100, seed=17).head(12), raw_test.head(5), seed=0,
                     validation_fraction=0.2)


def test_is_ftp_login_is_kept_numeric_and_documented(raw_test):
    train = generate(600, seed=18)
    train.loc[train.index[:3], "is_ftp_login"] = [2, 4, 2]
    prepared = data.prepare(train, raw_test.head(300), seed=0, validation_fraction=0.2)
    observed = prepared.report["is_ftp_login_observed_values"]["training_partition"]
    assert observed["2"] == 2 and observed["4"] == 1
    both = pd.concat([prepared.train_fit, prepared.validation])
    assert sorted(both["is_ftp_login"].unique())[-2:] == [2.0, 4.0]


# --- Label-conflict ceilings (reporting only) ----------------------------------------


def _conflict_frame() -> pd.DataFrame:
    """12 cleaned rows: two conflicting feature groups plus four ordinary rows."""
    base = data.clean_labelled(generate(400, seed=21), "t")[0]
    attack = base[base["label"] == 1].head(2).reset_index(drop=True)
    benign = base[base["label"] == 0].head(5).reset_index(drop=True)

    def copies(row: pd.DataFrame, labels: list[str]) -> pd.DataFrame:
        out = pd.concat([row] * len(labels), ignore_index=True)
        out["attack_cat"] = labels
        out["label"] = [0 if name == "Normal" else 1 for name in labels]
        return out

    group_a = copies(attack.iloc[[0]], ["DoS", "DoS", "DoS", "Exploits", "Exploits"])
    group_b = copies(benign.iloc[[0]], ["Normal", "Normal", "Fuzzers"])
    return pd.concat([group_a, group_b, benign.iloc[1:5]], ignore_index=True)


def test_label_conflict_ceiling_matches_hand_computation():
    frame = _conflict_frame()
    before = frame.copy()
    ceiling = data.label_conflict_ceiling(frame)
    pd.testing.assert_frame_equal(frame, before)  # reporting only: input untouched
    assert ceiling["rows"] == 12 and ceiling["feature_groups"] == 6
    assert ceiling["conflicting_groups"] == 2 and ceiling["rows_in_conflicting_groups"] == 8
    # Best case: 3 (DoS) + 2 (Normal) + 4 ordinary rows = 9 of 12.
    assert ceiling["multiclass_correct_at_best"] == 9
    assert ceiling["multiclass_accuracy_ceiling"] == 0.75
    # Attack vs benign: group A is all attack (5), group B best is Normal (2), plus 4.
    assert ceiling["binary_correct_at_best"] == 11
    assert ceiling["binary_accuracy_ceiling"] == round(11 / 12, 6)
    per_class = ceiling["per_class"]
    assert per_class["DoS"] == {"rows": 3, "rows_in_conflicting_groups": 3, "share": 1.0}
    assert per_class["Normal"] == {"rows": 6, "rows_in_conflicting_groups": 2, "share": 0.3333}
    assert per_class["Fuzzers"]["share"] == 1.0


def test_label_conflict_ceiling_without_conflicts_and_on_empty_input(raw_train):
    cleaned = data.drop_duplicates(data.clean_labelled(raw_train, "t")[0])[0]
    ceiling = data.label_conflict_ceiling(cleaned)
    assert ceiling["conflicting_groups"] == 0
    assert ceiling["multiclass_accuracy_ceiling"] == 1.0 == ceiling["binary_accuracy_ceiling"]
    assert all(row["share"] == 0 for row in ceiling["per_class"].values())
    assert data.label_conflict_ceiling(cleaned.head(0))["rows"] == 0


def test_dataset_report_contains_ceilings_for_every_split(raw_train, raw_test):
    conflicts = _conflict_frame()
    conflicts.insert(0, "id", range(90_000, 90_000 + len(conflicts)))
    test = pd.concat([raw_test, conflicts], ignore_index=True)
    base = data.prepare(raw_train, raw_test, seed=7, validation_fraction=0.2)
    prepared = data.prepare(raw_train, test, seed=7, validation_fraction=0.2)
    pd.testing.assert_frame_equal(base.train_fit, prepared.train_fit)
    pd.testing.assert_frame_equal(base.validation, prepared.validation)
    report = prepared.report["label_conflict_ceilings"]
    assert report["used_to_change_training_data"] is False
    assert set(report) >= {"definition", "test", "test_rows_matching_train_fit",
                           "test_rows_not_matching_train_fit", "validation", "train_fit"}
    assert report["test"]["rows"] == len(test)
    assert report["test"]["conflicting_groups"] == 2
    assert report["test"]["multiclass_correct_at_best"] == len(test) - 3
    matched, unmatched = (report["test_rows_matching_train_fit"],
                          report["test_rows_not_matching_train_fit"])
    assert matched["rows"] + unmatched["rows"] == len(test)
    assert base.report["label_conflict_ceilings"]["test"]["multiclass_accuracy_ceiling"] == 1.0


def test_first_occurrence_mask_keeps_one_row_per_feature_group():
    frame = _conflict_frame()
    mask = data.first_occurrence_of_feature_rows(frame)
    assert mask.tolist() == [True] + [False] * 4 + [True] + [False] * 2 + [True] * 4
    assert data.first_occurrence_of_feature_rows(frame.head(0)).tolist() == []
