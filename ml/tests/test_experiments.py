"""Tests for the Round 1 experiment framework.

All data here is generated. The tests prove the framework's rules (isolation, weights,
gate, file protection); they say nothing about detection performance.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import shutil
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from threat_ml import data, experiments, schema
from threat_ml.config import Paths, TrainingConfig
from threat_ml.experiments import (
    BaselineGateError,
    ExperimentError,
    repeat_counts,
    run_round,
    select_variant,
    split_integrity,
    training_weights,
    ttl_removed_columns,
)
from threat_ml.models import dampened_class_weights
from threat_ml.preprocessing import build_preprocessor, feature_names
from threat_ml.synthetic import generate
from threat_ml.train import run_training

F, C = schema.MODEL_FEATURES, schema.CATEGORY_COLUMN


# ----------------------------------------------------------------------------- helpers


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _snapshot(root: Path, exclude: Path | None = None) -> dict[str, tuple[int, int, str]]:
    """Size, modification time and hash of every file under ``root``."""
    files = {}
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        if exclude is not None and exclude in path.parents:
            continue
        stat = path.stat()
        files[str(path.relative_to(root))] = (stat.st_size, stat.st_mtime_ns, _sha(path))
    return files


def _training_frame() -> pd.DataFrame:
    """Generated training data with repeated rows and conflicting labels, like the real file."""
    base = generate(3000, seed=1)
    repeats = pd.concat([base.iloc[:300]] * 2, ignore_index=True)
    attacks = base[(base["label"] == 1) & (base["attack_cat"] != "DoS")].iloc[:40]
    twins = pd.concat([attacks.assign(attack_cat="DoS")] * 3, ignore_index=True)
    frame = pd.concat([base, repeats, twins], ignore_index=True)
    frame["id"] = range(1, len(frame) + 1)
    return frame


def _write_reference(root: Path, train_csv: Path, test_csv: Path) -> None:
    """Create a stored baseline (model folder and reports) with the existing workflow."""
    run_training(
        data.load_csv(train_csv), data.load_csv(test_csv), TrainingConfig.quick(),
        models_dir=root / "models", reports_dir=root / "reports", data_source="synthetic",
        source_files={train_csv.name: {"sha256": _sha(train_csv),
                                       "bytes": train_csv.stat().st_size}},
    )  # fmt: skip


def _round(env: dict, stamp: str, *, test_csv: Path | None = None, root: Path | None = None,
           **kwargs) -> Path:  # fmt: skip
    root = root or env["root"]
    return run_round(
        env["train_csv"], test_csv or env["test_csv"],
        output_root=root / "reports" / "experiments", models_dir=root / "models",
        reports_dir=root / "reports", stamp=stamp, **kwargs,
    )  # fmt: skip


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def env(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root = tmp_path_factory.mktemp("experiment_env")
    files = root / "files"
    files.mkdir()
    train_csv, test_csv = files / "train.csv", files / "test.csv"
    _training_frame().to_csv(train_csv, index=False)
    generate(1200, seed=2).to_csv(test_csv, index=False)
    _write_reference(root, train_csv, test_csv)
    before = _snapshot(root)
    environment = {"root": root, "train_csv": train_csv, "test_csv": test_csv, "before": before}
    environment["base"] = _round(environment, "base")
    environment["after_base"] = _snapshot(root, exclude=root / "reports" / "experiments")
    return environment


@pytest.fixture(scope="module")
def split(env) -> dict:
    raw = data.load_csv(env["train_csv"])
    cfg = TrainingConfig.quick()
    train_fit, validation, _ = data.prepare_training(
        raw, seed=cfg.seed, validation_fraction=cfg.validation_fraction
    )
    return {"train_fit": train_fit, "validation": validation,
            "raw": data.clean_labelled(raw, "t")[0]}  # fmt: skip


def _row(frame: pd.DataFrame, position: int, category: str, copies: int) -> pd.DataFrame:
    out = pd.concat([frame.iloc[[position]]] * copies, ignore_index=True)
    out[C] = category
    out[schema.LABEL_COLUMN] = 0 if category == schema.NORMAL_CLASS else 1
    return out


# ----------------------------------------------------------------------------- repeat counts


def test_repeat_counts_follow_features_and_label():
    base = data.clean_labelled(generate(300, seed=3), "t")[0]
    attack = int(np.flatnonzero(base["label"].to_numpy() == 1)[0])
    raw = pd.concat([_row(base, attack, "DoS", 5), _row(base, attack, "Analysis", 2),
                     base.iloc[10:14]], ignore_index=True)  # fmt: skip
    rows = raw.drop_duplicates(subset=F + [C]).reset_index(drop=True)
    counts = repeat_counts(rows, raw)
    by_label = dict(zip(rows[C].iloc[:2], counts[:2], strict=True))
    assert by_label == {"DoS": 5.0, "Analysis": 2.0}
    assert counts[2:].tolist() == [1.0] * 4
    assert counts.sum() == len(raw)  # nothing dropped, nothing relabelled
    assert len(rows) == 6


def test_repeat_counts_are_deterministic_and_ignore_row_order(split):
    first = repeat_counts(split["train_fit"], split["raw"])
    again = repeat_counts(split["train_fit"], split["raw"])
    shuffled = split["raw"].sample(frac=1.0, random_state=5).reset_index(drop=True)
    np.testing.assert_array_equal(first, again)
    np.testing.assert_array_equal(first, repeat_counts(split["train_fit"], shuffled))
    assert first.min() >= 1 and first.max() > 1


def test_split_integrity_and_counts_partition_the_training_file(split):
    report = split_integrity(split["train_fit"], split["validation"], split["raw"])
    fit_counts = repeat_counts(split["train_fit"], split["raw"])
    validation_counts = experiments.validation_diagnostic_counts(
        split["validation"], split["raw"]
    )
    assert report["feature_groups_on_both_sides"] == 0
    assert report["training_file_rows_in_neither"] == 0
    assert fit_counts.sum() == report["training_file_rows_in_train_fit_groups"]
    assert validation_counts.sum() == report["training_file_rows_in_validation_groups"]
    assert fit_counts.sum() + validation_counts.sum() == len(split["raw"])


def test_validation_rows_cannot_change_training_counts(split):
    baseline = repeat_counts(split["train_fit"], split["raw"])
    validation = split["validation"]
    more_copies = pd.concat([validation.iloc[:200]] * 4, ignore_index=True)
    relabelled = validation.iloc[200:260].assign(**{C: "Worms", schema.LABEL_COLUMN: 1})
    changed_raw = pd.concat([split["raw"], more_copies, relabelled], ignore_index=True)
    np.testing.assert_array_equal(baseline, repeat_counts(split["train_fit"], changed_raw))
    # ... and without any validation-group rows at all.
    only_fit = split["raw"][data.rows_with_feature_match(split["raw"], split["train_fit"])]
    np.testing.assert_array_equal(baseline, repeat_counts(split["train_fit"], only_fit))


def test_training_rows_cannot_change_validation_diagnostic_counts(split):
    baseline = experiments.validation_diagnostic_counts(split["validation"], split["raw"])
    extra = pd.concat([split["train_fit"].iloc[:300]] * 3, ignore_index=True)
    changed_raw = pd.concat([split["raw"], extra], ignore_index=True)
    np.testing.assert_array_equal(
        baseline, experiments.validation_diagnostic_counts(split["validation"], changed_raw)
    )


def test_broken_split_is_detected_and_still_cannot_leak_counts():
    """Simulated broken split: one feature group has a DoS row in train_fit and an Analysis
    row in validation. Validation-side copies must not reach the training counts."""
    base = data.clean_labelled(generate(300, seed=4), "t")[0]
    attack = int(np.flatnonzero(base["label"].to_numpy() == 1)[0])
    fit_side = pd.concat([_row(base, attack, "DoS", 1), base.iloc[20:30]], ignore_index=True)
    validation_side = pd.concat([_row(base, attack, "Analysis", 1), base.iloc[40:45]],
                                ignore_index=True)  # fmt: skip
    counts = []
    for validation_copies in (1, 7, 50):
        raw = pd.concat([_row(base, attack, "DoS", 3),
                         _row(base, attack, "Analysis", validation_copies),
                         base.iloc[20:30], base.iloc[40:45]], ignore_index=True)  # fmt: skip
        counts.append(repeat_counts(fit_side, raw))
        with pytest.raises(ExperimentError, match="Split integrity check failed"):
            split_integrity(fit_side, validation_side, raw)
    np.testing.assert_array_equal(counts[0], counts[1])
    np.testing.assert_array_equal(counts[0], counts[2])
    assert counts[0][0] == 3.0


def test_count_functions_take_no_validation_or_test_argument():
    assert list(inspect.signature(repeat_counts).parameters) == ["rows", "training_file_rows"]
    assert list(inspect.signature(training_weights).parameters) == [
        "scheme", "categories", "counts"]  # fmt: skip
    stage_parameters = inspect.signature(experiments.run_training_stage).parameters
    assert not [name for name in stage_parameters if "test" in name]
    assert list(inspect.signature(select_variant).parameters) == ["validation_macro_f1"]


def test_row_missing_from_the_training_file_is_an_error(split):
    stranger = split["train_fit"].iloc[:3].copy()
    stranger["sbytes"] = stranger["sbytes"] + 123456.0
    with pytest.raises(ExperimentError, match="no matching row"):
        repeat_counts(stranger, split["raw"])


# ----------------------------------------------------------------------------- weights


def test_weight_schemes_match_their_definitions():
    categories = np.array(["Normal"] * 60 + ["DoS"] * 30 + ["Worms"] * 10, dtype=object)
    counts = np.concatenate([np.ones(60), np.full(30, 4.0), np.full(10, 2.0)])
    encoded = np.array([1] * 60 + [0] * 30 + [2] * 10)
    weights = {name: training_weights(name, categories, counts) for name in (
        "none", "class_dampened", "class_balanced", "repeat", "repeat_x_class_dampened")}
    for name, values in weights.items():
        assert np.isclose(values.mean(), 1.0), name
    assert (weights["none"] == 1.0).all()
    np.testing.assert_array_equal(weights["class_dampened"], dampened_class_weights(encoded))
    balanced = weights["class_balanced"]
    assert np.isclose(balanced[0] * 60, balanced[60] * 30)  # equal total weight per class
    assert np.isclose(balanced[60] * 30, balanced[-1] * 10)
    np.testing.assert_allclose(weights["repeat"], counts / counts.mean())
    product = counts * dampened_class_weights(encoded)
    np.testing.assert_allclose(weights["repeat_x_class_dampened"], product / product.mean())
    assert counts.max() / counts.min() == 4.0  # no cap is applied
    assert np.isclose(weights["repeat"].max() / weights["repeat"].min(), 4.0)
    with pytest.raises(ExperimentError, match="Unknown weight scheme"):
        training_weights("smote", categories, counts)


def test_conflict_summary_matches_a_hand_count():
    base = data.clean_labelled(generate(300, seed=6), "t")[0]
    attack = int(np.flatnonzero(base["label"].to_numpy() == 1)[0])
    rows = pd.concat([_row(base, attack, "DoS", 1), _row(base, attack, "Analysis", 1),
                      base.iloc[50:58]], ignore_index=True)  # fmt: skip
    mask = experiments.conflict_mask(rows)
    assert mask.tolist() == [True, True] + [False] * 8
    counts = np.array([5.0, 2.0] + [1.0] * 8)
    summary = experiments.weight_summary(
        training_weights("repeat", rows[C].to_numpy(), counts), rows[C].to_numpy(), mask
    )
    assert summary["weight_share_in_conflicting_groups"] == round(7 / 15, 6)
    assert summary["weight_share_by_class"]["DoS"] == round(5 / 15, 6)
    assert len(summary["sha256"]) == 64


# ----------------------------------------------------------------------------- E7 features


def _fitted(frame: pd.DataFrame):
    preprocessor = build_preprocessor(min_category_frequency=5)
    return preprocessor, preprocessor.fit_transform(frame)


def test_e7_removes_exactly_the_three_ttl_columns(split):
    preprocessor, matrix = _fitted(split["train_fit"])
    names = feature_names(preprocessor)
    keep = ttl_removed_columns(preprocessor, split["train_fit"], 0.98)
    kept_names = [names[i] for i in keep]
    assert len(names) - len(keep) == 3
    assert [n for n in names if n not in kept_names] == list(experiments.TTL_FEATURES)
    assert kept_names == [n for n in names if n not in experiments.TTL_FEATURES]  # same order
    np.testing.assert_array_equal(matrix[:, keep], matrix[:, [names.index(n) for n in kept_names]])
    assert len(schema.MODEL_FEATURES) == 40 and len(schema.MODEL_FEATURES) - 3 == 37


def test_e7_guard_stops_when_a_ttl_feature_decided_feature_selection(split):
    frame = split["train_fit"].copy()
    frame["swin"] = frame["sttl"] * 2 + 1  # now 'swin' is filtered out because of 'sttl'
    preprocessor, _ = _fitted(frame)
    assert "swin" not in feature_names(preprocessor)
    with pytest.raises(ExperimentError, match="not a clean ablation"):
        ttl_removed_columns(preprocessor, frame, 0.98)


# ----------------------------------------------------------------------------- selection rule


def test_only_e0_to_e4_can_be_selected_and_ties_go_to_the_earlier_id():
    scores = {"E0": 0.5, "E1": 0.7, "E2": 0.7, "E3": 0.6, "E4": 0.1, "E7": 0.99, "E9": 0.99}
    decision = select_variant(scores)
    assert decision["selected_variant"] == "E1"
    assert set(decision["scores"]) == {"E0", "E1", "E2", "E3", "E4"}
    assert decision["not_eligible"] == ["E7", "E9"]
    assert experiments.SELECTABLE_IDS == ("E0", "E1", "E2", "E3", "E4")
    assert [v.id for v in experiments.VARIANTS] == ["E0", "E1", "E2", "E3", "E4", "E7", "E9"]


# ----------------------------------------------------------------------------- full round


def test_round_writes_all_outputs_and_reports_every_variant(env):
    out = env["base"]
    assert sorted(p.name for p in out.iterdir()) == [
        "experiment.log", "plan.json", "results.json", "results.md", "selection.json"]  # fmt: skip
    plan, selection, results = (_json(out / n) for n in
                                ("plan.json", "selection.json", "results.json"))
    assert [v["id"] for v in plan["variants"]] == ["E0", "E1", "E2", "E3", "E4", "E7", "E9"]
    assert plan["repeat_count_cap"] is None
    assert set(results["variants"]) == set(selection["variants"]) == {
        "E0", "E1", "E2", "E3", "E4", "E7", "E9"}  # fmt: skip
    assert selection["plan_sha256"] == _sha(out / "plan.json")
    assert results["selection_sha256"] == _sha(out / "selection.json")
    assert results["test_file"]["sha256"] == _sha(env["test_csv"])
    scores = selection["selection"]["scores"]
    assert selection["selection"]["selected_variant"] == max(scores, key=scores.get)
    assert not selection["variants"]["E7"]["selectable"]
    assert not selection["variants"]["E9"]["selectable"]
    text = (out / "results.md").read_text(encoding="utf-8")
    assert text.splitlines()[2].startswith("> DISCLOSURE")
    assert "E7 is DIAGNOSTIC ONLY" in text and "E9 is a SEPARATE TRACK" in text
    assert "(report only)" in text
    for vid in results["variants"]:
        assert f"| {vid}" in text


def test_e0_reproduces_the_stored_baseline_exactly(env):
    selection = _json(env["base"] / "selection.json")
    results = _json(env["base"] / "results.json")
    reference = _json(env["root"] / "reports" / "model_evaluation.json")["candidates"]["xgboost"]
    assert selection["baseline_gate"]["status"] == "passed"
    assert selection["baseline_gate"]["training_csv_hash_checked"] is True
    assert selection["e0_is_stored_baseline"] is True
    e0 = selection["variants"]["E0"]
    assert e0["validation"]["multiclass"] == reference["validation"]["multiclass"]
    assert e0["boosting_rounds"] == reference["boosting_rounds_used"]
    assert round(e0["attack_threshold"], 6) == reference["tuned_attack_threshold"]
    # Same model, same test file: the baseline workflow and E0 agree on the test set too.
    assert results["variants"]["E0"]["test"] == reference["test"]
    assert e0["xgboost_parameters"]["n_jobs"] == 2 and e0["xgboost_parameters"]["max_depth"] == 8


def test_weights_and_dimensions_are_recorded_per_variant(env):
    variants = _json(env["base"] / "selection.json")["variants"]
    hashes = {vid: v["training_weights"]["sha256"] for vid, v in variants.items()}
    assert hashes["E0"] == hashes["E7"]  # same weights, different features
    assert hashes["E1"] == hashes["E9"]  # both unweighted
    assert len({hashes[v] for v in ("E0", "E1", "E2", "E3", "E4")}) == 5
    assert variants["E1"]["training_weights"]["max"] == 1.0
    assert variants["E3"]["training_weights"]["max"] > 1.0
    assert (variants["E3"]["training_weights"]["weight_share_in_conflicting_groups"]
            > variants["E1"]["training_weights"]["weight_share_in_conflicting_groups"])
    for vid in ("E0", "E1", "E2", "E3", "E4", "E9"):
        assert variants[vid]["raw_input_features"] == 40
        assert (variants[vid]["transformed_input_columns"]
                == variants["E0"]["transformed_input_columns"])
    assert variants["E7"]["raw_input_features"] == 37
    assert variants["E7"]["raw_features_removed"] == ["sttl", "dttl", "ct_state_ttl"]
    assert variants["E7"]["transformed_columns_removed"] == ["sttl", "dttl", "ct_state_ttl"]
    assert (variants["E7"]["transformed_input_columns"]
            == variants["E0"]["transformed_input_columns"] - 3)


def test_e9_is_scored_as_attack_versus_benign_only(env):
    selection = _json(env["base"] / "selection.json")
    results = _json(env["base"] / "results.json")
    assert selection["variants"]["E9"]["target"] == "binary"
    assert selection["variants"]["E9"]["validation"]["macro_f1"] is None
    assert set(results["variants"]["E9"]["test"]) == {"binary_at_0.5", "binary_at_tuned_threshold"}
    assert "multiclass" not in results["variants"]["E9"]["test_diagnostic_distinct_feature_rows"]
    assert results["variants"]["E9"]["xgboost_parameters"]["eval_metric"] == "logloss"


def test_nothing_about_the_test_file_precedes_selection(env):
    for name in ("plan.json", "selection.json"):
        text = (env["base"] / name).read_text(encoding="utf-8")
        assert env["test_csv"].name not in text
        assert _sha(env["test_csv"]) not in text
        assert "test_file" not in text and "test_rows" not in text


def test_selection_is_frozen_before_the_test_file_is_opened(env, monkeypatch):
    opened = []

    def refuse(path):
        opened.append((path, (env["root"] / "reports" / "experiments" / "round1-blocked"
                              / "selection.json").is_file()))
        raise RuntimeError("test partition must not be needed for selection")

    monkeypatch.setattr(experiments, "load_test_partition", refuse)
    with pytest.raises(RuntimeError, match="must not be needed"):
        _round(env, "blocked")
    out = env["root"] / "reports" / "experiments" / "round1-blocked"
    assert opened == [(env["test_csv"], True)]  # selection.json existed when the test was requested
    assert not (out / "results.json").exists()
    # Deterministic records: byte-identical to the complete run.
    assert (out / "plan.json").read_bytes() == (env["base"] / "plan.json").read_bytes()
    assert (out / "selection.json").read_bytes() == (env["base"] / "selection.json").read_bytes()


def test_replacing_the_test_csv_cannot_change_the_selection_record(env, tmp_path):
    other = tmp_path / "another_test.csv"
    frame = pd.concat([generate(900, seed=77), data.load_csv(env["train_csv"]).iloc[:500]],
                      ignore_index=True)  # fmt: skip
    frame["sbytes"] = frame["sbytes"] * 3 + 11
    frame.to_csv(other, index=False)
    out = _round(env, "othertest", test_csv=other)
    base_selection, selection = (_json(p / "selection.json") for p in (env["base"], out))
    assert (out / "selection.json").read_bytes() == (env["base"] / "selection.json").read_bytes()
    assert (out / "plan.json").read_bytes() == (env["base"] / "plan.json").read_bytes()
    assert selection["selection"] == base_selection["selection"]
    for vid, variant in selection["variants"].items():
        reference = base_selection["variants"][vid]
        assert variant["validation"] == reference["validation"]
        assert variant["attack_threshold"] == reference["attack_threshold"]
        assert variant["training_weights"] == reference["training_weights"]
    results, base_results = _json(out / "results.json"), _json(env["base"] / "results.json")
    assert results["test_file"]["sha256"] != base_results["test_file"]["sha256"]
    assert results["variants"]["E0"]["test"] != base_results["variants"]["E0"]["test"]
    assert results["selected_variant"] == base_results["selected_variant"]


def test_missing_test_csv_fails_only_after_selection(env, tmp_path):
    with pytest.raises(data.DatasetError, match="not found"):
        _round(env, "notest", test_csv=tmp_path / "does_not_exist.csv")
    out = env["root"] / "reports" / "experiments" / "round1-notest"
    assert (out / "selection.json").read_bytes() == (env["base"] / "selection.json").read_bytes()
    assert not (out / "results.json").exists() and not (out / "results.md").exists()


@pytest.mark.parametrize("kind", ["ones", "extreme"])
def test_report_only_weights_cannot_change_any_decision(env, monkeypatch, kind):
    def fake(validation, training_file_rows):
        if kind == "ones":
            return np.ones(len(validation))
        weights = np.ones(len(validation))
        weights[(validation[C] == "Worms").to_numpy()] = 1e6
        weights[::7] = 5000.0
        return weights

    monkeypatch.setattr(experiments, "validation_diagnostic_counts", fake)
    out = _round(env, f"diag-{kind}")
    selection, base = _json(out / "selection.json"), _json(env["base"] / "selection.json")
    changed_report, base_report = selection.pop("report_only"), base.pop("report_only")
    assert selection == base  # selected variant, thresholds, rounds, metrics, weight hashes
    assert changed_report != base_report  # only the report-only block moved
    results, base_results = _json(out / "results.json"), _json(env["base"] / "results.json")
    for vid in results["variants"]:
        assert results["variants"][vid]["test"] == base_results["variants"][vid]["test"]


# ----------------------------------------------------------------------------- baseline gate


def _copy_reference(env, tmp_path: Path) -> Path:
    root = tmp_path / "copy"
    shutil.copytree(env["root"] / "models", root / "models")
    (root / "reports").mkdir()
    for name in ("model_evaluation.json", "dataset_report.json", "model_comparison.md"):
        shutil.copy2(env["root"] / "reports" / name, root / "reports" / name)
    return root


def _tamper(root: Path) -> None:
    path = root / "reports" / "model_evaluation.json"
    evaluation = _json(path)
    evaluation["candidates"]["xgboost"]["boosting_rounds_used"] += 5
    path.write_text(json.dumps(evaluation), encoding="utf-8")


def test_gate_failure_stops_before_selection_and_before_the_test_file(env, tmp_path, monkeypatch):
    root = _copy_reference(env, tmp_path)
    _tamper(root)
    opened = []
    monkeypatch.setattr(experiments, "load_test_partition",
                        lambda path: opened.append(path) or (_ for _ in ()).throw(AssertionError))
    with pytest.raises(BaselineGateError, match="does not reproduce the stored baseline"):
        _round(env, "gate", root=root)
    out = root / "reports" / "experiments" / "round1-gate"
    assert sorted(p.name for p in out.iterdir()) == [
        "baseline_gate.json", "experiment.log", "plan.json"]  # fmt: skip
    gate = _json(out / "baseline_gate.json")
    assert gate["status"] == "failed"
    assert [m["item"] for m in gate["mismatches"]] == ["boosting_rounds"]
    assert opened == []
    log = (out / "experiment.log").read_text(encoding="utf-8")
    assert "Fitting E0" in log and "Fitting E1" not in log  # stopped right after E0


def test_gate_override_is_recorded_everywhere(env, tmp_path):
    root = _copy_reference(env, tmp_path)
    _tamper(root)
    out = _round(env, "override", root=root, allow_baseline_mismatch=True)
    selection = _json(out / "selection.json")
    assert selection["baseline_gate"]["status"] == "failed_overridden"
    assert selection["baseline_gate"]["mismatches"][0]["item"] == "boosting_rounds"
    assert selection["e0_is_stored_baseline"] is False
    assert _json(out / "plan.json")["allow_baseline_mismatch"] is True
    assert _json(out / "results.json")["baseline_gate_status"] == "failed_overridden"
    text = (out / "results.md").read_text(encoding="utf-8")
    assert "BASELINE GATE FAILED_OVERRIDDEN" in text and "NOT the stored baseline" in text
    assert not (out / "baseline_gate.json").exists()


def test_missing_reference_stops_the_run(env, tmp_path):
    root = tmp_path / "empty"
    (root / "models").mkdir(parents=True)
    (root / "reports").mkdir()
    with pytest.raises(BaselineGateError, match="no_reference"):
        _round(env, "noref", root=root)
    out = root / "reports" / "experiments" / "round1-noref"
    assert _json(out / "baseline_gate.json")["status"] == "no_reference"
    assert not (out / "selection.json").exists()


@pytest.mark.parametrize("item", ["training_csv_sha256", "validation_macro_f1",
                                  "validation_confusion_matrix", "attack_threshold_6dp"])
def test_gate_compares_every_listed_item(item):
    observed = {
        "training_csv_name": "train.csv", "training_csv_sha256": "a" * 64,
        "train_fit_rows": 10, "validation_rows": 5, "model_input_columns": ["x", "y"],
        "boosting_rounds": 7, "attack_threshold_6dp": 0.5, "validation_macro_f1": 0.6,
        "validation_confusion_matrix": [[1, 0], [0, 1]], "environment": {"python": "3.11.9"},
    }  # fmt: skip
    reference = {
        "model_version": "v", "source_files": {"train.csv": {"sha256": "a" * 64}},
        "train_fit_rows": 10, "validation_rows": 5, "model_input_columns": ["x", "y"],
        "boosting_rounds": 7, "attack_threshold_6dp": 0.5, "validation_macro_f1": 0.6,
        "validation_confusion_matrix": [[1, 0], [0, 1]], "environment": {"python": "3.11.9"},
    }  # fmt: skip
    assert experiments.check_baseline(reference, "", dict(observed))["status"] == "passed"
    changed = dict(observed)
    changed[item] = "b" * 64 if item.endswith("sha256") else (
        [[0, 1], [1, 0]] if item.endswith("matrix") else 0.123)
    gate = experiments.check_baseline(reference, "", changed)
    assert gate["status"] == "failed" and [m["item"] for m in gate["mismatches"]] == [item]


# ----------------------------------------------------------------------------- file protection


def test_existing_models_reports_and_logs_are_untouched(env):
    assert env["after_base"] == env["before"]  # same sizes, timestamps and contents
    now = _snapshot(env["root"], exclude=env["root"] / "reports" / "experiments")
    assert now == env["before"]  # ... and still so after every other round in this module
    assert not any(env["root"].glob("**/bundle.joblib.tmp"))
    bundles = list((env["root"] / "models").glob("*/bundle.joblib"))
    assert len(bundles) == 1  # the experiments saved no model
    pointer = _json(env["root"] / "models" / "current.json")
    assert pointer["version"] == bundles[0].parent.name


def test_round_writes_only_inside_its_own_folder(env, tmp_path):
    root = _copy_reference(env, tmp_path)
    before = set(_snapshot(root))
    out = _round(env, "own", root=root)
    created = set(_snapshot(root)) - before
    assert created and all(Path(name).parts[:3] == ("reports", "experiments", out.name)
                           for name in created)
    project = Paths()
    for folder in (project.logs, project.models, project.reports):
        assert tmp_path not in folder.parents  # sanity: the real project folders are elsewhere


def test_existing_output_folder_is_never_overwritten(env):
    before = _snapshot(env["base"])
    with pytest.raises(ExperimentError, match="already exists"):
        _round(env, "base")
    assert _snapshot(env["base"]) == before


def test_baseline_training_workflow_is_unchanged_by_the_experiments(env, tmp_path):
    reference = _json(env["root"] / "reports" / "model_evaluation.json")["candidates"]
    again = run_training(
        data.load_csv(env["train_csv"]), data.load_csv(env["test_csv"]), TrainingConfig.quick(),
        models_dir=tmp_path / "m", reports_dir=tmp_path / "r", data_source="synthetic",
    )["evaluation"]["candidates"]  # fmt: skip
    for name in ("logistic_regression", "random_forest", "xgboost"):
        assert again[name]["validation"] == reference[name]["validation"]
        assert again[name]["test"] == reference[name]["test"]
        assert again[name]["tuned_attack_threshold"] == reference[name]["tuned_attack_threshold"]


def test_plan_records_baseline_source_hashes(env):
    plan = _json(env["base"] / "plan.json")
    package = Path(experiments.__file__).parent
    assert set(plan["baseline_source_sha256"]) == set(experiments.BASELINE_SOURCE_FILES)
    for name, digest in plan["baseline_source_sha256"].items():
        assert digest == _sha(package / name)
    assert plan["training_file"]["sha256"] == _sha(env["train_csv"])
    assert plan["training_config"]["n_jobs"] == 2  # taken from the stored baseline


def test_cli_reports_a_missing_training_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(experiments, "Paths", lambda: Paths(root=tmp_path))
    assert experiments.main(["--train", str(tmp_path / "nope.csv")]) == 2
    assert "Training file not found" in capsys.readouterr().out
    assert not (tmp_path / "reports").exists()  # nothing was created
