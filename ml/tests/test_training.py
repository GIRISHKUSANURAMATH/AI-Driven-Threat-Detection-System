from __future__ import annotations

import json

import numpy as np
import pandas as pd
import pytest

from threat_ml import data, schema
from threat_ml.config import Paths, TrainingConfig
from threat_ml.inference import RESULT_COLUMNS, DetectionEngine
from threat_ml.registry import ModelNotFoundError, list_versions, load_bundle
from threat_ml.synthetic import generate
from threat_ml.train import DIAGNOSTIC_KEY, DISTINCT_KEY, main, run_training


def test_all_candidates_are_evaluated_on_validation_and_test(trained):
    evaluation = trained["evaluation"]
    assert set(evaluation["candidates"]) == {"logistic_regression", "random_forest", "xgboost"}
    for result in evaluation["candidates"].values():
        for split in ("validation", "test"):
            multi = result[split]["multiclass"]
            assert 0 <= multi["macro_f1"] <= 1
            assert len(multi["per_class"]) == 10
            binary = result[split]["binary_at_tuned_threshold"]
            for key in ("precision", "recall", "f1", "false_positive_rate",
                        "false_negative_rate", "roc_auc", "pr_auc"):
                assert 0 <= binary[key] <= 1
        assert result["training_seconds"] >= 0 and result["inference_ms_per_1000_flows"] > 0


def test_selection_uses_validation_not_test(trained):
    evaluation = trained["evaluation"]
    best = max(evaluation["candidates"],
               key=lambda n: evaluation["candidates"][n]["validation"]["multiclass"]["macro_f1"])
    assert evaluation["selected_model"] == best


def test_models_learn_the_synthetic_signal(trained):
    # Sanity check that the pipeline is wired correctly, not a performance claim.
    selected = trained["evaluation"]["selected_model"]
    test = trained["evaluation"]["candidates"][selected]["test"]
    assert test["multiclass"]["macro_f1"] > 0.6
    assert test["binary_at_tuned_threshold"]["roc_auc"] > 0.9


def test_anomaly_detector_false_positive_rate_tracks_its_quantile(trained):
    anomaly = trained["evaluation"]["anomaly_detector"]
    assert anomaly["threshold_percentile"] == 95.0
    assert abs(anomaly["validation"]["false_positive_rate"] - 0.05) < 0.03
    assert set(anomaly["test"]["flagged_share_by_class"]) == set(trained["metadata"]["class_names"])


def test_reports_and_metadata_are_written(trained):
    reports = trained["root"] / "reports"
    for name in ("dataset_report.json", "model_evaluation.json", "model_comparison.md"):
        assert (reports / name).stat().st_size > 0
    assert "SYNTHETIC" in (reports / "model_comparison.md").read_text(encoding="utf-8")
    meta = trained["metadata"]
    json.dumps(meta)  # must be serialisable
    assert meta["data_source"] == "synthetic"
    assert {"python", "scikit_learn", "xgboost", "numpy", "pandas"} <= set(meta["environment"])
    assert not set(schema.EXCLUDED_FEATURES) & set(meta["model_input_columns"])


def test_saved_bundle_reloads_and_predicts_identically(trained, raw_test):
    models_dir = trained["root"] / "models"
    bundle = load_bundle(models_dir)
    assert bundle.version == trained["metadata"]["version"]
    assert [m["version"] for m in list_versions(models_dir)] == [bundle.version]
    first = DetectionEngine(bundle).analyze(raw_test)
    second = DetectionEngine(load_bundle(models_dir, bundle.version)).analyze(raw_test)
    assert first.equals(second)


def test_engine_output_contract(trained, raw_test):
    engine = DetectionEngine(load_bundle(trained["root"] / "models"))
    unlabelled = raw_test.drop(columns=["id", "attack_cat", "label"])
    result = engine.analyze(unlabelled)
    assert list(result.columns) == RESULT_COLUMNS and len(result) == len(unlabelled)
    assert set(result["verdict"]) <= {"benign", "suspicious", "attack"}
    assert result["attack_score"].between(0, 1).all()
    assert result["anomaly_percentile"].between(0, 100).all()
    attacks = result["verdict"] == "attack"
    assert (result.loc[attacks, "predicted_category"] != "Normal").all()
    assert (result.loc[~attacks, "predicted_category"] == "Normal").all()
    assert (result.loc[result["verdict"] == "suspicious", "is_anomalous"]).all()
    assert engine.analyze(unlabelled.head(1)).shape == (1, len(RESULT_COLUMNS))
    assert engine.analyze(unlabelled.head(0)).empty


def test_engine_tolerates_dirty_input_and_rejects_missing_columns(trained, raw_test):
    engine = DetectionEngine(load_bundle(trained["root"] / "models"))
    dirty = raw_test.head(4).copy()
    dirty["sbytes"] = dirty["sbytes"].astype(object)
    dirty.loc[dirty.index[0], "sbytes"] = "not-a-number"
    dirty.loc[dirty.index[1], "proto"] = None
    dirty.loc[dirty.index[2], "service"] = "brand-new-service"
    assert len(engine.analyze(dirty)) == 4
    with pytest.raises(ValueError, match="Missing feature columns"):
        engine.analyze(raw_test.drop(columns=["dur"]))


def test_training_is_reproducible(tmp_path, raw_train, raw_test):
    runs = []
    for name in ("a", "b"):
        result = run_training(raw_train, raw_test, TrainingConfig.quick(),
                              models_dir=tmp_path / name / "m", reports_dir=tmp_path / name / "r",
                              data_source="synthetic")
        runs.append(result["evaluation"])
    for model in runs[0]["candidates"]:
        assert (runs[0]["candidates"][model]["test"]["multiclass"]
                == runs[1]["candidates"][model]["test"]["multiclass"])
    assert runs[0]["anomaly_detector"]["test"] == runs[1]["anomaly_detector"]["test"]


def test_unseen_test_class_is_reported_not_silently_dropped(tmp_path, raw_test):
    train = generate(1500, seed=9)
    train = train[train["attack_cat"] != "Worms"]
    from threat_ml.data import DatasetError
    with pytest.raises(DatasetError, match="absent from training data"):
        run_training(train, raw_test, TrainingConfig.quick(), models_dir=tmp_path / "m",
                     reports_dir=tmp_path / "r", data_source="synthetic")


def test_load_without_model_gives_clear_error(tmp_path):
    with pytest.raises(ModelNotFoundError, match="Train one first"):
        load_bundle(tmp_path)


def test_cli_explains_missing_dataset(tmp_path, capsys):
    code = main(["--train", str(tmp_path / "a.csv"), "--test", str(tmp_path / "b.csv")])
    assert code == 2
    assert "research.unsw.edu.au" in capsys.readouterr().out


def test_cli_never_writes_to_the_project_log(tmp_path):
    project_log = Paths().logs / "train.log"  # the real file; only inspected, never opened
    before = project_log.stat() if project_log.exists() else None
    assert main(["--train", str(tmp_path / "a.csv"), "--test", str(tmp_path / "b.csv")]) == 2
    after = project_log.stat() if project_log.exists() else None
    assert (before is None) == (after is None)
    if before is not None and after is not None:
        assert (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns)
    assert (tmp_path / "logs" / "train.log").is_file()  # the CLI logged to the temporary folder


def test_probabilities_are_valid(trained, raw_test):
    bundle = load_bundle(trained["root"] / "models")
    from threat_ml.data import clean_features
    cleaned, _ = clean_features(raw_test[schema.ALL_FEATURES])
    proba = bundle.classifier.predict_proba(bundle.preprocessor.transform(cleaned))
    np.testing.assert_allclose(proba.sum(axis=1), 1.0, atol=1e-5)


def test_test_partition_cannot_influence_training(tmp_path, raw_train, raw_test):
    """Train twice on the same training data with two unrelated test partitions.

    Everything learned from data (preprocessing, models, thresholds, selection,
    validation metrics) must be identical; only the test metrics may differ.
    """
    other_test = generate(900, seed=77)
    other_test["sbytes"] = other_test["sbytes"] * 1000 + 5
    other_test["proto"] = "zzz"
    # Also feed training rows back in as "test" rows (some relabelled) and make the
    # test partition larger than the training partition.
    echoed = raw_train.copy()
    echoed.loc[echoed.index[:400], ["attack_cat", "label"]] = ["Normal", 0]
    other_test = pd.concat([other_test, echoed, generate(2500, seed=78)], ignore_index=True)
    results, probes = [], []
    probe = generate(300, seed=5).drop(columns=["id", "attack_cat", "label"])
    for name, test in (("a", raw_test), ("b", other_test)):
        result = run_training(raw_train, test, TrainingConfig.quick(),
                              models_dir=tmp_path / name / "m", reports_dir=tmp_path / name / "r",
                              data_source="synthetic")
        results.append(result)
        probes.append(DetectionEngine(load_bundle(tmp_path / name / "m")).analyze(probe))
    a, b = (r["evaluation"] for r in results)
    assert a["selected_model"] == b["selected_model"]
    for model in a["candidates"]:
        assert a["candidates"][model]["validation"] == b["candidates"][model]["validation"]
        assert (a["candidates"][model]["tuned_attack_threshold"]
                == b["candidates"][model]["tuned_attack_threshold"])
        assert a["candidates"][model]["test"] != b["candidates"][model]["test"]
    assert a["anomaly_detector"]["validation"] == b["anomaly_detector"]["validation"]
    assert results[0]["metadata"]["split_rows"]["train_fit_rows"] == (
        results[1]["metadata"]["split_rows"]["train_fit_rows"])
    assert results[0]["metadata"]["features_dropped_by_selection"] == (
        results[1]["metadata"]["features_dropped_by_selection"])
    assert results[0]["metadata"]["attack_threshold"] == results[1]["metadata"]["attack_threshold"]
    overlap = results[1]["dataset_report"]["train_test_overlap"]
    assert overlap["versus_train_fit"]["shared_feature_groups"] > 0
    assert overlap["versus_validation"]["shared_feature_groups"] > 0
    # The diagnostic subsets differ completely, yet nothing learned changed (asserted above).
    assert (a["test_evaluations"]["diagnostic"]["rows_excluded"]
            != b["test_evaluations"]["diagnostic"]["rows_excluded"])
    assert (results[0]["metadata"]["model_input_columns"]
            == results[1]["metadata"]["model_input_columns"])
    assert probes[0].equals(probes[1])


def test_low_memory_and_jobs_flags_are_accepted(tmp_path):
    code = main(["--low-memory", "--jobs", "1",
                 "--train", str(tmp_path / "a.csv"), "--test", str(tmp_path / "b.csv")])
    assert code == 2  # flags parse; the run stops only because the dataset is absent


# --- Primary and diagnostic test evaluations ---------------------------------------


def _run(tmp_path, name, train, test):
    result = run_training(train, test, TrainingConfig.quick(), models_dir=tmp_path / name / "m",
                          reports_dir=tmp_path / name / "r", data_source="synthetic")
    result["models_dir"] = tmp_path / name / "m"
    result["report_text"] = (tmp_path / name / "r" / "model_comparison.md").read_text("utf-8")
    return result


def _decisions(result, probe):
    """Everything that is learned or decided during training."""
    evaluation = result["evaluation"]
    return {
        "selected": evaluation["selected_model"],
        "thresholds": {n: c["tuned_attack_threshold"] for n, c in evaluation["candidates"].items()},
        "validation": {n: c["validation"] for n, c in evaluation["candidates"].items()},
        "anomaly_validation": evaluation["anomaly_detector"]["validation"],
        "split_rows": {
            k: v for k, v in result["metadata"]["split_rows"].items() if k != "test_rows"
        },
        "inputs": result["metadata"]["model_input_columns"],
        "predictions": DetectionEngine(load_bundle(result["models_dir"])).analyze(probe).to_dict(),
    }


def test_primary_and_diagnostic_evaluations_are_both_reported(tmp_path, raw_train, raw_test):
    prepared = data.prepare(raw_train, raw_test, seed=42, validation_fraction=0.2)
    echoed = prepared.train_fit.head(120).copy()
    echoed.insert(0, "id", range(50_000, 50_120))
    test = pd.concat([raw_test, echoed], ignore_index=True)
    result = _run(tmp_path, "x", raw_train, test)
    info = result["evaluation"]["test_evaluations"]
    primary, diagnostic = info["primary"], info["diagnostic"]
    assert primary["rows"] == len(test) and sum(primary["class_counts"].values()) == len(test)
    assert diagnostic["rows_excluded"] == 120
    assert diagnostic["rows"] == len(test) - 120
    assert sum(diagnostic["class_counts"].values()) == diagnostic["rows"]
    assert sum(diagnostic["class_counts_excluded"].values()) == 120
    assert "not a replacement benchmark" in diagnostic["label"].lower()
    assert "validation" in info["validation_overlap"]["note"].lower()
    for candidate in result["evaluation"]["candidates"].values():
        full, subset = candidate["test"], candidate[DIAGNOSTIC_KEY]
        assert sum(c["support"] for c in full["multiclass"]["per_class"].values()) == len(test)
        assert subset["rows"] == diagnostic["rows"]
        assert "DIAGNOSTIC SUBSET" in subset["label"]
        supports = {n: c["support"] for n, c in subset["multiclass"]["per_class"].items()}
        assert supports == diagnostic["class_counts"]
    assert result["evaluation"]["anomaly_detector"][DIAGNOSTIC_KEY]["rows"] == diagnostic["rows"]
    assert "DIAGNOSTIC SUBSET" in result["report_text"]
    assert "Not a replacement benchmark" in result["report_text"]


def test_diagnostic_handles_absent_and_tiny_classes(tmp_path, raw_train):
    prepared = data.prepare(raw_train, raw_train.head(50), seed=42, validation_fraction=0.2)
    fit = prepared.train_fit
    # Test partition: every Worms and Shellcode row comes from train_fit (so both vanish from
    # the diagnostic subset), plus fresh rows with only three unmatched Analysis rows.
    echoed = fit[fit["attack_cat"].isin(["Worms", "Shellcode"])].copy()
    echoed.insert(0, "id", range(60_000, 60_000 + len(echoed)))
    fresh = generate(800, seed=31)
    fresh = fresh[~fresh["attack_cat"].isin(["Worms", "Shellcode"])]
    analysis = fresh[fresh["attack_cat"] == "Analysis"]
    fresh = pd.concat([fresh[fresh["attack_cat"] != "Analysis"], analysis.head(3)])
    result = _run(tmp_path, "y", raw_train, pd.concat([fresh, echoed], ignore_index=True))
    diagnostic = result["evaluation"]["test_evaluations"]["diagnostic"]
    assert diagnostic["classes_absent"] == ["Shellcode", "Worms"]
    assert diagnostic["classes_with_few_rows"]["Analysis"] == 3
    for candidate in result["evaluation"]["candidates"].values():
        multi = candidate[DIAGNOSTIC_KEY]["multiclass"]
        assert multi["classes_absent"] == ["Shellcode", "Worms"]
        assert multi["per_class"]["Worms"]["f1"] is None
        assert "Worms" not in multi["macro_averaged_over_classes"]
        assert 0 <= multi["macro_f1"] <= 1
        # The primary evaluation still scores every class on every row.
        assert candidate["test"]["multiclass"]["per_class"]["Worms"]["support"] > 0
    assert "Shellcode" in result["report_text"]


def test_diagnostic_with_no_remaining_rows_is_reported_not_crashed(tmp_path, raw_train):
    prepared = data.prepare(raw_train, raw_train.head(50), seed=42, validation_fraction=0.2)
    test = prepared.train_fit.copy()
    test.insert(0, "id", range(1, len(test) + 1))
    result = _run(tmp_path, "z", raw_train, test)
    diagnostic = result["evaluation"]["test_evaluations"]["diagnostic"]
    assert diagnostic["rows"] == 0 and diagnostic["rows_excluded"] == len(test)
    for candidate in result["evaluation"]["candidates"].values():
        assert candidate[DIAGNOSTIC_KEY]["rows"] == 0
        assert candidate["test"]["multiclass"]["accuracy"] > 0
    assert "was not scored" in result["report_text"]


def test_diagnostic_reporting_cannot_change_training_decisions(tmp_path, monkeypatch, raw_train,
                                                               raw_test):
    """Force the feature-match mask to arbitrary values; every training decision must hold."""
    probe = generate(300, seed=5).drop(columns=["id", "attack_cat", "label"])
    baseline = _decisions(_run(tmp_path, "base", raw_train, raw_test), probe)
    real_match = data.rows_with_feature_match
    real_first = data.first_occurrence_of_feature_rows
    real_ceiling = data.label_conflict_ceiling
    rng = np.random.default_rng(0)
    fakes = {
        "all_matched": lambda frame, reference: np.ones(len(frame), dtype=bool),
        "none_matched": lambda frame, reference: np.zeros(len(frame), dtype=bool),
        "random": lambda frame, reference: rng.random(len(frame)) < 0.5,
    }
    for name, fake in fakes.items():
        monkeypatch.setattr(data, "rows_with_feature_match", fake)
        # The distinct-rows mask and the ceiling report are forced to arbitrary values too.
        monkeypatch.setattr(data, "first_occurrence_of_feature_rows",
                            lambda frame, fake=fake: ~fake(frame, frame))
        monkeypatch.setattr(data, "label_conflict_ceiling",
                            lambda frame: {"rows": len(frame), "multiclass_accuracy_ceiling": 0.0,
                                           "binary_accuracy_ceiling": 0.0,
                                           "rows_in_conflicting_groups": 0, "per_class": {}})
        outcome = _run(tmp_path, name, raw_train, raw_test)
        monkeypatch.setattr(data, "rows_with_feature_match", real_match)
        monkeypatch.setattr(data, "first_occurrence_of_feature_rows", real_first)
        monkeypatch.setattr(data, "label_conflict_ceiling", real_ceiling)
        assert _decisions(outcome, probe) == baseline, name
        # The primary test result does not depend on the mask either.
        for model, candidate in outcome["evaluation"]["candidates"].items():
            assert candidate["test"]["multiclass"]["macro_f1"] >= 0, model


def test_primary_test_result_is_unchanged_by_the_diagnostic(tmp_path, monkeypatch, raw_train,
                                                            raw_test):
    first = _run(tmp_path, "p1", raw_train, raw_test)["evaluation"]["candidates"]
    monkeypatch.setattr(data, "rows_with_feature_match",
                        lambda frame, reference: np.ones(len(frame), dtype=bool))
    monkeypatch.setattr(data, "first_occurrence_of_feature_rows",
                        lambda frame: np.zeros(len(frame), dtype=bool))
    second = _run(tmp_path, "p2", raw_train, raw_test)["evaluation"]["candidates"]
    for model in first:
        assert first[model]["test"] == second[model]["test"]


# --- Distinct-row diagnostic and label-conflict ceilings ---------------------------


def _test_with_repeats_and_conflicts(raw_test: pd.DataFrame) -> tuple[pd.DataFrame, int, int]:
    """Test partition with 150 exact repeats and 40 relabelled twins of existing rows."""
    repeats = raw_test.head(150).copy()
    attacks = raw_test[(raw_test["label"] == 1) & (raw_test["attack_cat"] != "DoS")]
    twins = attacks.iloc[200:240].copy()
    twins["attack_cat"] = "DoS"
    test = pd.concat([raw_test, repeats, twins], ignore_index=True)
    return test, len(raw_test), 40


def test_distinct_rows_diagnostic_is_reported_for_every_candidate(tmp_path, raw_train, raw_test):
    test, distinct, _ = _test_with_repeats_and_conflicts(raw_test)
    result = _run(tmp_path, "d", raw_train, test)
    evaluation = result["evaluation"]
    info = evaluation["test_evaluations"]["distinct_rows_diagnostic"]
    assert info["rows"] == distinct and info["rows_excluded"] == len(test) - distinct
    assert sum(info["class_counts"].values()) == distinct
    assert "not a replacement benchmark" in info["label"].lower()
    assert info["result_key"] == DISTINCT_KEY
    assert set(evaluation["candidates"]) == {"logistic_regression", "random_forest", "xgboost"}
    for candidate in evaluation["candidates"].values():
        subset = candidate[DISTINCT_KEY]
        assert subset["rows"] == distinct and "DIAGNOSTIC SUBSET" in subset["label"]
        supports = {n: c["support"] for n, c in subset["multiclass"]["per_class"].items()}
        assert supports == info["class_counts"]
        # The official evaluation still scores every published row.
        assert sum(c["support"] for c in candidate["test"]["multiclass"]["per_class"].values()) \
            == len(test)
    assert evaluation["anomaly_detector"][DISTINCT_KEY]["rows"] == distinct
    assert "## Diagnostic subset: distinct test feature rows" in result["report_text"]
    # The older selected-model-only block is still present and agrees on the row count.
    assert evaluation["selected_model_on_unique_test_rows"]["rows"] == distinct


def test_ceilings_reach_both_reports_and_bound_every_model(tmp_path, raw_train, raw_test):
    test, _, conflicts = _test_with_repeats_and_conflicts(raw_test)
    result = _run(tmp_path, "c", raw_train, test)
    in_dataset_report = result["dataset_report"]["label_conflict_ceilings"]
    in_evaluation = result["evaluation"]["test_evaluations"]["label_conflict_ceilings"]
    assert in_dataset_report == in_evaluation
    ceiling = in_evaluation["test"]
    assert ceiling["conflicting_groups"] == conflicts
    assert ceiling["multiclass_correct_at_best"] == len(test) - conflicts
    assert ceiling["per_class"]["DoS"]["rows_in_conflicting_groups"] == conflicts
    # Attack rows relabelled as another attack: no attack-vs-benign conflict.
    assert ceiling["binary_accuracy_ceiling"] == 1.0
    for name, candidate in result["evaluation"]["candidates"].items():
        accuracy = candidate["test"]["multiclass"]["accuracy"]
        assert accuracy <= ceiling["multiclass_accuracy_ceiling"] + 1e-9, name
    text = result["report_text"]
    assert "## Label-conflict ceilings (dataset property, not a model result)" in text
    assert "In conflicting groups" in text
    saved = json.loads((tmp_path / "c" / "r" / "dataset_report.json").read_text("utf-8"))
    assert saved["label_conflict_ceilings"]["used_to_change_training_data"] is False


def test_new_diagnostics_leave_training_and_official_result_unchanged(tmp_path, raw_train,
                                                                    raw_test):
    """Same training data, test partition with and without repeats and conflicts appended."""
    probe = generate(300, seed=5).drop(columns=["id", "attack_cat", "label"])
    plain = _run(tmp_path, "plain", raw_train, raw_test)
    test, _, _ = _test_with_repeats_and_conflicts(raw_test)
    noisy = _run(tmp_path, "noisy", raw_train, test)
    assert _decisions(plain, probe) == _decisions(noisy, probe)
    assert (plain["evaluation"]["test_evaluations"]["distinct_rows_diagnostic"]["rows_excluded"]
            != noisy["evaluation"]["test_evaluations"]["distinct_rows_diagnostic"]["rows_excluded"])


def test_download_help_points_to_files_that_exist() -> None:
    """The help shown when the dataset is missing names only files in the project."""
    import re
    from pathlib import Path

    from threat_ml import train

    root = Path(__file__).resolve().parents[2]
    named = re.findall(r"\b((?:docs|data)/[A-Za-z0-9_./-]+\.md)\b", train.DOWNLOAD_HELP)
    assert named, "the help should say where the dataset terms are"
    assert [n for n in named if not (root / n).is_file()] == []
