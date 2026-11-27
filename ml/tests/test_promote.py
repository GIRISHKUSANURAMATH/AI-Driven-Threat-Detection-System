"""The evaluation gate (threat_ml.promote) and candidate-only training."""

from __future__ import annotations

import json
import warnings
from pathlib import Path
from typing import Any

import pytest

from threat_ml import promote
from threat_ml.config import TrainingConfig
from threat_ml.synthetic import generate
from threat_ml.train import run_training

TEST_SHA = "a" * 64


def _evaluation(version: str, *, recall: float, fpr: float, macro_f1: float,
                complete: bool = True) -> dict[str, Any]:
    multiclass: dict[str, Any] = {"accuracy": 0.7, "macro_f1": macro_f1}
    if complete:
        matrix = {"labels": ["Normal"], "rows_true_cols_predicted": [[1]]}
        multiclass |= {"per_class": {"Normal": {"precision": 0.9}}, "confusion_matrix": matrix}
    return {"model_version": version, "selected_model": "xgboost", "candidates": {"xgboost": {
        "test": {"multiclass": multiclass, "binary_at_tuned_threshold": {
            "recall": recall, "false_positive_rate": fpr, "f1": 0.88, "roc_auc": 0.98,
            "threshold": 0.6}}}}}


def _model(root: Path, version: str, evaluation: dict[str, Any], *, reports: Path,
           source: str = "unsw-nb15", test_sha: str = TEST_SHA) -> None:
    folder = root / "models" / version
    folder.mkdir(parents=True)
    (folder / "bundle.joblib").write_bytes(b"not loaded by the gate")
    (folder / "metadata.json").write_text(json.dumps({
        "version": version, "data_source": source, "source_files": {
            "UNSW_NB15_testing-set.csv": {"sha256": test_sha, "bytes": 1}}}), encoding="utf-8")
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "model_evaluation.json").write_text(json.dumps(evaluation), encoding="utf-8")
    (reports / "model_comparison.md").write_text(f"# {version}\n", encoding="utf-8")


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    """An active model 'base' (recall 0.98, FPR 0.28, macro-F1 0.526)."""
    _model(tmp_path, "base", _evaluation("base", recall=0.98, fpr=0.28, macro_f1=0.526),
           reports=tmp_path / "reports")
    (tmp_path / "models" / "current.json").write_text('{"version": "base"}', encoding="utf-8")
    return tmp_path


def _candidate(project: Path, version: str = "cand", **kwargs: Any) -> None:
    metrics = {k: kwargs.pop(k) for k in ("recall", "fpr", "macro_f1", "complete") if k in kwargs}
    _model(project, version, _evaluation(version, **metrics),
           reports=project / "reports" / "candidates" / version, **kwargs)


def _state(project: Path) -> tuple[str, str]:
    return ((project / "models" / "current.json").read_text(encoding="utf-8"),
            (project / "reports" / "model_evaluation.json").read_text(encoding="utf-8"))


def test_a_better_candidate_passes_and_promotion_keeps_the_old_reports(project: Path) -> None:
    _candidate(project, recall=0.981, fpr=0.20, macro_f1=0.55)
    result = promote.check(project / "models", project / "reports", "cand")
    assert result.passed, result.checks
    promote.promote(project / "models", project / "reports", "cand", reason="lower FPR")
    assert json.loads((project / "models" / "current.json").read_text())["version"] == "cand"
    assert json.loads((project / "reports" / "model_evaluation.json").read_text())[
        "model_version"] == "cand"
    kept = project / "reports" / "history" / "base" / "model_evaluation.json"
    assert json.loads(kept.read_text())["model_version"] == "base"
    assert (project / "models" / "base" / "bundle.joblib").is_file()  # nothing deleted
    log = (project / "reports" / "promotions.log").read_text().splitlines()
    assert json.loads(log[-1])["from"] == "base" and json.loads(log[-1])["reason"] == "lower FPR"


@pytest.mark.parametrize(("metrics", "failed"), [
    ({"recall": 0.97, "fpr": 0.20, "macro_f1": 0.55}, "binary recall"),
    ({"recall": 0.98, "fpr": 0.29, "macro_f1": 0.55}, "binary false-positive rate"),
    ({"recall": 0.98, "fpr": 0.20, "macro_f1": 0.52}, "10-class macro-F1"),
    ({"recall": 0.99, "fpr": 0.10, "macro_f1": 0.60, "complete": False},
     "per-class metrics and confusion matrix"),
])
def test_each_gate_check_refuses_on_its_own(project: Path, metrics: dict[str, Any],
                                            failed: str) -> None:
    _candidate(project, **metrics)
    result = promote.check(project / "models", project / "reports", "cand")
    assert not result.passed
    assert failed in [name for name, ok, _ in result.checks if not ok]


def test_a_different_test_file_or_synthetic_data_is_refused(project: Path) -> None:
    _candidate(project, "other-test", recall=0.99, fpr=0.1, macro_f1=0.6, test_sha="b" * 64)
    failed = [n for n, ok, _ in promote.check(project / "models", project / "reports",
                                              "other-test").checks if not ok]
    assert failed == ["same test file"]
    _candidate(project, "synthetic", recall=0.99, fpr=0.1, macro_f1=0.6, source="synthetic")
    failed = [n for n, ok, _ in promote.check(project / "models", project / "reports",
                                              "synthetic").checks if not ok]
    assert "trained on UNSW-NB15" in failed


def test_the_cli_changes_nothing_without_confirm_or_after_a_failed_gate(
        project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from threat_ml import config

    monkeypatch.setattr(config.Paths, "root", project)
    monkeypatch.setattr(promote, "Paths", lambda: config.Paths(root=project))
    _candidate(project, "good", recall=0.981, fpr=0.2, macro_f1=0.55)
    _candidate(project, "bad", recall=0.9, fpr=0.2, macro_f1=0.55)
    before = _state(project)
    assert promote.main(["--version", "good"]) == 0
    assert "GATE PASSED (dry run)" in capsys.readouterr().out and _state(project) == before
    assert promote.main(["--version", "bad", "--confirm", "--reason", "x"]) == 1
    assert "GATE FAILED" in capsys.readouterr().out and _state(project) == before
    assert promote.main(["--version", "good", "--confirm"]) == 1  # a reason is required
    assert _state(project) == before
    assert promote.main(["--version", "good", "--confirm", "--reason", "better"]) == 0
    assert json.loads(_state(project)[0])["version"] == "good"


def test_training_with_activate_false_leaves_the_active_model_alone(tmp_path: Path) -> None:
    models, reports = tmp_path / "models", tmp_path / "reports"
    models.mkdir()
    (models / "current.json").write_text('{"version": "keep-me"}', encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        result = run_training(generate(800, seed=3), generate(300, seed=4), TrainingConfig.quick(),
                              models_dir=models, reports_dir=reports / "candidates" / "x",
                              data_source="synthetic", activate=False)
    version = result["metadata"]["version"]
    assert (models / version / "bundle.joblib").is_file()
    assert json.loads((models / "current.json").read_text())["version"] == "keep-me"
    assert not (reports / "model_evaluation.json").exists()
