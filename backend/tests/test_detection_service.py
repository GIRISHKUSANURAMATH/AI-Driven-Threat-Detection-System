"""The detection service: exact delegation to the model provider, notes, summary, failures.

Models are trained on SYNTHETIC data (conftest); scores mean nothing about quality.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
from threat_ml import schema
from threat_ml.inference import DetectionEngine
from threat_ml.registry import load_bundle
from threat_ml.synthetic import generate

from threat_api.inference.provider import (
    LoadedModel,
    ModelOutputInvalid,
    ModelUnavailable,
    UnavailableModel,
    load_active_model,
)
from threat_api.schemas.detection import Flow
from threat_api.services import detection as service


def flows(rows: int = 30, seed: int = 4) -> list[Any]:
    records = json.loads(generate(rows, seed=seed)[schema.ALL_FEATURES].to_json(orient="records"))
    return [Flow.model_validate({**r, "flow_id": f"f-{i}"}) for i, r in enumerate(records)]


@pytest.fixture()
def loaded(model_tree: Path) -> LoadedModel:
    model = load_active_model(model_tree / "models")
    assert isinstance(model, LoadedModel)
    return model


def test_results_equal_the_detection_engine_on_the_same_rows(
    loaded: LoadedModel, model_tree: Path
) -> None:
    batch = flows(40)
    detection = service.detect(loaded, batch, {})
    direct = DetectionEngine(load_bundle(model_tree / "models")).analyze(service.to_frame(batch))
    got = pd.DataFrame([r.model_dump() for r in detection.results])
    for column in ("verdict", "predicted_category", "attack_score", "category_confidence",
                   "anomaly_percentile", "is_anomalous"):
        assert got[column].tolist() == direct[column].tolist(), column


def test_the_frame_has_the_engines_columns_in_order(loaded: LoadedModel) -> None:
    frame = service.to_frame(flows(3))
    assert list(frame.columns) == schema.ALL_FEATURES
    assert "flow_id" not in frame.columns


def test_order_and_flow_ids_are_preserved(loaded: LoadedModel) -> None:
    batch = flows(25)
    detection = service.detect(loaded, batch, {})
    assert [r.index for r in detection.results] == list(range(25))
    assert [r.flow_id for r in detection.results] == [f"f-{i}" for i in range(25)]


def test_summary_counts_add_up(loaded: LoadedModel) -> None:
    detection = service.detect(loaded, flows(60), {})
    summary = detection.summary
    verdicts = Counter(r.verdict for r in detection.results)
    assert summary.flows == 60
    expected = {k: verdicts[k] for k in ("attack", "suspicious", "benign")}
    assert summary.verdicts.model_dump() == expected
    assert sum(summary.predicted_categories.values()) == 60
    assert summary.model_version == loaded.info.version  # type: ignore[union-attr]
    assert summary.attack_threshold == loaded.info.attack_threshold  # type: ignore[union-attr]
    assert "not confirmed incidents" in summary.interpretation
    assert summary.processing_ms >= 0


def test_verdict_rules_follow_threshold_and_anomaly(loaded: LoadedModel) -> None:
    detection = service.detect(loaded, flows(80), {})
    threshold = detection.summary.attack_threshold
    for result in detection.results:
        if result.attack_score >= threshold:
            assert result.verdict == "attack"
        elif result.is_anomalous:
            assert result.verdict == "suspicious" and result.predicted_category == "Normal"
        else:
            assert result.verdict == "benign" and result.predicted_category == "Normal"


def test_reliability_is_attached_from_the_given_mapping(loaded: LoadedModel) -> None:
    detection = service.detect(loaded, flows(50), {"Normal": "normal", "DoS": "low"})
    for result in detection.results:
        expected = {"Normal": "normal", "DoS": "low"}.get(result.predicted_category, "unknown")
        assert result.category_reliability == expected


def test_known_categories_come_from_the_fitted_model(loaded: LoadedModel) -> None:
    info = loaded.info
    assert info is not None
    for column in ("proto", "service", "state"):
        values = info.known_values(column)
        assert values  # normalised like training: lower-case, service "-" -> "none"
        assert all(v == v.lower() for v in values)
    assert "none" in (info.known_values("service") or set())
    assert "-" not in (info.known_values("service") or set())


def test_training_style_values_get_no_note_and_unseen_values_do(loaded: LoadedModel) -> None:
    batch = flows(4)
    detection = service.detect(loaded, batch, {})
    assert all(r.notes == [] for r in detection.results)  # synthetic values are all known
    odd = [
        Flow.model_validate({**batch[0].model_dump(), "proto": "zzz-proto"}),
        Flow.model_validate({**batch[1].model_dump(), "service": "zzz", "state": "QQQ"}),
        Flow.model_validate({**batch[2].model_dump(), "proto": " TCP".strip().upper()}),
        Flow.model_validate({**batch[3].model_dump(), "service": "-"}),
    ]
    notes = [r.notes for r in service.detect(loaded, odd, {}).results]
    assert notes[0] == [service.UNSEEN_NOTE.format(column="proto")]
    assert notes[1] == [
        service.UNSEEN_NOTE.format(column="service"),
        service.UNSEEN_NOTE.format(column="state"),
    ]
    assert notes[2] == []  # "TCP" normalises to the training value "tcp"
    assert notes[3] == []  # "-" normalises to the training value "none"
    for note_list in notes:
        assert all("zzz" not in n and "QQQ" not in n for n in note_list)


def test_no_notes_when_known_values_are_unavailable(loaded: LoadedModel) -> None:
    from dataclasses import replace

    info = loaded.info
    assert info is not None
    loaded.model_info = replace(info, known_categories=())
    odd = [Flow.model_validate({**flows(1)[0].model_dump(), "proto": "zzz"})]
    assert service.detect(loaded, odd, {}).results[0].notes == []


def test_unavailable_model() -> None:
    with pytest.raises(ModelUnavailable):
        service.detect(UnavailableModel(), flows(2), {})


def test_invalid_model_output_is_refused(
    loaded: LoadedModel, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(loaded.engine, "analyze", lambda frame: pd.DataFrame({"x": [1]}))
    with pytest.raises(ModelOutputInvalid):
        service.detect(loaded, flows(2), {})


def test_engine_exceptions_become_a_generic_error(
    loaded: LoadedModel, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def explode(frame: pd.DataFrame) -> pd.DataFrame:
        raise MemoryError("internal detail /secret/path")

    monkeypatch.setattr(loaded.engine, "analyze", explode)
    with pytest.raises(service.InferenceFailed) as caught:
        service.detect(loaded, flows(2), {})
    assert caught.value.status_code == 500 and caught.value.code == "inference_failed"
    assert "secret" not in caught.value.message
    assert "Inference failed: MemoryError" in caplog.text and "/secret/path" not in caplog.text


def test_category_reliability_mapping() -> None:
    evaluation = {"categories": {"DoS": {"reliability": "low"}, "Normal": {"reliability": "normal"},
                                 "Bad": "not-a-dict"}}
    assert service.category_reliability(evaluation) == {"DoS": "low", "Normal": "normal"}
    assert service.category_reliability(None) == {}
    assert service.category_reliability({}) == {}
