"""Validation of detection input: every field, type, bound and rule."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError
from threat_ml import schema
from threat_ml.synthetic import generate

from threat_api.schemas import detection as ds
from threat_api.schemas.detection import AnalyzeBatchRequest, Flow


def valid_flow(seed: int = 1) -> dict[str, Any]:
    row = generate(1, seed=seed)[schema.ALL_FEATURES].iloc[0]
    return json.loads(row.to_json())


def errors_for(flow: dict[str, Any]) -> list[dict[str, Any]]:
    with pytest.raises(ValidationError) as caught:
        Flow.model_validate(flow)
    return [dict(error) for error in caught.value.errors()]


# --- the field lists match the ML schema exactly ---------------------------------


def test_fields_match_the_ml_schema_exactly() -> None:
    declared = set(ds.CATEGORICAL_FIELDS) | set(ds.COUNT_FIELDS) | set(ds.CONTINUOUS_FIELDS)
    assert declared == set(schema.ALL_FEATURES)
    assert len(ds.CATEGORICAL_FIELDS) + len(ds.COUNT_FIELDS) + len(ds.CONTINUOUS_FIELDS) == 42
    assert list(ds.CATEGORICAL_FIELDS) == schema.CATEGORICAL_FEATURES
    assert set(ds.COUNT_FIELDS) | set(ds.CONTINUOUS_FIELDS) == set(schema.NUMERIC_FEATURES)
    assert not set(ds.COUNT_FIELDS) & set(ds.CONTINUOUS_FIELDS)
    assert list(ds.UNUSED_FIELDS) == schema.EXCLUDED_FEATURES
    assert [f for f in schema.ALL_FEATURES if f not in schema.MODEL_FEATURES] == ["stcpb", "dtcpb"]
    assert set(Flow.model_fields) == set(schema.ALL_FEATURES) | {"flow_id"}


def test_a_synthetic_flow_is_valid_and_kept_unchanged() -> None:
    flow = valid_flow()
    parsed = Flow.model_validate(flow).model_dump(exclude={"flow_id"})
    assert parsed == flow  # values are passed through, not normalised here


# --- numbers ------------------------------------------------------------------------

BAD_NUMBERS = [
    ("string", "12"),
    ("bool-true", True),
    ("bool-false", False),
    ("null", None),
    ("nan", float("nan")),
    ("infinity", float("inf")),
    ("minus-infinity", float("-inf")),
    ("negative", -1),
    ("negative-float", -0.001),
    ("too-large", 1e13 + 1),
    ("huge", 1e300),
    ("list", [1]),
    ("object", {"v": 1}),
]


@pytest.mark.parametrize("field", ds.COUNT_FIELDS + ds.CONTINUOUS_FIELDS)
@pytest.mark.parametrize(("label", "value"), BAD_NUMBERS, ids=[b[0] for b in BAD_NUMBERS])
def test_numeric_fields_refuse_bad_values(field: str, label: str, value: Any) -> None:
    flow = valid_flow()
    flow[field] = value
    errors = errors_for(flow)
    assert [e["loc"] for e in errors] == [(field,)]


@pytest.mark.parametrize("field", ds.COUNT_FIELDS)
@pytest.mark.parametrize("value", [0.5, 3.25, 1e-9 + 2])
def test_count_fields_refuse_fractions(field: str, value: float) -> None:
    flow = valid_flow()
    flow[field] = value
    assert "whole number" in errors_for(flow)[0]["msg"]


@pytest.mark.parametrize("field", ds.COUNT_FIELDS)
def test_count_fields_accept_integral_floats_and_bounds(field: str) -> None:
    for value, expected in ((3.0, 3), (0, 0), (1e13, 10**13)):
        flow = valid_flow()
        flow[field] = value
        parsed = Flow.model_validate(flow)
        assert getattr(parsed, field) == expected and isinstance(getattr(parsed, field), int)


@pytest.mark.parametrize("field", ds.CONTINUOUS_FIELDS)
def test_continuous_fields_accept_fractions_and_bounds(field: str) -> None:
    for value in (0, 0.000123, 12.5, 1e13):
        flow = valid_flow()
        flow[field] = value
        assert getattr(Flow.model_validate(flow), field) == float(value)


def test_raw_json_nan_and_infinity_tokens_are_refused() -> None:
    # Python's json module accepts these non-standard tokens; the schema must not.
    for token in ("NaN", "Infinity", "-Infinity"):
        text = json.dumps(valid_flow()).replace('"sbytes": ', f'"sbytes": {token}, "x_": ', 1)
        data = json.loads(text)
        data.pop("x_")
        with pytest.raises(ValidationError):
            Flow.model_validate(data)


# --- categories and flow id -----------------------------------------------------


@pytest.mark.parametrize("field", ds.CATEGORICAL_FIELDS)
@pytest.mark.parametrize(
    "value",
    ["", " ", "tcp ", " tcp", "t" * 33, "tc p", "tcp\n", "<script>", "tcp;drop", "nan", "NaN",
     "ícmp", 5, None, True, ["tcp"]],
)
def test_categorical_fields_refuse_bad_values(field: str, value: Any) -> None:
    flow = valid_flow()
    flow[field] = value
    assert [e["loc"] for e in errors_for(flow)] == [(field,)]


@pytest.mark.parametrize(
    "value", ["tcp", "UDP", "-", "a/n", "ax.25", "aes-sp3-d", "x_y", "tp++", "Z" * 32]
)
def test_categorical_fields_accept_training_style_values(value: str) -> None:
    flow = valid_flow()
    flow["proto"] = value
    assert Flow.model_validate(flow).proto == value  # type: ignore[attr-defined]


def test_the_only_extra_category_value_is_the_tp_plus_plus_protocol() -> None:
    # The trained model knows the protocol "tp++"; nothing else is widened.
    assert ds.EXTRA_CATEGORY_VALUES == {"proto": frozenset({"tp++"})}


@pytest.mark.parametrize(
    ("field", "value", "accepted"),
    [("proto", "tp++", True), ("service", "tp++", False), ("state", "tp++", False)]
    + [("proto", v, False) for v in ["tp+", "tp+++", "TP++", "tcp+", "+", "++", "a+b",
                                     "tp++ ", " tp++", "tp+-"]]
    + [(f, "a+b", False) for f in ("service", "state")],
)
def test_plus_is_accepted_only_as_the_exact_known_protocol(
    field: str, value: str, accepted: bool
) -> None:
    flow = {**valid_flow(), field: value}
    if accepted:
        assert getattr(Flow.model_validate(flow), field) == value
    else:
        assert [e["loc"] for e in errors_for(flow)] == [(field,)]


def test_the_published_schema_lists_the_extra_protocol_only_for_proto() -> None:
    properties = Flow.model_json_schema()["properties"]
    assert {"type": "string", "enum": ["tp++"]} in properties["proto"]["anyOf"]
    for name in ("service", "state"):
        shown = {k: v for k, v in properties[name].items() if k != "title"}
        assert shown == {"type": "string", "pattern": f"^{ds.CATEGORY_PATTERN.pattern}$"}


@pytest.mark.parametrize("value", ["flow-1", "a" * 64, "2026:11:18.x_y-z"])
def test_flow_id_accepts_safe_references(value: str) -> None:
    assert Flow.model_validate({**valid_flow(), "flow_id": value}).flow_id == value  # type: ignore[attr-defined]


@pytest.mark.parametrize("value", ["", "a" * 65, "has space", "a/b", "<x>", 7, True])
def test_flow_id_refuses_unsafe_values(value: Any) -> None:
    assert [e["loc"] for e in errors_for({**valid_flow(), "flow_id": value})] == [("flow_id",)]


def test_flow_id_is_optional() -> None:
    assert Flow.model_validate(valid_flow()).flow_id is None  # type: ignore[attr-defined]


# --- required, optional and unknown fields ---------------------------------------


@pytest.mark.parametrize("field", [f for f in schema.ALL_FEATURES if f not in ("stcpb", "dtcpb")])
def test_every_model_feature_is_required(field: str) -> None:
    flow = valid_flow()
    del flow[field]
    errors = errors_for(flow)
    assert [(e["loc"], e["type"]) for e in errors] == [((field,), "missing")]


def test_stcpb_and_dtcpb_are_optional_and_default_to_zero() -> None:
    flow = valid_flow()
    del flow["stcpb"], flow["dtcpb"]
    parsed = Flow.model_validate(flow)
    assert parsed.stcpb == 0 and parsed.dtcpb == 0  # type: ignore[attr-defined]


@pytest.mark.parametrize("extra", ["label", "attack_cat", "id", "Proto", "unknown"])
def test_unknown_fields_are_refused(extra: str) -> None:
    errors = errors_for({**valid_flow(), extra: 1})
    assert [(e["loc"], e["type"]) for e in errors] == [((extra,), "extra_forbidden")]


def test_error_messages_never_contain_the_submitted_value() -> None:
    flow = valid_flow()
    flow["sbytes"] = 123456.789
    flow["proto"] = "secret-proto-value-x"[:32] + "!"
    for error in errors_for(flow):
        assert "123456.789" not in error["msg"] and "secret-proto" not in error["msg"]


# --- batch size -------------------------------------------------------------------


def test_batch_needs_at_least_one_flow() -> None:
    with pytest.raises(ValidationError) as caught:
        AnalyzeBatchRequest.model_validate({"flows": []})
    assert caught.value.errors()[0]["type"] == "too_short"


def test_batch_hard_limit_is_1000() -> None:
    flow = valid_flow()
    AnalyzeBatchRequest.model_validate({"flows": [flow] * 1000})
    with pytest.raises(ValidationError) as caught:
        AnalyzeBatchRequest.model_validate({"flows": [flow] * 1001})
    assert caught.value.errors()[0]["type"] == "too_long"


def test_batch_refuses_unknown_top_level_fields() -> None:
    with pytest.raises(ValidationError):
        AnalyzeBatchRequest.model_validate({"flows": [valid_flow()], "persist": True})


def test_the_configured_batch_limit_cannot_exceed_1000() -> None:
    from threat_api.config import Settings

    with pytest.raises(ValidationError):
        Settings(_env_file=None, detection_max_batch_flows=1001)  # type: ignore[call-arg]
    assert Settings(_env_file=None).detection_max_batch_flows == 500  # type: ignore[call-arg]
