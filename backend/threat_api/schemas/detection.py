"""Request and response models for /detections.

A flow has the 42 UNSW-NB15 partition features (``threat_ml.schema.ALL_FEATURES``).
Validation is strict on purpose: the ML cleaning step would silently turn bad
numbers into "missing" and impute them, giving a confident-looking verdict for
garbage input. Here such values are refused instead:

* numbers must be JSON numbers: strings, booleans, null, NaN and Infinity are refused;
* every number must be between 0 and 1e13 (no negative or absurd values);
* the 28 count features must be whole numbers (3 and 3.0 are fine, 3.5 is not);
* proto/service/state must be 1-32 characters of letters, digits and . _ / -
  (one exception: proto may also be exactly "tp++", a protocol the model knows)
  and must not be "nan" (training treats that as a missing value).

``stcpb`` and ``dtcpb`` (random TCP sequence numbers) are optional and default to 0:
the engine requires the columns, but the model ignores them.

Values are passed to the model unchanged; the ML package's own cleaning step
normalises categories exactly as in training (strip, lower-case, service "-" ->
"none"). Error messages never contain the submitted values.
"""

from __future__ import annotations

import math
import re
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PlainValidator,
    WithJsonSchema,
    create_model,
)

MAX_FEATURE_VALUE = 1e13
CATEGORY_PATTERN = re.compile(r"[A-Za-z0-9._/-]{1,32}")
# Values the model was trained on that the pattern above does not allow. Only these
# exact values are accepted, and only in their own field.
EXTRA_CATEGORY_VALUES: dict[str, frozenset[str]] = {"proto": frozenset({"tp++"})}
FLOW_ID_PATTERN = re.compile(r"[A-Za-z0-9._:-]{1,64}")
ABSOLUTE_MAX_BATCH = 1000  # the configurable limit can never exceed this

CATEGORICAL_FIELDS: tuple[str, ...] = ("proto", "service", "state")
# Whole-number features (packet, byte and connection counts, TTLs, window sizes,
# flags). Confirmed whole-valued in a sample of the real test partition.
COUNT_FIELDS: tuple[str, ...] = (
    "spkts", "dpkts", "sbytes", "dbytes", "sttl", "dttl", "sloss", "dloss", "swin",
    "stcpb", "dtcpb", "dwin", "smean", "dmean", "trans_depth", "response_body_len",
    "ct_srv_src", "ct_state_ttl", "ct_dst_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm",
    "ct_dst_src_ltm", "is_ftp_login", "ct_ftp_cmd", "ct_flw_http_mthd", "ct_src_ltm",
    "ct_srv_dst", "is_sm_ips_ports",
)  # fmt: skip
# Continuous features (durations, rates, loads, jitter, timings).
CONTINUOUS_FIELDS: tuple[str, ...] = (
    "dur", "rate", "sload", "dload", "sinpkt", "dinpkt", "sjit", "djit", "tcprtt",
    "synack", "ackdat",
)  # fmt: skip
# The two features the model does not use; optional in requests.
UNUSED_FIELDS: tuple[str, ...] = ("stcpb", "dtcpb")


def _number(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("must be a JSON number")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("must be a finite number (NaN and Infinity are not allowed)")
    if number < 0 or number > MAX_FEATURE_VALUE:
        raise ValueError(f"must be between 0 and {MAX_FEATURE_VALUE:g}")
    return number


def _count(value: Any) -> int:
    number = _number(value)
    if not number.is_integer():
        raise ValueError("must be a whole number")
    return int(number)


def _category_validator(field: str) -> Any:
    extra = EXTRA_CATEGORY_VALUES.get(field, frozenset())

    def check(value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("must be a string")
        if value in extra:
            return value
        if not CATEGORY_PATTERN.fullmatch(value):
            raise ValueError("must be 1-32 characters: letters, digits, '.', '_', '/' or '-'")
        if value.lower() == "nan":
            raise ValueError("must not be 'nan' (it would be treated as a missing value)")
        return value

    return check


def category_json_schema(field: str) -> dict[str, Any]:
    extra = sorted(EXTRA_CATEGORY_VALUES.get(field, ()))
    pattern = {"type": "string", "pattern": f"^{CATEGORY_PATTERN.pattern}$"}
    if not extra:
        return pattern
    return {"anyOf": [pattern, {"type": "string", "enum": extra}]}


def _flow_id(value: Any) -> str:
    if not isinstance(value, str) or not FLOW_ID_PATTERN.fullmatch(value):
        raise ValueError("must be 1-64 characters: letters, digits, '.', '_', ':' or '-'")
    return value


Count = Annotated[
    int,
    PlainValidator(_count),
    WithJsonSchema({"type": "integer", "minimum": 0, "maximum": MAX_FEATURE_VALUE}),
]
Continuous = Annotated[
    float,
    PlainValidator(_number),
    WithJsonSchema({"type": "number", "minimum": 0, "maximum": MAX_FEATURE_VALUE}),
]


def _category_type(field: str) -> Any:
    return Annotated[
        str,
        PlainValidator(_category_validator(field)),
        WithJsonSchema(category_json_schema(field)),
    ]

FlowId = Annotated[
    str,
    PlainValidator(_flow_id),
    WithJsonSchema({"type": "string", "pattern": f"^{FLOW_ID_PATTERN.pattern}$"}),
]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", protected_namespaces=())


def _flow_fields() -> dict[str, Any]:
    fields: dict[str, Any] = {"flow_id": (FlowId | None, None)}
    for name in CATEGORICAL_FIELDS:
        fields[name] = (_category_type(name), ...)
    for name in COUNT_FIELDS:
        fields[name] = (Count, 0) if name in UNUSED_FIELDS else (Count, ...)
    for name in CONTINUOUS_FIELDS:
        fields[name] = (Continuous, ...)
    return fields


# One network flow. Built from the field lists above; a test checks that these
# lists equal threat_ml.schema exactly, so the API cannot drift from the model.
Flow = create_model("Flow", __base__=_Strict, **_flow_fields())


class AnalyzeBatchRequest(_Strict):
    flows: list[Flow] = Field(min_length=1, max_length=ABSOLUTE_MAX_BATCH)  # type: ignore[valid-type]


class AnalyzeFlowRequest(_Strict):
    flow: Flow  # type: ignore[valid-type]


Verdict = Literal["attack", "suspicious", "benign"]
Reliability = Literal["normal", "low", "unknown"]


class FlowResult(_Strict):
    index: int = Field(description="Position of the flow in the request (0-based)")
    flow_id: str | None
    verdict: Verdict
    attack_score: float = Field(description="1 - P(Normal); ranks flows, not a probability")
    predicted_category: str
    category_confidence: float
    category_reliability: Reliability
    anomaly_percentile: float
    is_anomalous: bool
    notes: list[str]


class VerdictCounts(_Strict):
    attack: int
    suspicious: int
    benign: int


class BatchSummary(_Strict):
    model_version: str
    attack_threshold: float
    anomaly_threshold_percentile: float
    flows: int
    verdicts: VerdictCounts
    predicted_categories: dict[str, int]
    flows_with_notes: int
    processing_ms: float
    interpretation: str


class AnalyzeBatchResponse(_Strict):
    summary: BatchSummary
    results: list[FlowResult]


class AnalyzeFlowResponse(_Strict):
    model_version: str
    attack_threshold: float
    anomaly_threshold_percentile: float
    interpretation: str
    result: FlowResult


class FieldSpec(_Strict):
    name: str
    kind: Literal["categorical", "count", "continuous"]
    required: bool
    used_by_model: bool
    minimum: float | None
    maximum: float | None


class DetectionSchemaResponse(_Strict):
    fields: list[FieldSpec]
    known_categories: dict[str, list[str]] | None
    max_batch_flows: int
    max_request_bytes: int
    model_version: str | None
    normalisation: str
