"""Run validated flows through the model provider and shape the results.

Inference goes only through the B3 ``ModelProvider`` (``provider.analyze``), which
delegates to ``threat_ml.inference.DetectionEngine.analyze`` under a lock and
checks the output. This module adds, per flow, the category reliability and
notes about category values the model never saw in training, plus a summary.

Results are model predictions, not confirmed incidents. Nothing here stores
results (that is a later stage) or logs any feature value.
"""

from __future__ import annotations

import logging
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ..core.errors import AppError
from ..inference.provider import ModelInfo, ModelProvider, ModelUnavailable
from ..schemas.detection import (
    CATEGORICAL_FIELDS,
    BatchSummary,
    FlowResult,
    VerdictCounts,
)

if TYPE_CHECKING:
    import pandas as pd

logger = logging.getLogger(__name__)

INTERPRETATION = (
    "Verdicts are model predictions, not confirmed incidents. 'attack' means "
    "attack_score reached the model's threshold; 'suspicious' means the score did "
    "not, but the flow is unusual compared with benign training traffic; 'benign' "
    "means neither. attack_score (1 - P(Normal)) ranks flows; it is not the "
    "probability of an attack. Categories with 'low' reliability are often wrong."
)
UNSEEN_NOTE = "{column} value was not seen in training; the model treats it as unknown or rare"


class InferenceFailed(AppError):
    def __init__(self) -> None:
        super().__init__(500, "inference_failed", "The detection could not be completed.")


@dataclass(frozen=True)
class Detection:
    model_version: str
    info: ModelInfo
    results: list[FlowResult]
    summary: BatchSummary


def to_frame(flows: Sequence[Any]) -> pd.DataFrame:
    """Validated flows -> DataFrame with exactly the engine's 42 columns, in order."""
    import pandas as pd
    from threat_ml import schema

    rows = [flow.model_dump(exclude={"flow_id"}) for flow in flows]
    return pd.DataFrame(rows, columns=schema.ALL_FEATURES)


def unseen_category_notes(frame: pd.DataFrame, info: ModelInfo) -> list[list[str]]:
    """Per-flow notes for proto/service/state values unknown to the trained model.

    Values are normalised with the ML package's own ``clean_features`` (the code
    used for training), so "FIN" and "fin", or service "-" and "none", match the
    training values exactly. If the known values are unavailable, no note is made.
    """
    from threat_ml.data import clean_features

    notes: list[list[str]] = [[] for _ in range(len(frame))]
    known = {column: info.known_values(column) for column in CATEGORICAL_FIELDS}
    if any(values is None for values in known.values()) or frame.empty:
        return notes
    cleaned, _ = clean_features(frame)
    for column in CATEGORICAL_FIELDS:
        values = known[column]
        assert values is not None
        for position, value in enumerate(cleaned[column].tolist()):
            if value not in values:
                notes[position].append(UNSEEN_NOTE.format(column=column))
    return notes


def detect(
    provider: ModelProvider,
    flows: Sequence[Any],
    reliability: Mapping[str, str],
) -> Detection:
    """Score validated Flow objects (the JSON endpoints). See ``detect_frame``."""
    return detect_frame(
        provider, to_frame(flows), [flow.flow_id for flow in flows], reliability
    )


def detect_frame(
    provider: ModelProvider,
    frame: pd.DataFrame,
    flow_ids: Sequence[str | None],
    reliability: Mapping[str, str],
) -> Detection:
    """Score a frame of already-validated flows (42 columns in schema order).

    Raises ModelUnavailable (503), ModelOutputInvalid or InferenceFailed (500).
    """
    info = provider.info
    if info is None:
        raise ModelUnavailable()
    started = time.perf_counter()
    try:
        output = provider.analyze(frame)
        notes = unseen_category_notes(frame, info)
    except AppError:
        raise
    except Exception as exc:  # never leak engine internals to the client
        logger.error("Inference failed: %s", type(exc).__name__)
        raise InferenceFailed() from None
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)

    records = output.results.to_dict(orient="records")
    results = [
        FlowResult(
            index=position,
            flow_id=flow_id,
            verdict=record["verdict"],
            attack_score=float(record["attack_score"]),
            predicted_category=str(record["predicted_category"]),
            category_confidence=float(record["category_confidence"]),
            category_reliability=reliability.get(  # type: ignore[arg-type]
                str(record["predicted_category"]), "unknown"
            ),
            anomaly_percentile=float(record["anomaly_percentile"]),
            is_anomalous=bool(record["is_anomalous"]),
            notes=notes[position],
        )
        for position, (flow_id, record) in enumerate(zip(flow_ids, records, strict=True))
    ]
    verdicts = Counter(result.verdict for result in results)
    summary = BatchSummary(
        model_version=output.model_version,
        attack_threshold=info.attack_threshold,
        anomaly_threshold_percentile=info.anomaly_threshold_percentile,
        flows=len(results),
        verdicts=VerdictCounts(
            attack=verdicts["attack"], suspicious=verdicts["suspicious"], benign=verdicts["benign"]
        ),
        predicted_categories=dict(sorted(Counter(r.predicted_category for r in results).items())),
        flows_with_notes=sum(1 for result in results if result.notes),
        processing_ms=elapsed_ms,
        interpretation=INTERPRETATION,
    )
    return Detection(output.model_version, info, results, summary)


def category_reliability(evaluation: Mapping[str, Any] | None) -> dict[str, str]:
    """Category -> 'normal'/'low'/'unknown' from the offline evaluation summary."""
    if not evaluation:
        return {}
    categories = evaluation.get("categories") or {}
    return {
        str(name): str(row.get("reliability", "unknown"))
        for name, row in categories.items()
        if isinstance(row, Mapping)
    }
