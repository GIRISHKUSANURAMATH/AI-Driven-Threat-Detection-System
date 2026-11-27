"""Parse and validate an uploaded CSV of flows (UNSW-NB15 partition format).

The rules are the B4 detection rules (``schemas/detection.py``), applied to CSV
text column by column with pandas (checking 100,000 rows one at a time would be
far too slow). The file is read and checked PARSE_CHUNK_ROWS rows at a time, so
only one chunk is held as text:

* number cells: a plain decimal number (optional exponent), 0 <= value <= 1e13,
  whole numbers for the 28 count features; "", "nan", "inf", text and negative
  values are refused;
* proto/service/state: 1-32 characters of letters, digits and . _ / -, not "nan"
  (proto may also be exactly "tp++");
* flow_id (optional column): empty, or 1-64 safe characters.

The header is matched like the ML loader (spaces trimmed, case ignored). Rows that
break a rule are not imputed: they are counted and left out, and only the field,
the reason and the first row numbers are reported, never the values. Optional
``attack_cat``/``label`` columns are kept as ground truth for display; they are
never given to the model.
"""

from __future__ import annotations

import csv
import io
import logging
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.errors import AppError
from ..schemas.detection import (
    CATEGORICAL_FIELDS,
    CATEGORY_PATTERN,
    CONTINUOUS_FIELDS,
    COUNT_FIELDS,
    EXTRA_CATEGORY_VALUES,
    FLOW_ID_PATTERN,
    MAX_FEATURE_VALUE,
    UNUSED_FIELDS,
)

logger = logging.getLogger(__name__)

MAX_COLUMNS = 64
MAX_HEADER_BYTES = 65_536
MAX_REPORTED_ROWS = 50
MAX_REPORTED_COLUMNS = 10
OPTIONAL_COLUMNS = ("id", "attack_cat", "label", "flow_id")
NUMBER_PATTERN = r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"


class CsvRejected(AppError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(422, code, message)


@dataclass
class ParsedUpload:
    """Valid rows ready for scoring, plus what was rejected (no values)."""

    frame: Any  # pandas.DataFrame: the 42 features in schema order, valid rows only
    row_numbers: list[int]  # 1-based data row of each valid row
    flow_ids: list[str | None]
    ground_truth_category: list[str | None] | None
    ground_truth_label: list[int | None] | None
    rows_received: int
    rows_rejected: int
    rejection_summary: dict[str, Any] = field(default_factory=dict)

    @property
    def rows_valid(self) -> int:
        return len(self.row_numbers)

    @property
    def has_ground_truth(self) -> bool:
        return self.ground_truth_category is not None or self.ground_truth_label is not None


def _safe_names(names: list[str]) -> list[str]:
    shown = [
        "".join(ch for ch in name if ch.isprintable())[:64] for name in names[:MAX_REPORTED_COLUMNS]
    ]
    return shown + ([f"... and {len(names) - MAX_REPORTED_COLUMNS} more"]
                    if len(names) > MAX_REPORTED_COLUMNS else [])


def read_header(path: Path) -> list[str]:
    """Normalised column names of the first line (UTF-8, optional BOM)."""
    with open(path, "rb") as handle:
        first = handle.readline(MAX_HEADER_BYTES + 1)
    if len(first) > MAX_HEADER_BYTES:
        raise CsvRejected("invalid_csv", "The header line is too long.")
    try:
        text = first.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise CsvRejected("invalid_encoding", "The file must be UTF-8 text.") from None
    if not text.strip():
        raise CsvRejected("invalid_csv", "The file is empty.")
    try:
        names = next(csv.reader(io.StringIO(text)))
    except (csv.Error, StopIteration):
        raise CsvRejected("invalid_csv", "The header line could not be read as CSV.") from None
    return [name.strip().lower() for name in names]


def check_header(names: list[str]) -> None:
    from threat_ml import schema

    if len(names) > MAX_COLUMNS:
        raise CsvRejected("too_many_columns", f"The file has more than {MAX_COLUMNS} columns.")
    if len(set(names)) != len(names):
        duplicates = sorted({n for n in names if names.count(n) > 1})
        raise CsvRejected(
            "duplicate_columns", f"Duplicate columns: {', '.join(_safe_names(duplicates))}."
        )
    allowed = set(schema.ALL_FEATURES) | set(OPTIONAL_COLUMNS)
    unknown = [n for n in names if n not in allowed]
    if unknown:
        raise CsvRejected("unknown_columns", f"Unknown columns: {', '.join(_safe_names(unknown))}.")
    required = [f for f in schema.ALL_FEATURES if f not in UNUSED_FIELDS]
    missing = [f for f in required if f not in names]
    if missing:
        raise CsvRejected(
            "missing_columns", f"Missing required columns: {', '.join(_safe_names(missing))}."
        )


# Rows read and validated at a time. Memory while parsing is about one chunk of text
# columns plus the typed rows kept so far, instead of the whole file as text.
PARSE_CHUNK_ROWS = 10_000


def _read_chunks(path: Path, names: list[str], max_rows: int) -> Iterator[Any]:
    """The data rows as text, PARSE_CHUNK_ROWS at a time. Stops past ``max_rows``."""
    import pandas as pd

    try:
        reader = pd.read_csv(
            path,
            dtype=str,
            keep_default_na=False,
            na_filter=False,
            encoding="utf-8-sig",
            header=0,
            names=names,
            nrows=max_rows + 1,
            engine="c",
            on_bad_lines="error",
            skip_blank_lines=True,
            chunksize=PARSE_CHUNK_ROWS,
        )
        with reader:
            seen = 0
            for chunk in reader:
                seen += len(chunk)
                if seen > max_rows:
                    raise CsvRejected(
                        "too_many_rows", f"The file has more than {max_rows} data rows."
                    )
                if len(chunk):
                    yield chunk
    except UnicodeDecodeError:
        raise CsvRejected("invalid_encoding", "The file must be UTF-8 text.") from None
    except (pd.errors.ParserError, pd.errors.EmptyDataError, ValueError):
        raise CsvRejected(
            "invalid_csv", "The file is not valid CSV (check delimiters, quotes and column counts)."
        ) from None


@dataclass
class _Totals:
    rows: int = 0
    rejected_rows: list[int] = field(default_factory=list)  # first MAX_REPORTED_ROWS, 1-based
    rejected: int = 0
    problems: dict[str, dict[str, int]] = field(default_factory=dict)
    unrecognised_labels: int = 0


def _validate_chunk(raw: Any, offset: int, totals: _Totals) -> dict[str, Any]:
    """Validate one chunk; returns the typed valid rows and their side columns."""
    import numpy as np
    import pandas as pd
    from threat_ml import schema

    rows = len(raw)
    valid = np.ones(rows, dtype=bool)
    problems = totals.problems

    def reject(column: str, reason: str, mask: Any) -> None:
        count = int(mask.sum())
        if count:
            problems.setdefault(column, {})
            problems[column][reason] = problems[column].get(reason, 0) + count
            valid[mask] = False

    clean: dict[str, Any] = {}
    for column in CATEGORICAL_FIELDS:
        values = raw[column]
        ok = values.str.fullmatch(CATEGORY_PATTERN.pattern) & (values.str.lower() != "nan")
        extra = EXTRA_CATEGORY_VALUES.get(column)
        if extra:
            ok = ok | values.isin(sorted(extra))  # exact known values only (B4 rule)
        ok = ok.to_numpy(dtype=bool)
        reject(column, "invalid_category", ~ok)
        clean[column] = values.to_numpy()
    for column in COUNT_FIELDS + CONTINUOUS_FIELDS:
        if column not in raw.columns:  # stcpb / dtcpb may be omitted: the model ignores them
            clean[column] = np.zeros(rows, dtype=np.int64)
            continue
        text = raw[column].str.strip()
        well_formed = text.str.fullmatch(NUMBER_PATTERN).to_numpy(dtype=bool)
        numbers = pd.to_numeric(text.where(well_formed), errors="coerce").to_numpy(dtype=float)
        # Decided by value, as in B4: "-0.0" is zero (accepted), "-3" is negative.
        negative = well_formed & (np.nan_to_num(numbers, nan=0.0, posinf=1.0, neginf=-1.0) < 0)
        reject(column, "not_a_number", ~well_formed)
        reject(column, "negative", negative)
        too_large = (
            well_formed & ~negative & ~(np.isfinite(numbers) & (numbers <= MAX_FEATURE_VALUE))
        )
        reject(column, "too_large", too_large)
        usable = well_formed & ~negative & ~too_large
        if column in COUNT_FIELDS:
            fractional = usable & (np.floor(np.nan_to_num(numbers)) != np.nan_to_num(numbers))
            reject(column, "not_whole_number", fractional)
        clean[column] = numbers

    flow_ids: list[str | None] = [None] * rows
    if "flow_id" in raw.columns:
        ids = raw["flow_id"]
        bad = (ids != "") & ~ids.str.fullmatch(FLOW_ID_PATTERN.pattern)
        reject("flow_id", "invalid_flow_id", bad.to_numpy(dtype=bool))
        flow_ids = [value or None for value in ids.tolist()]

    ground_category: list[str | None] | None = None
    ground_label: list[int | None] | None = None
    if "attack_cat" in raw.columns:
        mapped = raw["attack_cat"].str.strip().str.lower().map(schema.CATEGORY_ALIASES)
        ground_category = [v if isinstance(v, str) else None for v in mapped.tolist()]
        totals.unrecognised_labels += int(
            ((raw["attack_cat"].str.strip() != "") & mapped.isna()).sum()
        )
    if "label" in raw.columns:
        labels = raw["label"].str.strip()
        ground_label = [1 if v == "1" else 0 if v == "0" else None for v in labels.tolist()]
        totals.unrecognised_labels += int(((labels != "") & ~labels.isin(["0", "1"])).sum())

    bad_rows = np.flatnonzero(~valid)
    totals.rows += rows
    totals.rejected += len(bad_rows)
    room = MAX_REPORTED_ROWS - len(totals.rejected_rows)
    if room > 0:
        totals.rejected_rows.extend((bad_rows[:room] + offset + 1).tolist())

    keep = np.flatnonzero(valid)
    frame = pd.DataFrame({name: clean[name][keep] for name in schema.ALL_FEATURES})
    for column in COUNT_FIELDS:
        frame[column] = frame[column].astype(np.int64)
    for column in CONTINUOUS_FIELDS:
        frame[column] = frame[column].astype(np.float64)
    return {
        "frame": frame,
        "row_numbers": (keep + offset + 1).tolist(),
        "flow_ids": [flow_ids[i] for i in keep],
        "ground_truth_category": [ground_category[i] for i in keep] if ground_category else None,
        "ground_truth_label": [ground_label[i] for i in keep] if ground_label else None,
    }


def parse_csv(path: Path, *, max_rows: int, max_rejected_fraction: float) -> ParsedUpload:
    """Validate the CSV at ``path`` chunk by chunk. Raises CsvRejected for problems with
    the whole file."""
    import numpy as np
    import pandas as pd
    from threat_ml import schema

    from ..config import ABSOLUTE_MAX_UPLOAD_ROWS

    max_rows = min(max_rows, ABSOLUTE_MAX_UPLOAD_ROWS)  # never above the B5 maximum
    names = read_header(path)
    check_header(names)
    totals = _Totals()
    parts: list[dict[str, Any]] = []
    for chunk in _read_chunks(path, names, max_rows):
        parts.append(_validate_chunk(chunk, totals.rows, totals))
        del chunk
    rows, rejected = totals.rows, totals.rejected
    if rows == 0:
        raise CsvRejected("no_rows", "The file has a header but no data rows.")
    if rejected == rows:
        raise CsvRejected("too_many_rejected_rows", "No row of the file passed validation.")
    if rejected / rows > max_rejected_fraction:
        raise CsvRejected(
            "too_many_rejected_rows",
            f"{rejected} of {rows} rows failed validation (more than "
            f"{max_rejected_fraction:.0%}); check that this is a flow file in the expected format.",
        )
    summary = {
        "by_field": {column: totals.problems[column] for column in sorted(totals.problems)},
        "first_rejected_rows": totals.rejected_rows,
        "ground_truth_unrecognised": totals.unrecognised_labels,
    }

    def joined(key: str) -> list[Any] | None:
        if parts[0][key] is None:
            return None
        return [value for part in parts for value in part[key]]

    # Column by column, releasing each chunk's column once copied, so the typed rows
    # are never held twice in full.
    pieces = [part.pop("frame") for part in parts]
    columns: dict[str, Any] = {}
    for name in schema.ALL_FEATURES:
        columns[name] = np.concatenate([piece[name].to_numpy() for piece in pieces])
        for piece in pieces:
            del piece[name]
    del pieces
    frame = pd.DataFrame(columns, copy=False)
    del columns
    return ParsedUpload(
        frame=frame,
        row_numbers=[n for part in parts for n in part["row_numbers"]],
        flow_ids=[i for part in parts for i in part["flow_ids"]],
        ground_truth_category=joined("ground_truth_category"),
        ground_truth_label=joined("ground_truth_label"),
        rows_received=rows,
        rows_rejected=rejected,
        rejection_summary=summary,
    )
