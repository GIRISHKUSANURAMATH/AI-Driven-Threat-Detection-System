"""CSV parsing and validation for uploads (same rules as the B4 JSON endpoints)."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
from conftest import synthetic_csv
from pydantic import ValidationError
from threat_ml import schema

from threat_api.schemas import detection as ds
from threat_api.schemas.detection import Flow
from threat_api.services.csv_upload import CsvRejected, ParsedUpload, parse_csv


def write(tmp_path: Path, content: bytes | str, name: str = "u.csv") -> Path:
    path = tmp_path / name
    path.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
    return path


def parse(path: Path, max_rows: int = 100_000, fraction: float = 0.10) -> ParsedUpload:
    return parse_csv(path, max_rows=max_rows, max_rejected_fraction=fraction)


def frame(rows: int = 50, seed: int = 2) -> pd.DataFrame:
    return pd.read_csv(io.BytesIO(synthetic_csv(rows, seed)), dtype=str, keep_default_na=False)


def refused(path: Path, code: str, **kwargs: Any) -> CsvRejected:
    with pytest.raises(CsvRejected) as caught:
        parse(path, **kwargs)
    assert caught.value.code == code and caught.value.status_code == 422
    return caught.value


# --- valid files -------------------------------------------------------------------


def test_a_partition_style_file_parses(tmp_path: Path) -> None:
    parsed = parse(write(tmp_path, synthetic_csv(120)))
    assert parsed.rows_received == parsed.rows_valid == 120 and parsed.rows_rejected == 0
    assert list(parsed.frame.columns) == schema.ALL_FEATURES
    assert parsed.row_numbers == list(range(1, 121))
    assert parsed.has_ground_truth and len(parsed.ground_truth_label or []) == 120
    assert str(parsed.frame["spkts"].dtype) == "int64"
    assert str(parsed.frame["dur"].dtype) == "float64"


def test_values_reach_the_model_unchanged(tmp_path: Path) -> None:
    raw = frame(30)
    parsed = parse(write(tmp_path, raw.to_csv(index=False)))
    for column in schema.ALL_FEATURES:
        expected = raw[column] if column in ds.CATEGORICAL_FIELDS else raw[column].astype(float)
        assert parsed.frame[column].tolist() == expected.tolist(), column


def test_bom_header_case_and_spaces_like_the_ml_loader(tmp_path: Path) -> None:
    raw = frame(10)
    raw.columns = [f"  {c.upper()} " for c in raw.columns]
    content = "﻿" + raw.to_csv(index=False)
    assert parse(write(tmp_path, content)).rows_valid == 10


def test_without_labels_or_id(tmp_path: Path) -> None:
    raw = frame(10)[schema.ALL_FEATURES]
    parsed = parse(write(tmp_path, raw.to_csv(index=False)))
    assert not parsed.has_ground_truth and parsed.ground_truth_label is None


def test_stcpb_and_dtcpb_may_be_omitted(tmp_path: Path) -> None:
    raw = frame(10).drop(columns=["stcpb", "dtcpb"])
    parsed = parse(write(tmp_path, raw.to_csv(index=False)))
    assert parsed.frame["stcpb"].tolist() == [0] * 10


def test_flow_id_column(tmp_path: Path) -> None:
    raw = frame(4)
    raw["flow_id"] = ["a-1", "", "b:2", "bad id"]
    parsed = parse(write(tmp_path, raw.to_csv(index=False)), fraction=0.5)
    assert parsed.flow_ids == ["a-1", None, "b:2"]
    assert parsed.rejection_summary["by_field"] == {"flow_id": {"invalid_flow_id": 1}}


def test_quoted_cells_and_crlf_line_endings(tmp_path: Path) -> None:
    raw = frame(5)
    content = raw.to_csv(index=False, quoting=1, lineterminator="\r\n")
    assert parse(write(tmp_path, content)).rows_valid == 5


def test_ground_truth_categories_are_normalised(tmp_path: Path) -> None:
    raw = frame(4)
    raw["attack_cat"] = [" Backdoors ", "normal", "DOS", "Martian"]
    raw["label"] = ["1", "0", "1", "x"]
    parsed = parse(write(tmp_path, raw.to_csv(index=False)))
    assert parsed.ground_truth_category == ["Backdoor", "Normal", "DoS", None]
    assert parsed.ground_truth_label == [1, 0, 1, None]
    assert parsed.rejection_summary["ground_truth_unrecognised"] == 2
    assert parsed.rows_rejected == 0  # labels never cause a rejection


# --- whole-file refusals -------------------------------------------------------------


@pytest.mark.parametrize(
    ("content", "code"),
    [
        (b"", "invalid_csv"),
        (b"\n\n", "invalid_csv"),
        ("\xff\xfeproto".encode("latin-1"), "invalid_encoding"),
    ],
)
def test_unreadable_files(tmp_path: Path, content: bytes, code: str) -> None:
    refused(write(tmp_path, content), code)


def test_header_only(tmp_path: Path) -> None:
    refused(write(tmp_path, ",".join(schema.ALL_FEATURES) + "\n"), "no_rows")


def test_latin1_body_is_refused(tmp_path: Path) -> None:
    raw = frame(3)
    content = raw.to_csv(index=False).encode() + "tcp,é".encode("latin-1") + b"\n"
    refused(write(tmp_path, content), "invalid_encoding")


def test_semicolon_files_are_refused(tmp_path: Path) -> None:
    content = frame(3).to_csv(index=False, sep=";")
    refused(write(tmp_path, content), "unknown_columns")  # the header is one long name


def test_rows_with_extra_fields_are_refused(tmp_path: Path) -> None:
    content = frame(3).to_csv(index=False) + ",".join(["1"] * 60) + "\n"
    refused(write(tmp_path, content), "invalid_csv")


def test_short_rows_count_as_rejected_not_imputed(tmp_path: Path) -> None:
    content = frame(30).to_csv(index=False) + "1,tcp,dns\n"
    parsed = parse(write(tmp_path, content))
    assert parsed.rows_received == 31 and parsed.rows_rejected == 1
    assert parsed.rejection_summary["first_rejected_rows"] == [31]


def test_missing_columns_are_named(tmp_path: Path) -> None:
    content = frame(3).drop(columns=["sbytes", "proto"]).to_csv(index=False)
    error = refused(write(tmp_path, content), "missing_columns")
    assert "proto" in error.message and "sbytes" in error.message


def test_unknown_and_duplicate_columns(tmp_path: Path) -> None:
    raw = frame(3)
    raw["secret_column"] = "x"
    refused(write(tmp_path, raw.to_csv(index=False), "a.csv"), "unknown_columns")
    content = frame(3).to_csv(index=False).replace("sbytes", "proto", 1)
    refused(write(tmp_path, content, "b.csv"), "duplicate_columns")


def test_too_many_columns(tmp_path: Path) -> None:
    header = ",".join(f"c{i}" for i in range(65))
    refused(write(tmp_path, header + "\n" + ",".join("1" * 65) + "\n"), "too_many_columns")


def test_row_limit(tmp_path: Path) -> None:
    path = write(tmp_path, synthetic_csv(30))
    assert parse(path, max_rows=30).rows_valid == 30
    refused(path, "too_many_rows", max_rows=29)


def test_rejected_fraction_policy(tmp_path: Path) -> None:
    raw = frame(20)
    raw.loc[:1, "sbytes"] = "-5"  # 2 of 20 rows = 10 %: allowed
    path = write(tmp_path, raw.to_csv(index=False), "ten.csv")
    assert parse(path).rows_rejected == 2
    raw.loc[:2, "sbytes"] = "-5"  # 3 of 20 = 15 %: refused
    refused(write(tmp_path, raw.to_csv(index=False), "fifteen.csv"), "too_many_rejected_rows")
    raw.loc[:, "sbytes"] = "x"
    refused(write(tmp_path, raw.to_csv(index=False), "all.csv"), "too_many_rejected_rows",
            fraction=1.0)


def test_header_names_in_errors_are_sanitised(tmp_path: Path) -> None:
    raw = frame(2)
    raw["evil\x1b[31m"] = "1"
    error = refused(write(tmp_path, raw.to_csv(index=False)), "unknown_columns")
    assert "\x1b" not in error.message


# --- row-level rules: same as B4 ---------------------------------------------------

def base_flow() -> dict[str, Any]:
    """One valid flow as the B4 JSON endpoint would receive it."""
    row = frame(1).iloc[0]
    return {
        name: int(float(row[name])) if name in ds.COUNT_FIELDS
        else float(row[name]) if name in ds.CONTINUOUS_FIELDS
        else row[name]
        for name in schema.ALL_FEATURES
    }


NUMBER_CASES = [
    "0", "7", "3.0", "-0.0", "+4", "1e3", "2.5E+2", ".5", "5.", " 12 ", "10000000000000",
    "1e13", "", " ", "nan", "NaN", "inf", "-inf", "Infinity", "1e999", "-1", "-0.001",
    "10000000000001", "abc", "0x10", "1,5", "True", "1_000", "١٢",
]


def b4_accepts(field: str, text: str) -> bool:
    """Would the B4 JSON endpoint accept this value, sent as the JSON number it denotes?"""
    import re

    # Compare by value: "+4", ".5" and "5." are ordinary decimal numbers in a CSV
    # file even though JSON spells them differently.
    # ASCII digits only: JSON (and so B4) has no other digits.
    if not re.fullmatch(r"[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?", text.strip()):
        return False  # not a decimal number at all ("abc", "", "0x10", "nan", ...)
    value: Any = float(text.strip())
    flow = base_flow()
    flow[field] = value
    try:
        Flow.model_validate(flow)
        return True
    except ValidationError:
        return False


@pytest.mark.parametrize("field", ["spkts", "dur"])  # one count field, one continuous field
@pytest.mark.parametrize("text", NUMBER_CASES)
def test_numbers_are_accepted_exactly_when_b4_accepts_them(
    tmp_path: Path, field: str, text: str
) -> None:
    raw = frame(20)
    raw.loc[0, field] = text
    try:
        parsed = parse(write(tmp_path, raw.to_csv(index=False)), fraction=1.0)
        csv_accepts = 1 not in parsed.rejection_summary["first_rejected_rows"]
    except CsvRejected:
        csv_accepts = False
    if text.strip().lower() in ("nan", "inf", "-inf", "infinity", "1e999"):
        assert not csv_accepts  # JSON has no such numbers; both sides refuse them
    else:
        assert csv_accepts == b4_accepts(field, text), (field, text)


@pytest.mark.parametrize("field", ds.COUNT_FIELDS)
def test_every_count_field_refuses_fractions(tmp_path: Path, field: str) -> None:
    raw = frame(20)
    raw.loc[0, field] = "2.5"
    parsed = parse(write(tmp_path, raw.to_csv(index=False)))
    assert parsed.rejection_summary["by_field"] == {field: {"not_whole_number": 1}}


@pytest.mark.parametrize("field", ds.CONTINUOUS_FIELDS)
def test_every_continuous_field_accepts_fractions(tmp_path: Path, field: str) -> None:
    raw = frame(20)
    raw.loc[0, field] = "0.125"
    assert parse(write(tmp_path, raw.to_csv(index=False))).rows_rejected == 0


@pytest.mark.parametrize(
    ("value", "accepted"),
    [("tcp", True), ("FIN", True), ("-", True), ("a/n", True), ("ax.25", True),
     ("tp++", True), ("", False),
     ("nan", False), ("NAN", False), ("t" * 33, False), ("tc p", False), ("<x>", False)],
)
def test_categories_follow_the_b4_rules(tmp_path: Path, value: str, accepted: bool) -> None:
    raw = frame(20)
    raw.loc[0, "proto"] = value
    parsed = parse(write(tmp_path, raw.to_csv(index=False)))
    assert (parsed.rows_rejected == 0) is accepted
    flow = base_flow()
    try:
        Flow.model_validate({**flow, "proto": value})
        b4 = True
    except ValidationError:
        b4 = False
    assert b4 is accepted


@pytest.mark.parametrize(
    ("field", "value"),
    [("proto", "tp++"), ("service", "tp++"), ("state", "tp++"), ("proto", "tp+"),
     ("proto", "tp+++"), ("proto", "TP++"), ("proto", "a+b"), ("proto", "tp++ "),
     ("service", "a+b"), ("state", "+")],
)
def test_plus_values_follow_b4_exactly(tmp_path: Path, field: str, value: str) -> None:
    raw = frame(20)
    raw.loc[0, field] = value
    parsed = parse(write(tmp_path, raw.to_csv(index=False)))
    try:
        Flow.model_validate({**base_flow(), field: value})
        b4 = True
    except ValidationError:
        b4 = False
    assert (parsed.rows_rejected == 0) is b4
    assert b4 is (field == "proto" and value == "tp++")
    if not b4:
        assert parsed.rejection_summary["by_field"] == {field: {"invalid_category": 1}}


def test_rejections_report_fields_reasons_and_rows_but_never_values(tmp_path: Path) -> None:
    raw = frame(60)
    raw.loc[3, "sbytes"] = "-777"
    raw.loc[5, "spkts"] = "8.5"
    raw.loc[5, "dur"] = "sixty-six"
    raw.loc[9, "rate"] = "1e999"
    raw.loc[11, "proto"] = "nan"
    parsed = parse(write(tmp_path, raw.to_csv(index=False)))
    assert parsed.rows_rejected == 4 and parsed.rows_valid == 56
    assert parsed.rejection_summary["by_field"] == {
        "dur": {"not_a_number": 1}, "proto": {"invalid_category": 1},
        "rate": {"too_large": 1}, "sbytes": {"negative": 1}, "spkts": {"not_whole_number": 1},
    }
    assert parsed.rejection_summary["first_rejected_rows"] == [4, 6, 10, 12]
    text = json.dumps(parsed.rejection_summary)
    assert "777" not in text and "sixty" not in text and "8.5" not in text
    assert 4 not in parsed.row_numbers and 5 in parsed.row_numbers


def test_only_the_first_50_rejected_rows_are_listed(tmp_path: Path) -> None:
    raw = frame(600)
    raw.loc[:59, "sbytes"] = "-1"
    parsed = parse(write(tmp_path, raw.to_csv(index=False)))
    assert parsed.rows_rejected == 60
    assert parsed.rejection_summary["first_rejected_rows"] == list(range(1, 51))


# --- chunked reading ----------------------------------------------------------------


def test_chunked_parsing_equals_parsing_in_one_piece(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from threat_api.services import csv_upload

    raw = frame(5_000, seed=31)
    raw["flow_id"] = [f"f{i}" for i in range(len(raw))]
    for row in (0, 999, 1_000, 1_001, 2_999, 4_999):  # on and around chunk edges
        raw.loc[row, "sbytes"] = "-1"
    raw.loc[1_500, "proto"] = "nan"
    path = write(tmp_path, raw.to_csv(index=False))
    whole = parse(path)
    monkeypatch.setattr(csv_upload, "PARSE_CHUNK_ROWS", 1_000)
    chunked = parse(path)
    pd.testing.assert_frame_equal(chunked.frame, whole.frame)
    assert chunked.row_numbers == whole.row_numbers
    assert chunked.flow_ids == whole.flow_ids
    assert chunked.ground_truth_category == whole.ground_truth_category
    assert chunked.ground_truth_label == whole.ground_truth_label
    assert chunked.rejection_summary == whole.rejection_summary
    assert chunked.rejection_summary["first_rejected_rows"] == [1, 1000, 1001, 1002, 1501,
                                                                3000, 5000]
    assert chunked.rows_received == 5_000 and chunked.rows_rejected == 7
    # the flow id stays with its own row across chunk edges
    assert all(fid == f"f{n - 1}" for fid, n in zip(chunked.flow_ids, chunked.row_numbers,
                                                     strict=True))


def test_the_row_limit_is_enforced_in_a_later_chunk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from threat_api.services import csv_upload

    monkeypatch.setattr(csv_upload, "PARSE_CHUNK_ROWS", 100)
    path = write(tmp_path, synthetic_csv(450, seed=32))
    assert parse(path, max_rows=450).rows_received == 450
    refused(path, "too_many_rows", max_rows=449)


def test_a_bad_line_in_a_later_chunk_refuses_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from threat_api.services import csv_upload

    monkeypatch.setattr(csv_upload, "PARSE_CHUNK_ROWS", 100)
    lines = synthetic_csv(300, seed=33).decode().splitlines()
    lines[250] = lines[250] + ',"extra'  # unterminated quote far past the first chunk
    refused(write(tmp_path, "\n".join(lines) + "\n"), "invalid_csv")


def test_the_parser_never_accepts_more_than_the_b5_maximum(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Even if a caller asks for more, the parser caps the limit at the B5 maximum."""
    from threat_api import config

    assert config.ABSOLUTE_MAX_UPLOAD_ROWS == 100_000
    monkeypatch.setattr(config, "ABSOLUTE_MAX_UPLOAD_ROWS", 40)  # stands in for 100,000
    path = write(tmp_path, synthetic_csv(41, seed=34))
    refused(path, "too_many_rows", max_rows=200_000)
    assert parse(write(tmp_path, synthetic_csv(40, seed=35), "ok.csv"),
                 max_rows=200_000).rows_received == 40
