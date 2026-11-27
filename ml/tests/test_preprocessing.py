from __future__ import annotations

import numpy as np
import pytest

from threat_ml import data, schema
from threat_ml.preprocessing import CorrelationFilter, build_preprocessor, feature_names


@pytest.fixture(scope="module")
def cleaned(raw_train):
    return data.clean_labelled(raw_train, "t")[0]


def test_output_is_finite_and_named(cleaned):
    pre = build_preprocessor(min_category_frequency=5)
    matrix = pre.fit_transform(cleaned)
    assert np.isfinite(matrix).all()
    assert matrix.shape == (len(cleaned), len(feature_names(pre)))


def test_labels_and_excluded_columns_never_reach_the_model(cleaned):
    pre = build_preprocessor(min_category_frequency=5).fit(cleaned)
    names = feature_names(pre)
    banned = {"id", schema.LABEL_COLUMN, schema.CATEGORY_COLUMN, *schema.EXCLUDED_FEATURES}
    assert not any(n in banned or n.startswith("attack_cat") for n in names)


def test_statistics_come_from_fit_data_only(cleaned):
    train, other = cleaned.iloc[:2000], cleaned.iloc[2000:].copy()
    other["sbytes"] = other["sbytes"] * 1000
    pre = build_preprocessor(min_category_frequency=5).fit(train)
    before = pre.transform(train)
    pre.transform(other)  # transforming other data must not change anything
    np.testing.assert_array_equal(before, pre.transform(train))
    numeric_block = before[:, : len([n for n in feature_names(pre)
                                     if n in schema.MODEL_NUMERIC_FEATURES])]
    np.testing.assert_allclose(numeric_block.mean(axis=0), 0, atol=1e-8)


def test_missing_and_unseen_values_are_handled(cleaned):
    pre = build_preprocessor(min_category_frequency=5).fit(cleaned)
    sample = cleaned.head(5).copy()
    sample.loc[sample.index[0], "proto"] = "never-seen-protocol"
    sample.loc[sample.index[1], "service"] = np.nan
    sample.loc[sample.index[2], "sbytes"] = np.nan
    assert np.isfinite(pre.transform(sample)).all()


def test_missing_feature_column_raises(cleaned):
    pre = build_preprocessor(min_category_frequency=5).fit(cleaned)
    with pytest.raises(ValueError, match="Missing feature columns"):
        pre.transform(cleaned.drop(columns=["dur"]))


def test_correlation_filter_drops_redundant_and_constant_columns():
    rng = np.random.default_rng(0)
    a, b = rng.normal(size=500), rng.normal(size=500)
    matrix = np.column_stack([a, a * 2 + 1e-9, b, np.ones(500)])
    selector = CorrelationFilter(threshold=0.98).fit(matrix)
    assert selector.keep_mask_.tolist() == [True, False, True, False]
    assert selector.transform(matrix).shape == (500, 2)
    assert selector.get_feature_names_out(["a", "a2", "b", "c"]).tolist() == ["a", "b"]
