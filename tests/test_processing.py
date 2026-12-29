from __future__ import annotations

import pandas as pd

from data_processing import (
    apply_cleaning,
    assess_quality,
    compare_schemas,
    compute_analytics,
    detect_relationships,
    originals_unchanged,
    profile_dataset,
    read_tabular,
    recommend_cleaning,
)


def test_csv_and_excel_ingestion(sample_dir):
    orders = read_tabular("orders.csv", (sample_dir / "orders.csv").read_bytes())
    products = read_tabular("products.xlsx", (sample_dir / "products.xlsx").read_bytes())
    assert list(orders.columns)[:2] == ["order_id", "customer_id"]
    assert orders.shape[0] == 10
    assert products.shape[0] == 4
    profile = profile_dataset("d1", "orders.csv", orders)
    assert profile.rows == 10
    assert profile.empty is False


def test_cleaning_whitespace_duplicates_missing(sample_dir):
    dirty = read_tabular("orders_dirty.csv", (sample_dir / "orders_dirty.csv").read_bytes())
    recs = recommend_cleaning("dirty", dirty)
    actions = {item.action for item in recs}
    assert "standardize_column_names" in actions
    assert "drop_duplicates" in actions
    cleaned, records = apply_cleaning("dirty", dirty, True, True)
    assert "order_id" in cleaned.columns
    assert int(cleaned.duplicated().sum()) == 0
    assert cleaned["revenue"].isna().sum() == 0
    assert any(item.action == "drop_duplicates" for item in records)
    preserved, _ = apply_cleaning("dirty", dirty, True, False)
    assert int(preserved.duplicated().sum()) == int(dirty.duplicated().sum())


def test_quality_flags_missing_and_duplicates(sample_dir):
    dirty = read_tabular("orders_dirty.csv", (sample_dir / "orders_dirty.csv").read_bytes())
    report = assess_quality("dirty", dirty)
    checks = {issue.check for issue in report.issues}
    assert "missing" in checks
    assert "duplicates" in checks
    empty = assess_quality("empty", pd.DataFrame())
    assert empty.passed is False


def test_schema_comparison(sample_dir):
    left = read_tabular("orders.csv", (sample_dir / "orders.csv").read_bytes())
    right = read_tabular("orders_schema_v2.csv", (sample_dir / "orders_schema_v2.csv").read_bytes())
    diff = compare_schemas("a", left, "b", right)
    assert diff.compatible is False
    assert "region" in diff.missing_in_right or "product_id" in diff.missing_in_right
    assert "currency" in diff.additional_in_right or "channel" in diff.additional_in_right


def test_relationship_detection_and_ambiguity(sample_dir):
    orders = read_tabular("orders.csv", (sample_dir / "orders.csv").read_bytes())
    customers = read_tabular("customers.csv", (sample_dir / "customers.csv").read_bytes())
    stores = read_tabular("stores.csv", (sample_dir / "stores.csv").read_bytes())
    regions = read_tabular("regions.csv", (sample_dir / "regions.csv").read_bytes())
    clear = detect_relationships({"o": orders, "c": customers})
    assert any(item.left_column == "customer_id" or item.right_column == "customer_id" for item in clear)
    assert any(not item.ambiguous for item in clear)
    ambiguous = detect_relationships({"s": stores, "r": regions})
    assert ambiguous
    assert all(item.ambiguous for item in ambiguous)


def test_statistics_match_independent_pandas(sample_dir):
    orders = read_tabular("orders.csv", (sample_dir / "orders.csv").read_bytes())
    result = compute_analytics("orders", orders)
    expected_sum = float(orders["revenue"].sum())
    expected_mean = float(orders["revenue"].mean())
    assert result["statistics"]["numeric"]["revenue"]["sum"] == expected_sum
    assert abs(result["statistics"]["numeric"]["revenue"]["mean"] - expected_mean) < 1e-9
    kpi_sum = next(item["value"] for item in result["kpis"] if item["name"] == "sum_revenue")
    assert kpi_sum == round(expected_sum, 4)
    assert not any(item["name"] == "sum_order_id" for item in result["kpis"])
    assert result["charts"]
    assert result["statistics"]["rows"] == len(orders)


def test_original_bytes_helper():
    assert originals_unchanged(b"abc", b"abc")
    assert not originals_unchanged(b"abc", b"abd")
