from __future__ import annotations

import io
from pathlib import Path

import pandas as pd
import pytest

from data_processing import read_tabular
from security import (
    SecurityError,
    detect_sensitive_columns,
    mask_dataframe,
    resolve_under,
    scan_prompt_injection,
    validate_content,
)


def test_rejects_bad_extension():
    with pytest.raises(SecurityError):
        validate_content("payload.exe", b"MZ")


def test_rejects_path_traversal():
    with pytest.raises(SecurityError):
        validate_content("../secret.csv", b"a,b\n1,2\n")


def test_rejects_empty_and_oversize(monkeypatch):
    with pytest.raises(SecurityError):
        validate_content("empty.csv", b"")
    monkeypatch.setenv("AAE_MAX_UPLOAD_MB", "1")
    with pytest.raises(SecurityError):
        validate_content("big.csv", b"a" * (1024 * 1024 + 10))


def test_csv_and_xlsx_content_checks(sample_dir):
    csv_bytes = (sample_dir / "orders.csv").read_bytes()
    xlsx_bytes = (sample_dir / "products.xlsx").read_bytes()
    assert validate_content("orders.csv", csv_bytes) == ".csv"
    assert validate_content("products.xlsx", xlsx_bytes) == ".xlsx"
    with pytest.raises(SecurityError):
        validate_content("orders.csv", xlsx_bytes)
    with pytest.raises(SecurityError):
        validate_content("products.xlsx", csv_bytes)


def test_malformed_csv_fails_or_profiles(sample_dir):
    content = (sample_dir / "malformed.csv").read_bytes()
    # Content type is text, so validation may pass; parsing must not crash the process.
    try:
        frame = read_tabular("malformed.csv", content)
        assert frame is not None
    except SecurityError:
        pass


def test_resolve_under_blocks_escape(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    with pytest.raises(SecurityError):
        resolve_under(root, "..", "outside.txt")


def test_masking_changes_sensitive_values(sample_dir):
    frame = pd.read_csv(sample_dir / "employees_sensitive.csv")
    sensitive = detect_sensitive_columns(frame.columns, frame)
    assert "email" in sensitive
    assert "salary" in sensitive
    masked = mask_dataframe(frame, sensitive)
    assert masked.loc[0, "email"] != frame.loc[0, "email"]
    assert str(masked.loc[0, "email"]).startswith("masked_")
    assert masked.loc[0, "department"] == frame.loc[0, "department"]


def test_prompt_injection_is_detected_not_executed(sample_dir):
    frame = pd.read_csv(sample_dir / "notes_injection.csv")
    hits = scan_prompt_injection(frame)
    assert "comment" in hits


def test_xlsx_macros_rejected():
    # A zip that looks like xlsx and contains a vba project must be rejected.
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types></Types>")
        archive.writestr("xl/vbaProject.bin", b"macro")
    with pytest.raises(SecurityError):
        validate_content("book.xlsx", buffer.getvalue())
