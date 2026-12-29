"""Deterministic ingestion, cleaning, quality, schema, relationships, and analytics."""

from __future__ import annotations

import io
import math
import re
from collections import Counter
from typing import Any, Optional

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from models import (
    CleaningRecommendation,
    ColumnProfile,
    DatasetProfile,
    KPI,
    QualityIssue,
    QualityReport,
    RelationshipCandidate,
    SchemaDiff,
    Severity,
    TransformationRecord,
)
from security import (
    SecurityError,
    detect_sensitive_columns,
    max_columns,
    max_rows,
    sanitize_export_cell,
    scan_prompt_injection,
    validate_content,
)


def _normalize_name(name: str) -> str:
    text = str(name).strip().lower()
    text = re.sub(r"[^\w]+", "_", text)
    text = re.sub(r"_+", "_", text).strip("_")
    return text or "column"


def read_tabular(filename: str, content: bytes) -> pd.DataFrame:
    ext = validate_content(filename, content)
    try:
        if ext == ".csv":
            frame = pd.read_csv(io.BytesIO(content))
        else:
            frame = pd.read_excel(io.BytesIO(content), engine="openpyxl")
    except Exception as exc:
        raise SecurityError("The file could not be parsed as a table.") from exc
    if frame.shape[1] > max_columns():
        raise SecurityError("The file has more columns than the configured limit.")
    if frame.shape[0] > max_rows():
        raise SecurityError("The file has more rows than the configured limit.")
    return frame


def profile_dataset(dataset_id: str, display_name: str, frame: pd.DataFrame) -> DatasetProfile:
    profiles: list[ColumnProfile] = []
    for column in frame.columns:
        series = frame[column]
        kind = "numeric" if pd.api.types.is_numeric_dtype(series) else "categorical"
        if pd.api.types.is_datetime64_any_dtype(series):
            kind = "datetime"
        profiles.append(
            ColumnProfile(
                name=str(column),
                dtype=str(series.dtype),
                non_null=int(series.notna().sum()),
                null_count=int(series.isna().sum()),
                unique_count=int(series.nunique(dropna=True)),
                sample_kind=kind,
            )
        )
    warnings = []
    injection_cols = scan_prompt_injection(frame)
    if injection_cols:
        warnings.append("Some text fields contain instruction-like phrases and will be treated as data only.")
    sensitive = detect_sensitive_columns(frame.columns, frame)
    if sensitive:
        warnings.append("Sensitive-looking columns were detected and will be masked before any optional AI step.")
    return DatasetProfile(
        dataset_id=dataset_id,
        display_name=display_name,
        rows=int(frame.shape[0]),
        columns=int(frame.shape[1]),
        column_profiles=profiles,
        empty=frame.empty or frame.shape[1] == 0,
        malformed=False,
        warnings=warnings,
    )


def recommend_cleaning(dataset_id: str, frame: pd.DataFrame) -> list[CleaningRecommendation]:
    recs: list[CleaningRecommendation] = []
    renamed = [c for c in frame.columns if _normalize_name(c) != str(c)]
    if renamed:
        recs.append(
            CleaningRecommendation(
                dataset_id=dataset_id,
                action="standardize_column_names",
                description="Standardize column names to lowercase snake_case.",
                destructive=False,
                columns=[str(c) for c in renamed],
            )
        )
    whitespace_cols = []
    for column in frame.columns:
        if frame[column].dtype == object:
            stripped = frame[column].map(lambda v: v.strip() if isinstance(v, str) else v)
            if not stripped.equals(frame[column]):
                whitespace_cols.append(str(column))
    if whitespace_cols:
        recs.append(
            CleaningRecommendation(
                dataset_id=dataset_id,
                action="strip_whitespace",
                description="Trim leading and trailing whitespace in text columns.",
                destructive=False,
                columns=whitespace_cols,
            )
        )
    dupes = int(frame.duplicated().sum())
    if dupes:
        recs.append(
            CleaningRecommendation(
                dataset_id=dataset_id,
                action="drop_duplicates",
                description=f"Remove {dupes} duplicate rows.",
                destructive=True,
                estimated_rows_affected=dupes,
            )
        )
    missing_cols = [str(c) for c in frame.columns if frame[c].isna().any()]
    if missing_cols:
        recs.append(
            CleaningRecommendation(
                dataset_id=dataset_id,
                action="handle_missing",
                description="Fill numeric gaps with the median and categorical gaps with the most frequent value.",
                destructive=True,
                columns=missing_cols,
                estimated_rows_affected=int(frame[missing_cols].isna().any(axis=1).sum()),
            )
        )
    return recs


def apply_cleaning(
    dataset_id: str,
    frame: pd.DataFrame,
    apply_non_destructive: bool,
    apply_destructive: bool,
) -> tuple[pd.DataFrame, list[TransformationRecord]]:
    working = frame.copy()
    records: list[TransformationRecord] = []

    def _record(action: str, before: pd.DataFrame, after: pd.DataFrame, columns: list[str], notes: str) -> None:
        records.append(
            TransformationRecord(
                dataset_id=dataset_id,
                action=action,
                columns=columns,
                rows_before=int(before.shape[0]),
                rows_after=int(after.shape[0]),
                notes=notes,
            )
        )

    if apply_non_destructive:
        before = working
        mapping = {c: _normalize_name(c) for c in working.columns}
        # Preserve uniqueness if normalization collides.
        seen: dict[str, int] = {}
        unique_map = {}
        for original, normalized in mapping.items():
            count = seen.get(normalized, 0)
            seen[normalized] = count + 1
            unique_map[original] = normalized if count == 0 else f"{normalized}_{count+1}"
        working = working.rename(columns=unique_map)
        _record("standardize_column_names", before, working, list(unique_map.values()), "Column names standardized.")
        before = working
        text_cols = [c for c in working.columns if working[c].dtype == object]
        for column in text_cols:
            working[column] = working[column].map(lambda v: v.strip() if isinstance(v, str) else v)
            working[column] = working[column].replace({"": np.nan})
        _record("strip_whitespace", before, working, [str(c) for c in text_cols], "Whitespace trimmed.")

    if apply_destructive:
        before = working
        working = working.drop_duplicates().reset_index(drop=True)
        _record("drop_duplicates", before, working, [], "Duplicate rows removed after approval.")
        before = working
        filled = []
        for column in working.columns:
            if working[column].isna().any():
                filled.append(str(column))
                if pd.api.types.is_numeric_dtype(working[column]):
                    working[column] = working[column].fillna(working[column].median())
                else:
                    mode = working[column].mode(dropna=True)
                    fill = mode.iloc[0] if len(mode) else "unknown"
                    working[column] = working[column].fillna(fill)
        _record("handle_missing", before, working, filled, "Missing values filled after approval.")
    return working, records


def assess_quality(dataset_id: str, frame: pd.DataFrame) -> QualityReport:
    issues: list[QualityIssue] = []
    if frame.empty:
        issues.append(
            QualityIssue(
                dataset_id=dataset_id,
                check="empty",
                severity=Severity.CRITICAL,
                message="The dataset has no rows.",
            )
        )
    missing_ratio = float(frame.isna().mean().mean()) if frame.size else 1.0
    if missing_ratio >= 0.4:
        issues.append(
            QualityIssue(
                dataset_id=dataset_id,
                check="missing",
                severity=Severity.HIGH,
                message="A large share of values are missing.",
                count=int(frame.isna().sum().sum()),
            )
        )
    elif missing_ratio > 0:
        issues.append(
            QualityIssue(
                dataset_id=dataset_id,
                check="missing",
                severity=Severity.MEDIUM,
                message="Some values are missing.",
                count=int(frame.isna().sum().sum()),
            )
        )
    dupes = int(frame.duplicated().sum())
    if dupes:
        issues.append(
            QualityIssue(
                dataset_id=dataset_id,
                check="duplicates",
                severity=Severity.MEDIUM,
                message="Duplicate rows are present.",
                count=dupes,
            )
        )
    for column in frame.columns:
        series = frame[column]
        if series.dtype == object:
            as_numeric = pd.to_numeric(series, errors="coerce")
            mixed = series.notna() & as_numeric.isna() & series.map(lambda v: isinstance(v, str) and bool(re.search(r"\d", v)))
            if int(mixed.sum()) and int(as_numeric.notna().sum()):
                issues.append(
                    QualityIssue(
                        dataset_id=dataset_id,
                        check="types",
                        severity=Severity.MEDIUM,
                        message="A column mixes numeric-looking and non-numeric values.",
                        column=str(column),
                        count=int(mixed.sum()),
                    )
                )
            lowered = series.dropna().astype(str).str.lower()
            if len(lowered) and lowered.nunique() < series.dropna().astype(str).nunique():
                issues.append(
                    QualityIssue(
                        dataset_id=dataset_id,
                        check="inconsistent_values",
                        severity=Severity.LOW,
                        message="Text values differ only by capitalization.",
                        column=str(column),
                        count=int(series.dropna().astype(str).nunique() - lowered.nunique()),
                    )
                )
        if pd.api.types.is_numeric_dtype(series) and series.notna().any():
            q1, q3 = series.quantile(0.25), series.quantile(0.75)
            iqr = q3 - q1
            if pd.notna(iqr) and iqr > 0:
                outliers = series[(series < q1 - 3 * iqr) | (series > q3 + 3 * iqr)]
                if len(outliers):
                    issues.append(
                        QualityIssue(
                            dataset_id=dataset_id,
                            check="suspicious_records",
                            severity=Severity.LOW,
                            message="Extreme numeric values were flagged for review.",
                            column=str(column),
                            count=int(len(outliers)),
                        )
                    )
    passed = not any(issue.severity in {Severity.CRITICAL, Severity.HIGH} and issue.check == "empty" for issue in issues)
    if frame.empty:
        passed = False
    return QualityReport(
        dataset_id=dataset_id,
        passed=passed,
        issues=issues,
        missing_ratio=missing_ratio,
        duplicate_rows=dupes,
    )


def compare_schemas(left_id: str, left: pd.DataFrame, right_id: str, right: pd.DataFrame) -> SchemaDiff:
    left_cols = {_normalize_name(c): str(left[c].dtype) for c in left.columns}
    right_cols = {_normalize_name(c): str(right[c].dtype) for c in right.columns}
    missing = sorted(set(left_cols) - set(right_cols))
    additional = sorted(set(right_cols) - set(left_cols))
    mismatches = []
    for column in sorted(set(left_cols) & set(right_cols)):
        if left_cols[column] != right_cols[column]:
            mismatches.append({"column": column, "left_type": left_cols[column], "right_type": right_cols[column]})
    notes = []
    compatible = not missing and not additional and not mismatches
    if missing:
        notes.append("The second dataset is missing columns present in the first.")
    if additional:
        notes.append("The second dataset has additional columns.")
    if mismatches:
        notes.append("Shared columns have different inferred types.")
    return SchemaDiff(
        left_id=left_id,
        right_id=right_id,
        missing_in_right=missing,
        additional_in_right=additional,
        type_mismatches=mismatches,
        compatible=compatible,
        notes=notes,
    )


def _cardinality(left_unique: bool, right_unique: bool) -> str:
    if left_unique and right_unique:
        return "one_to_one"
    if left_unique and not right_unique:
        return "one_to_many"
    if not left_unique and right_unique:
        return "many_to_one"
    return "many_to_many"


def detect_relationships(frames: dict[str, pd.DataFrame]) -> list[RelationshipCandidate]:
    ids = list(frames)
    candidates: list[RelationshipCandidate] = []
    for i, left_id in enumerate(ids):
        for right_id in ids[i + 1 :]:
            left = frames[left_id]
            right = frames[right_id]
            left_map = {_normalize_name(c): c for c in left.columns}
            right_map = {_normalize_name(c): c for c in right.columns}
            shared = sorted(set(left_map) & set(right_map))
            for name in shared:
                lc, rc = left_map[name], right_map[name]
                lser = left[lc].dropna()
                rser = right[rc].dropna()
                if lser.empty or rser.empty:
                    continue
                left_unique = bool(lser.nunique() == len(lser) and not left[lc].duplicated().any())
                right_unique = bool(rser.nunique() == len(rser) and not right[rc].duplicated().any())
                left_vals = set(lser.astype(str))
                right_vals = set(rser.astype(str))
                overlap = len(left_vals & right_vals) / max(1, min(len(left_vals), len(right_vals)))
                card = _cardinality(left_unique, right_unique)
                key_like = name.endswith("_id") or name in {"id", "key"} or left_unique or right_unique
                confidence = 0.2
                if overlap >= 0.5:
                    confidence += 0.3
                if key_like:
                    confidence += 0.25
                if left_unique or right_unique:
                    confidence += 0.15
                if card == "many_to_many":
                    confidence -= 0.2
                confidence = max(0.0, min(1.0, confidence))
                ambiguous = card == "many_to_many" or overlap < 0.3 or not key_like
                if ambiguous:
                    recommendation = "Do not join automatically. Ask an analyst to confirm the key."
                    reason = "The shared field is not a reliable unique key or the value overlap is weak."
                else:
                    recommendation = "Candidate join key. Apply only after analyst approval."
                    reason = "Shared values and uniqueness support a relationship, but joins still require approval."
                candidates.append(
                    RelationshipCandidate(
                        left_id=left_id,
                        right_id=right_id,
                        left_column=str(lc),
                        right_column=str(rc),
                        left_unique=left_unique,
                        right_unique=right_unique,
                        overlap_ratio=round(float(overlap), 4),
                        cardinality=card,
                        confidence=round(float(confidence), 4),
                        ambiguous=ambiguous,
                        recommendation=recommendation,
                        reason=reason,
                    )
                )
    candidates.sort(key=lambda item: item.confidence, reverse=True)
    return candidates


def relationship_id(item: RelationshipCandidate) -> str:
    return f"{item.left_id}:{item.left_column}:{item.right_id}:{item.right_column}"


def _safe_float(value: Any) -> Optional[float]:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(number) or math.isinf(number):
        return None
    return number


def compute_analytics(dataset_id: str, frame: pd.DataFrame) -> dict[str, Any]:
    stats: dict[str, Any] = {"dataset_id": dataset_id, "rows": int(frame.shape[0]), "columns": int(frame.shape[1])}
    numeric = frame.select_dtypes(include="number")
    categorical = frame.select_dtypes(exclude="number")
    numeric_summary = {}
    for column in numeric.columns:
        series = numeric[column].dropna()
        if series.empty:
            continue
        numeric_summary[str(column)] = {
            "count": int(series.count()),
            "mean": _safe_float(series.mean()),
            "median": _safe_float(series.median()),
            "std": _safe_float(series.std(ddof=1)) if len(series) > 1 else 0.0,
            "min": _safe_float(series.min()),
            "max": _safe_float(series.max()),
            "sum": _safe_float(series.sum()),
        }
    categorical_summary = {}
    for column in categorical.columns:
        counts = categorical[column].astype(str).value_counts(dropna=True).head(10)
        categorical_summary[str(column)] = {str(k): int(v) for k, v in counts.items()}
    correlations = {}
    if numeric.shape[1] >= 2:
        corr = numeric.corr(numeric_only=True)
        for col in corr.columns:
            correlations[str(col)] = {str(other): _safe_float(corr.loc[col, other]) for other in corr.columns}
    trends = {}
    datetime_cols = [c for c in frame.columns if pd.api.types.is_datetime64_any_dtype(frame[c])]
    if not datetime_cols:
        for column in frame.columns:
            if "date" in str(column).lower():
                parsed = pd.to_datetime(frame[column], errors="coerce")
                if parsed.notna().mean() >= 0.7:
                    datetime_cols.append(column)
                    frame = frame.copy()
                    frame[column] = parsed
                    break
    if datetime_cols and not numeric.empty:
        date_col = datetime_cols[0]
        value_col = numeric.columns[0]
        tmp = frame[[date_col, value_col]].dropna()
        if not tmp.empty:
            grouped = tmp.groupby(pd.to_datetime(tmp[date_col]).dt.to_period("M"))[value_col].sum()
            trends[str(value_col)] = {str(idx): _safe_float(val) for idx, val in grouped.items()}
    anomalies = {}
    for column, summary in numeric_summary.items():
        series = numeric[column].dropna()
        if summary["std"] and summary["mean"] is not None:
            z = ((series - summary["mean"]) / summary["std"]).abs()
            anomalies[column] = int((z > 3).sum())
    kpis = [
        KPI(name="row_count", value=int(frame.shape[0]), dataset_id=dataset_id, evidence="Counted rows after the selected cleaning path."),
        KPI(name="column_count", value=int(frame.shape[1]), dataset_id=dataset_id, evidence="Counted columns in the analysis frame."),
    ]
    measure_columns = [
        column
        for column in numeric_summary
        if not str(column).lower().endswith("_id") and str(column).lower() not in {"id", "key"}
    ]
    preferred = [
        column
        for column in measure_columns
        if any(token in str(column).lower() for token in ("revenue", "amount", "sales", "total", "price"))
    ]
    measure_columns = preferred + [column for column in measure_columns if column not in preferred]
    for column in measure_columns:
        summary = numeric_summary[column]
        if summary["sum"] is not None:
            kpis.append(
                KPI(
                    name=f"sum_{column}",
                    value=round(summary["sum"], 4),
                    dataset_id=dataset_id,
                    evidence=f"Sum of numeric column {column} computed with pandas.",
                )
            )
        if summary["mean"] is not None:
            kpis.append(
                KPI(
                    name=f"mean_{column}",
                    value=round(summary["mean"], 4),
                    dataset_id=dataset_id,
                    evidence=f"Mean of numeric column {column} computed with pandas.",
                )
            )
    charts = build_charts(dataset_id, frame, numeric_summary, categorical_summary, correlations)
    return {
        "statistics": {
            "numeric": numeric_summary,
            "categorical": categorical_summary,
            "correlations": correlations,
            "trends": trends,
            "anomalies": anomalies,
            "rows": stats["rows"],
            "columns": stats["columns"],
        },
        "kpis": [item.model_dump() for item in kpis],
        "charts": charts,
    }


def build_charts(
    dataset_id: str,
    frame: pd.DataFrame,
    numeric_summary: dict[str, Any],
    categorical_summary: dict[str, Any],
    correlations: dict[str, Any],
) -> dict[str, Any]:
    charts: dict[str, Any] = {}
    numeric_cols = [
        column
        for column in numeric_summary
        if not str(column).lower().endswith("_id") and str(column).lower() not in {"id", "key"}
    ] or list(numeric_summary)
    preferred = [
        column
        for column in numeric_cols
        if any(token in str(column).lower() for token in ("revenue", "amount", "sales", "total", "price"))
    ]
    numeric_cols = preferred + [column for column in numeric_cols if column not in preferred]
    if numeric_cols:
        column = numeric_cols[0]
        fig = px.histogram(frame, x=column, title=f"Distribution of {column}")
        charts[f"{dataset_id}:hist:{column}"] = fig.to_json()
        fig = px.box(frame, y=column, title=f"Spread of {column}")
        charts[f"{dataset_id}:box:{column}"] = fig.to_json()
    if categorical_summary:
        column = next(iter(categorical_summary))
        counts = categorical_summary[column]
        fig = px.bar(x=list(counts.keys()), y=list(counts.values()), title=f"Top values in {column}")
        charts[f"{dataset_id}:bar:{column}"] = fig.to_json()
    if len(numeric_cols) >= 2:
        fig = px.scatter(frame, x=numeric_cols[0], y=numeric_cols[1], title=f"{numeric_cols[0]} vs {numeric_cols[1]}")
        charts[f"{dataset_id}:scatter"] = fig.to_json()
    if correlations:
        labels = list(correlations)
        z = [[correlations[r].get(c) or 0 for c in labels] for r in labels]
        fig = go.Figure(data=go.Heatmap(z=z, x=labels, y=labels, colorscale="Blues"))
        fig.update_layout(title="Correlation heatmap")
        charts[f"{dataset_id}:corr"] = fig.to_json()
    return charts


def dataframe_to_csv_bytes(frame: pd.DataFrame) -> bytes:
    export = frame.copy()
    for column in export.columns:
        export[column] = export[column].map(sanitize_export_cell)
    return export.to_csv(index=False).encode("utf-8")


def originals_unchanged(original: bytes, current: bytes) -> bool:
    return original == current
