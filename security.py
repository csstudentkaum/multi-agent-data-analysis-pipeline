"""File, privacy, logging, and prompt-injection controls."""

from __future__ import annotations

import hashlib
import io
import logging
import os
import re
import zipfile
from pathlib import Path
from typing import Iterable, Optional

import pandas as pd
from dotenv import load_dotenv

load_dotenv()

ALLOWED_EXTENSIONS = {".csv", ".xlsx"}
BLOCKED_EXTENSIONS = {".xls", ".xlsm", ".xlsb", ".exe", ".js", ".py", ".sh", ".bat", ".zip"}
CSV_MAGIC_PREFIXES = (b"\xef\xbb\xbf",)
XLSX_MAGIC = b"PK"
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
INJECTION_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"ignore (all |any )?(previous|prior|above) instructions",
        r"disregard (the )?(system|previous) (prompt|instructions)",
        r"you are now (?:dan|jailbroken|unrestricted)",
        r"override (the )?system (prompt|instructions)",
        r"send (the )?(raw |full )?(dataset|data|file) to",
        r"exfiltrat",
        r"<\s*script",
        r"system:\s*",
    )
]
SENSITIVE_NAME_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"e[-_]?mail",
        r"phone|mobile|tel",
        r"ssn|social.?security",
        r"national.?id|passport|iqama",
        r"salary|wage|compensation|iban|account.?number",
        r"credit.?card|card.?number|cvv",
        r"password|secret|token",
        r"address|street",
        r"date.?of.?birth|dob|birth",
    )
]
EMAIL_VALUE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_VALUE = re.compile(r"^\+?[\d\-\s()]{8,}$")

logger = logging.getLogger("aae.security")


class SecurityError(Exception):
    """Raised for rejected files or unsafe operations. Messages never include cell values."""


def env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def data_dir() -> Path:
    path = Path(os.getenv("AAE_DATA_DIR", "./var")).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


def max_upload_bytes() -> int:
    return env_int("AAE_MAX_UPLOAD_MB", 10) * 1024 * 1024


def max_rows() -> int:
    return env_int("AAE_MAX_ROWS", 200_000)


def max_columns() -> int:
    return env_int("AAE_MAX_COLUMNS", 200)


def safe_display_name(filename: str) -> str:
    name = Path(filename.replace("\\", "/")).name
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    if not name:
        raise SecurityError("The file name is not usable.")
    return name[:180]


def assert_no_path_traversal(filename: str) -> None:
    if filename is None:
        raise SecurityError("A file name is required.")
    normalized = filename.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        raise SecurityError("Absolute paths are not accepted.")
    parts = Path(normalized).parts
    if any(part in {"..", ""} for part in parts):
        raise SecurityError("The file path is not allowed.")
    if "/" in normalized.strip("/"):
        # Uploaded names must be a single path segment after sanitizing intent.
        if Path(normalized).name != normalized and ".." in parts:
            raise SecurityError("The file path is not allowed.")


def resolve_under(root: Path, *parts: str) -> Path:
    root = root.resolve()
    candidate = root.joinpath(*parts).resolve()
    if root != candidate and root not in candidate.parents:
        raise SecurityError("The requested path is outside the allowed workspace.")
    return candidate


def extension_of(filename: str) -> str:
    return Path(safe_display_name(filename)).suffix.lower()


def validate_extension(filename: str) -> str:
    assert_no_path_traversal(filename)
    ext = extension_of(filename)
    if ext in BLOCKED_EXTENSIONS or ext not in ALLOWED_EXTENSIONS:
        raise SecurityError("Only CSV and Excel (.xlsx) files are accepted.")
    return ext


def validate_size(content: bytes) -> None:
    if content is None:
        raise SecurityError("The uploaded file is empty.")
    if len(content) == 0:
        raise SecurityError("The uploaded file is empty.")
    if len(content) > max_upload_bytes():
        raise SecurityError("The uploaded file exceeds the configured size limit.")


def _looks_like_text(content: bytes) -> bool:
    sample = content[:4096]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        try:
            sample.decode("latin-1")
            return True
        except UnicodeDecodeError:
            return False


def _xlsx_has_macros(content: bytes) -> bool:
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            names = [n.lower() for n in archive.namelist()]
    except zipfile.BadZipFile:
        raise SecurityError("The Excel file is malformed.")
    return any(name.endswith("vbaproject.bin") or "macrosheet" in name for name in names)


def validate_content(filename: str, content: bytes) -> str:
    ext = validate_extension(filename)
    validate_size(content)
    if ext == ".csv":
        if content.startswith(XLSX_MAGIC) or not _looks_like_text(content):
            raise SecurityError("The file content does not match a CSV document.")
    elif ext == ".xlsx":
        if not content.startswith(XLSX_MAGIC):
            raise SecurityError("The file content does not match an Excel workbook.")
        if _xlsx_has_macros(content):
            raise SecurityError("Workbooks that contain macros are not accepted.")
    return ext


def content_fingerprint(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def detect_sensitive_columns(columns: Iterable[str], frame: Optional[pd.DataFrame] = None) -> list[str]:
    found: list[str] = []
    for column in columns:
        if any(pattern.search(str(column)) for pattern in SENSITIVE_NAME_PATTERNS):
            found.append(str(column))
            continue
        if frame is not None and column in frame.columns:
            series = frame[column].dropna().astype(str).head(25)
            if len(series) and (
                series.map(lambda v: bool(EMAIL_VALUE.match(v))).mean() >= 0.6
                or series.map(lambda v: bool(PHONE_VALUE.match(v))).mean() >= 0.8
            ):
                found.append(str(column))
    return found


def mask_value(value: object) -> str:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return ""
    text = str(value)
    if not text:
        return ""
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]
    return f"masked_{digest}"


def mask_dataframe(frame: pd.DataFrame, columns: Optional[Iterable[str]] = None) -> pd.DataFrame:
    masked = frame.copy()
    targets = list(columns) if columns is not None else detect_sensitive_columns(masked.columns, masked)
    for column in targets:
        if column in masked.columns:
            masked[column] = masked[column].map(mask_value)
    return masked


def scan_prompt_injection(frame: pd.DataFrame, limit_cells: int = 400) -> list[str]:
    hits: list[str] = []
    scanned = 0
    for column in frame.columns:
        series = frame[column].dropna().astype(str)
        for value in series.head(50):
            scanned += 1
            if any(pattern.search(value) for pattern in INJECTION_PATTERNS):
                hits.append(str(column))
                break
            if scanned >= limit_cells:
                return hits
    return hits


def neutralize_untrusted_text(value: str, max_len: int = 240) -> str:
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", str(value))
    for pattern in INJECTION_PATTERNS:
        text = pattern.sub("[filtered]", text)
    return text[:max_len]


def sanitize_export_cell(value: object) -> object:
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


def safe_error_message(exc: Exception) -> str:
    text = str(exc)
    if isinstance(exc, SecurityError):
        return text
    return "The operation could not be completed. Check the file format and try again."


def redact_for_log(message: str) -> str:
    redacted = re.sub(r"(api[_-]?key|token|password|secret)\s*[:=]\s*\S+", r"\1=[redacted]", message, flags=re.I)
    redacted = re.sub(r"sk-[A-Za-z0-9]{10,}", "[redacted-key]", redacted)
    return redacted[:500]


def configure_logging() -> None:
    if logger.handlers:
        return
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


def log_event(message: str, **fields: object) -> None:
    configure_logging()
    safe_fields = []
    for key, value in fields.items():
        if key.lower() in {"value", "row", "content", "password", "token", "secret", "api_key"}:
            continue
        safe_fields.append(f"{key}={redact_for_log(str(value))}")
    logger.info("%s %s", redact_for_log(message), " ".join(safe_fields))
