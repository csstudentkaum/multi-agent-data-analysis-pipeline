"""Local authentication, sessions, and brute-force protection.

The identity provider interface is intentionally small so Microsoft Entra ID
or another corporate IdP can replace the local store later.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Protocol

import bcrypt

from models import Role, SessionRecord, UserRecord
from security import data_dir, env_int, log_event

_LOCK = threading.RLock()
_DB_READY: set[str] = set()


class AuthError(Exception):
    pass


class IdentityProvider(Protocol):
    def authenticate(self, username: str, password: str) -> UserRecord: ...

    def get_user(self, user_id: str) -> Optional[UserRecord]: ...


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _db_path() -> Path:
    return data_dir() / "identity.sqlite"


def _connect() -> sqlite3.Connection:
    path = _db_path()
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def _verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def init_identity_store() -> None:
    path = str(_db_path())
    with _LOCK:
        if path in _DB_READY and _db_path().exists():
            return
        with _connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    disabled INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    token_hash TEXT UNIQUE NOT NULL,
                    user_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY(user_id) REFERENCES users(user_id)
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    execution_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    agent TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    validation_outcome TEXT NOT NULL,
                    error_status TEXT NOT NULL,
                    detail TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS app_config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS shares (
                    share_id TEXT PRIMARY KEY,
                    execution_id TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    viewer_id TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
        _DB_READY.add(path)
        _bootstrap_users()


def _bootstrap_users() -> None:
    with _connect() as conn:
        count = conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
        if count:
            return
        defaults = [
            ("admin", os.getenv("AAE_ADMIN_PASSWORD", "LocalAdmin!23"), Role.ADMINISTRATOR),
            ("analyst", os.getenv("AAE_ANALYST_PASSWORD", "LocalAnalyst!23"), Role.ANALYST),
            ("viewer", os.getenv("AAE_VIEWER_PASSWORD", "LocalViewer!23"), Role.VIEWER),
        ]
        now = _utcnow().isoformat()
        for username, password, role in defaults:
            if len(password) < 10:
                raise AuthError("Bootstrap passwords must be at least 10 characters.")
            conn.execute(
                """
                INSERT INTO users (user_id, username, password_hash, role, disabled, created_at)
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (secrets.token_hex(16), username, _hash_password(password), role.value, now),
            )
        log_event("bootstrapped local users", count=len(defaults))


def reset_identity_store_for_tests(directory: Path) -> None:
    """Point the process at an isolated store. Tests only."""
    os.environ["AAE_DATA_DIR"] = str(directory)
    _DB_READY.clear()
    init_identity_store()


class LocalIdentityProvider:
    def authenticate(self, username: str, password: str) -> UserRecord:
        init_identity_store()
        username = (username or "").strip().lower()
        if not username or not password:
            raise AuthError("Username and password are required.")
        max_failures = env_int("AAE_MAX_LOGIN_FAILURES", 5)
        lock_minutes = env_int("AAE_LOCKOUT_MINUTES", 15)
        with _LOCK, _connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            dummy_hash = _hash_password("invalid-password-placeholder")
            if row is None:
                _verify_password(password, dummy_hash)
                raise AuthError("Invalid username or password.")
            locked_until = row["locked_until"]
            if locked_until:
                until = datetime.fromisoformat(locked_until)
                if until > _utcnow():
                    raise AuthError("This account is temporarily locked. Try again later.")
            if row["disabled"]:
                raise AuthError("This account is disabled.")
            if not _verify_password(password, row["password_hash"]):
                failures = int(row["failed_attempts"]) + 1
                locked = None
                if failures >= max_failures:
                    locked = (_utcnow() + timedelta(minutes=lock_minutes)).isoformat()
                    failures = 0
                conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE user_id = ?",
                    (failures, locked, row["user_id"]),
                )
                conn.commit()
                raise AuthError("Invalid username or password.")
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE user_id = ?",
                (row["user_id"],),
            )
            return UserRecord(
                user_id=row["user_id"],
                username=row["username"],
                role=Role(row["role"]),
                disabled=bool(row["disabled"]),
                created_at=datetime.fromisoformat(row["created_at"]),
            )

    def get_user(self, user_id: str) -> Optional[UserRecord]:
        init_identity_store()
        with _connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        if row is None:
            return None
        return UserRecord(
            user_id=row["user_id"],
            username=row["username"],
            role=Role(row["role"]),
            disabled=bool(row["disabled"]),
            created_at=datetime.fromisoformat(row["created_at"]),
        )


def get_identity_provider() -> LocalIdentityProvider:
    # Future: if AAE_IDP=entra, return an Entra-backed provider.
    return LocalIdentityProvider()


def create_session(user: UserRecord) -> tuple[str, SessionRecord]:
    init_identity_store()
    hours = env_int("AAE_SESSION_HOURS", 8)
    token = secrets.token_urlsafe(32)
    now = _utcnow()
    record = SessionRecord(
        session_id=secrets.token_hex(16),
        user_id=user.user_id,
        created_at=now,
        expires_at=now + timedelta(hours=hours),
        last_seen_at=now,
    )
    with _LOCK, _connect() as conn:
        conn.execute(
            """
            INSERT INTO sessions (session_id, token_hash, user_id, created_at, expires_at, last_seen_at, revoked)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (
                record.session_id,
                hash_token(token),
                record.user_id,
                record.created_at.isoformat(),
                record.expires_at.isoformat(),
                record.last_seen_at.isoformat(),
            ),
        )
    log_event("session created", user_id=user.user_id, session_id=record.session_id)
    return token, record


def resolve_session(token: str) -> tuple[UserRecord, SessionRecord]:
    init_identity_store()
    if not token:
        raise AuthError("Authentication is required.")
    with _LOCK, _connect() as conn:
        row = conn.execute(
            "SELECT * FROM sessions WHERE token_hash = ?",
            (hash_token(token),),
        ).fetchone()
        if row is None or row["revoked"]:
            raise AuthError("Authentication is required.")
        expires = datetime.fromisoformat(row["expires_at"])
        last_seen = datetime.fromisoformat(row["last_seen_at"])
        idle_limit = timedelta(hours=env_int("AAE_SESSION_HOURS", 8))
        now = _utcnow()
        if expires <= now or last_seen + idle_limit <= now:
            conn.execute("UPDATE sessions SET revoked = 1 WHERE session_id = ?", (row["session_id"],))
            raise AuthError("The session has expired. Sign in again.")
        conn.execute(
            "UPDATE sessions SET last_seen_at = ? WHERE session_id = ?",
            (now.isoformat(), row["session_id"]),
        )
        user_row = conn.execute("SELECT * FROM users WHERE user_id = ?", (row["user_id"],)).fetchone()
        if user_row is None or user_row["disabled"]:
            raise AuthError("Authentication is required.")
    user = UserRecord(
        user_id=user_row["user_id"],
        username=user_row["username"],
        role=Role(user_row["role"]),
        disabled=bool(user_row["disabled"]),
        created_at=datetime.fromisoformat(user_row["created_at"]),
    )
    session = SessionRecord(
        session_id=row["session_id"],
        user_id=row["user_id"],
        created_at=datetime.fromisoformat(row["created_at"]),
        expires_at=expires,
        last_seen_at=now,
        revoked=False,
    )
    return user, session


def logout(token: str) -> None:
    if not token:
        return
    init_identity_store()
    with _LOCK, _connect() as conn:
        conn.execute(
            "UPDATE sessions SET revoked = 1 WHERE token_hash = ?",
            (hash_token(token),),
        )
    log_event("session revoked")


def list_users() -> list[UserRecord]:
    init_identity_store()
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY username").fetchall()
    return [
        UserRecord(
            user_id=row["user_id"],
            username=row["username"],
            role=Role(row["role"]),
            disabled=bool(row["disabled"]),
            created_at=datetime.fromisoformat(row["created_at"]),
        )
        for row in rows
    ]


def create_user(username: str, password: str, role: Role) -> UserRecord:
    init_identity_store()
    username = username.strip().lower()
    if not username or len(password) < 10:
        raise AuthError("A username and a password of at least 10 characters are required.")
    user = UserRecord(user_id=secrets.token_hex(16), username=username, role=role)
    try:
        with _LOCK, _connect() as conn:
            conn.execute(
                """
                INSERT INTO users (user_id, username, password_hash, role, disabled, created_at)
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (user.user_id, user.username, _hash_password(password), user.role.value, user.created_at.isoformat()),
            )
    except sqlite3.IntegrityError as exc:
        raise AuthError("That username is already in use.") from exc
    return user


def set_user_disabled(user_id: str, disabled: bool) -> None:
    init_identity_store()
    with _LOCK, _connect() as conn:
        conn.execute("UPDATE users SET disabled = ? WHERE user_id = ?", (1 if disabled else 0, user_id))
        if disabled:
            conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (user_id,))


def set_user_role(user_id: str, role: Role) -> None:
    init_identity_store()
    with _LOCK, _connect() as conn:
        conn.execute("UPDATE users SET role = ? WHERE user_id = ?", (role.value, user_id))


def write_audit(
    execution_id: str,
    user_id: str,
    stage: str,
    agent: str,
    operation: str,
    validation_outcome: str,
    error_status: str = "ok",
    detail: str = "",
) -> None:
    init_identity_store()
    safe_detail = detail[:300]
    with _LOCK, _connect() as conn:
        conn.execute(
            """
            INSERT INTO audit_log (
                execution_id, timestamp, user_id, stage, agent, operation,
                validation_outcome, error_status, detail
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                execution_id,
                _utcnow().isoformat(),
                user_id,
                stage,
                agent,
                operation,
                validation_outcome,
                error_status,
                safe_detail,
            ),
        )


def read_audit(limit: int = 200) -> list[dict]:
    init_identity_store()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_config(key: str, default: str = "") -> str:
    init_identity_store()
    with _connect() as conn:
        row = conn.execute("SELECT value FROM app_config WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_config(key: str, value: str) -> None:
    init_identity_store()
    with _LOCK, _connect() as conn:
        conn.execute(
            "INSERT INTO app_config(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )


def add_share(execution_id: str, owner_id: str, viewer_id: str) -> str:
    init_identity_store()
    share_id = secrets.token_hex(12)
    with _LOCK, _connect() as conn:
        conn.execute(
            """
            INSERT INTO shares (share_id, execution_id, owner_id, viewer_id, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (share_id, execution_id, owner_id, viewer_id, _utcnow().isoformat()),
        )
    return share_id


def list_shares_for_viewer(viewer_id: str) -> list[dict]:
    init_identity_store()
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM shares WHERE viewer_id = ?", (viewer_id,)).fetchall()
    return [dict(row) for row in rows]


def viewer_can_access_execution(viewer_id: str, execution_id: str) -> bool:
    init_identity_store()
    with _connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM shares WHERE viewer_id = ? AND execution_id = ?",
            (viewer_id, execution_id),
        ).fetchone()
    return row is not None


def execution_has_share(execution_id: str) -> bool:
    init_identity_store()
    with _connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM shares WHERE execution_id = ?",
            (execution_id,),
        ).fetchone()
    return row is not None
