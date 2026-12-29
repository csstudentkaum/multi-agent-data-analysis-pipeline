from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from access import STORE, AccessDenied, require_permission
from auth import (
    AuthError,
    create_session,
    create_user,
    get_identity_provider,
    logout,
    resolve_session,
    write_audit,
    read_audit,
)
from models import Permission, PipelineConfig, Role
from workflow import ingest_uploads, run_workflow


def test_login_logout_and_session_expiry(isolated_env):
    user = get_identity_provider().authenticate("analyst", "LocalAnalyst!23")
    token, session = create_session(user)
    resolved, _ = resolve_session(token)
    assert resolved.username == "analyst"
    logout(token)
    with pytest.raises(AuthError):
        resolve_session(token)


def test_passwords_are_hashed(isolated_env):
    import sqlite3
    from auth import _db_path

    conn = sqlite3.connect(_db_path())
    row = conn.execute("SELECT password_hash FROM users WHERE username = 'analyst'").fetchone()
    conn.close()
    assert row[0] != "LocalAnalyst!23"
    assert row[0].startswith("$2")


def test_bruteforce_lockout(isolated_env, monkeypatch):
    monkeypatch.setenv("AAE_MAX_LOGIN_FAILURES", "3")
    provider = get_identity_provider()
    for _ in range(3):
        with pytest.raises(AuthError):
            provider.authenticate("analyst", "wrong-password")
    with pytest.raises(AuthError, match="locked"):
        provider.authenticate("analyst", "LocalAnalyst!23")


def test_rbac_server_side(analyst, viewer, admin):
    require_permission(analyst, Permission.UPLOAD)
    require_permission(admin, Permission.MANAGE_USERS)
    with pytest.raises(AccessDenied):
        require_permission(viewer, Permission.UPLOAD)
    with pytest.raises(AccessDenied):
        require_permission(viewer, Permission.RUN_WORKFLOW)
    with pytest.raises(AccessDenied):
        require_permission(analyst, Permission.MANAGE_USERS)
    with pytest.raises(AccessDenied):
        ingest_uploads(viewer, [("orders.csv", b"a,b\n1,2\n")])


def test_user_isolation_and_idor(analyst, sample_dir):
    other = create_user("analyst2", "SecondAnalyst!23", Role.ANALYST)
    ids = ingest_uploads(analyst, [("orders.csv", (sample_dir / "orders.csv").read_bytes())])
    result = run_workflow(analyst, ids, PipelineConfig())
    with pytest.raises(AccessDenied):
        STORE.get_dataset(other, ids[0])
    with pytest.raises(AccessDenied):
        STORE.get_execution(other, result.execution_id)
    with pytest.raises(AccessDenied):
        STORE.get_artifact(other, result.execution_id, "analytical_report.md")
    # Owner can download.
    payload = STORE.get_artifact(analyst, result.execution_id, "analytical_report.md")
    assert b"Analytical report" in payload


def test_cleanup_does_not_delete_other_user_files(analyst, sample_dir):
    other = create_user("analyst3", "ThirdAnalyst!23", Role.ANALYST)
    ingest_uploads(analyst, [("orders.csv", (sample_dir / "orders.csv").read_bytes())])
    other_ids = ingest_uploads(other, [("customers.csv", (sample_dir / "customers.csv").read_bytes())])
    other_root = STORE.user_root(other.user_id)
    marker = other_root / "keep.txt"
    marker.write_text("keep", encoding="utf-8")
    STORE.cleanup_user(analyst.user_id)
    assert marker.exists()
    stored = STORE.get_dataset(other, other_ids[0])
    assert stored.display_name == "customers.csv"


def test_viewer_sees_only_shared_reports(analyst, viewer, sample_dir):
    from auth import add_share

    ids = ingest_uploads(analyst, [("orders.csv", (sample_dir / "orders.csv").read_bytes())])
    result = run_workflow(analyst, ids, PipelineConfig())
    with pytest.raises(AccessDenied):
        STORE.get_execution(viewer, result.execution_id)
    add_share(result.execution_id, analyst.user_id, viewer.user_id)
    record = STORE.get_execution(viewer, result.execution_id)
    assert record.result is not None
    payload = STORE.get_artifact(viewer, result.execution_id, "analytical_report.md")
    assert payload
    with pytest.raises(AccessDenied):
        STORE.get_dataset(viewer, ids[0])
    STORE.end_session(analyst.user_id)
    kept = STORE.get_execution(viewer, result.execution_id)
    assert kept.result is not None
    with pytest.raises(AccessDenied):
        STORE.get_dataset(analyst, ids[0])


def test_audit_log_has_no_raw_values(analyst, sample_dir):
    ids = ingest_uploads(analyst, [("employees_sensitive.csv", (sample_dir / "employees_sensitive.csv").read_bytes())])
    run_workflow(analyst, ids, PipelineConfig())
    rows = read_audit()
    blob = str(rows)
    assert "amina.cole@examplecorp.test" not in blob
    assert "1000000001" not in blob
    assert any(row["stage"] for row in rows)
