from __future__ import annotations

from pathlib import Path

import pytest

from access import STORE
from auth import get_identity_provider, reset_identity_store_for_tests
from models import Role


@pytest.fixture()
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.setenv("AAE_DATA_DIR", str(tmp_path / "var"))
    monkeypatch.setenv("AAE_ADMIN_PASSWORD", "LocalAdmin!23")
    monkeypatch.setenv("AAE_ANALYST_PASSWORD", "LocalAnalyst!23")
    monkeypatch.setenv("AAE_VIEWER_PASSWORD", "LocalViewer!23")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    reset_identity_store_for_tests(tmp_path / "var")
    STORE._datasets.clear()
    STORE._executions.clear()
    STORE._temp_roots.clear()
    yield tmp_path
    STORE._datasets.clear()
    STORE._executions.clear()
    STORE._temp_roots.clear()


@pytest.fixture()
def analyst(isolated_env):
    return get_identity_provider().authenticate("analyst", "LocalAnalyst!23")


@pytest.fixture()
def admin(isolated_env):
    return get_identity_provider().authenticate("admin", "LocalAdmin!23")


@pytest.fixture()
def viewer(isolated_env):
    return get_identity_provider().authenticate("viewer", "LocalViewer!23")


@pytest.fixture()
def sample_dir():
    return Path(__file__).resolve().parents[1] / "sample_data"
