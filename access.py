"""Server-side authorization, resource ownership, and isolated workspaces."""

from __future__ import annotations

import secrets
import shutil
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import pandas as pd

from auth import execution_has_share, viewer_can_access_execution
from models import ROLE_PERMISSIONS, Permission, PipelineResult, Role, UserRecord
from security import SecurityError, data_dir, resolve_under, safe_display_name

_LOCK = threading.RLock()


class AccessDenied(Exception):
    pass


def require_permission(user: UserRecord, permission: Permission) -> None:
    if user.disabled:
        raise AccessDenied("This account is disabled.")
    allowed = ROLE_PERMISSIONS.get(user.role, frozenset())
    if permission not in allowed:
        raise AccessDenied("You do not have permission to perform this action.")


def has_permission(user: UserRecord, permission: Permission) -> bool:
    return (not user.disabled) and permission in ROLE_PERMISSIONS.get(user.role, frozenset())


@dataclass
class StoredDataset:
    dataset_id: str
    owner_id: str
    display_name: str
    original_bytes: bytes
    original_sha256: str
    frame: pd.DataFrame
    working: pd.DataFrame
    cleaned: Optional[pd.DataFrame] = None


@dataclass
class ExecutionRecord:
    execution_id: str
    owner_id: str
    dataset_ids: list[str]
    dataset_names: dict[str, str] = field(default_factory=dict)
    result: Optional[PipelineResult] = None
    artifacts: dict[str, bytes] = field(default_factory=dict)


class WorkspaceStore:
    """Process-local confidential data. Every read checks ownership or an explicit share."""

    def __init__(self) -> None:
        self._datasets: dict[str, StoredDataset] = {}
        self._executions: dict[str, ExecutionRecord] = {}
        self._temp_roots: dict[str, Path] = {}

    def user_root(self, user_id: str) -> Path:
        root = resolve_under(data_dir(), "workspaces", user_id)
        root.mkdir(parents=True, exist_ok=True)
        return root

    def execution_temp(self, user_id: str, execution_id: str) -> Path:
        path = resolve_under(self.user_root(user_id), "runs", execution_id)
        path.mkdir(parents=True, exist_ok=True)
        with _LOCK:
            self._temp_roots[f"{user_id}:{execution_id}"] = path
        return path

    def put_dataset(self, owner_id: str, display_name: str, content: bytes, sha256: str, frame: pd.DataFrame) -> StoredDataset:
        dataset_id = secrets.token_hex(12)
        stored = StoredDataset(
            dataset_id=dataset_id,
            owner_id=owner_id,
            display_name=safe_display_name(display_name),
            original_bytes=content,
            original_sha256=sha256,
            frame=frame.copy(),
            working=frame.copy(),
        )
        with _LOCK:
            self._datasets[dataset_id] = stored
        return stored

    def get_dataset(self, user: UserRecord, dataset_id: str, write: bool = False) -> StoredDataset:
        with _LOCK:
            stored = self._datasets.get(dataset_id)
        if stored is None:
            raise AccessDenied("The requested dataset is not available.")
        if stored.owner_id != user.user_id:
            raise AccessDenied("The requested dataset is not available.")
        if write:
            require_permission(user, Permission.UPLOAD)
        else:
            require_permission(user, Permission.VIEW_DASHBOARD)
        return stored

    def list_datasets(self, user: UserRecord) -> list[StoredDataset]:
        require_permission(user, Permission.VIEW_DASHBOARD)
        with _LOCK:
            return [item for item in self._datasets.values() if item.owner_id == user.user_id]

    def remove_dataset(self, user: UserRecord, dataset_id: str) -> None:
        require_permission(user, Permission.UPLOAD)
        stored = self.get_dataset(user, dataset_id, write=True)
        with _LOCK:
            self._datasets.pop(stored.dataset_id, None)

    def create_execution(self, user: UserRecord, dataset_ids: list[str]) -> ExecutionRecord:
        require_permission(user, Permission.RUN_WORKFLOW)
        for dataset_id in dataset_ids:
            self.get_dataset(user, dataset_id)
        names = {}
        for dataset_id in dataset_ids:
            names[dataset_id] = self.get_dataset(user, dataset_id).display_name
        record = ExecutionRecord(
            execution_id=secrets.token_hex(12),
            owner_id=user.user_id,
            dataset_ids=list(dataset_ids),
            dataset_names=names,
        )
        with _LOCK:
            self._executions[record.execution_id] = record
        self.execution_temp(user.user_id, record.execution_id)
        return record

    def get_execution(self, user: UserRecord, execution_id: str, write: bool = False) -> ExecutionRecord:
        with _LOCK:
            record = self._executions.get(execution_id)
        if record is None:
            raise AccessDenied("The requested result is not available.")
        if record.owner_id == user.user_id:
            if write:
                require_permission(user, Permission.RUN_WORKFLOW)
            else:
                require_permission(user, Permission.VIEW_REPORTS)
            return record
        if (not write) and viewer_can_access_execution(user.user_id, execution_id):
            require_permission(user, Permission.VIEW_REPORTS)
            return record
        raise AccessDenied("The requested result is not available.")

    def save_result(self, user: UserRecord, execution_id: str, result: PipelineResult, artifacts: dict[str, bytes]) -> None:
        record = self.get_execution(user, execution_id, write=True)
        record.result = result
        record.artifacts = artifacts

    def get_artifact(self, user: UserRecord, execution_id: str, name: str) -> bytes:
        record = self.get_execution(user, execution_id, write=False)
        if record.owner_id == user.user_id:
            require_permission(user, Permission.DOWNLOAD_OWN)
        else:
            require_permission(user, Permission.DOWNLOAD_SHARED)
        if name not in record.artifacts:
            raise AccessDenied("The requested download is not available.")
        if "/" in name or "\\" in name or ".." in name:
            raise AccessDenied("The requested download is not available.")
        return record.artifacts[name]

    def list_visible_executions(self, user: UserRecord) -> list[ExecutionRecord]:
        require_permission(user, Permission.VIEW_REPORTS)
        with _LOCK:
            owned = [item for item in self._executions.values() if item.owner_id == user.user_id]
            shared = [
                item
                for item in self._executions.values()
                if item.owner_id != user.user_id and viewer_can_access_execution(user.user_id, item.execution_id)
            ]
        return owned + shared

    def cleanup_execution_temp(self, user_id: str, execution_id: str) -> None:
        key = f"{user_id}:{execution_id}"
        with _LOCK:
            path = self._temp_roots.pop(key, None)
        if path and path.exists():
            # Only delete inside this user's workspace.
            expected_parent = self.user_root(user_id)
            resolved = path.resolve()
            if expected_parent in resolved.parents or resolved == expected_parent:
                shutil.rmtree(resolved, ignore_errors=True)

    def cleanup_user(self, user_id: str) -> None:
        with _LOCK:
            dataset_ids = [key for key, value in self._datasets.items() if value.owner_id == user_id]
            execution_ids = [key for key, value in self._executions.items() if value.owner_id == user_id]
            for dataset_id in dataset_ids:
                self._datasets.pop(dataset_id, None)
            for execution_id in execution_ids:
                self._executions.pop(execution_id, None)
        root = data_dir() / "workspaces" / user_id
        if root.exists():
            shutil.rmtree(root, ignore_errors=True)

    def end_session(self, user_id: str) -> None:
        """Drop confidential uploads for this user, but keep reports that were shared."""
        with _LOCK:
            dataset_ids = [key for key, value in self._datasets.items() if value.owner_id == user_id]
            for dataset_id in dataset_ids:
                self._datasets.pop(dataset_id, None)
            execution_ids = [
                key
                for key, value in self._executions.items()
                if value.owner_id == user_id and not execution_has_share(key)
            ]
            for execution_id in execution_ids:
                self._executions.pop(execution_id, None)
        root = data_dir() / "workspaces" / user_id
        if root.exists():
            shutil.rmtree(root, ignore_errors=True)

    def other_user_temp_exists(self, user_id: str) -> bool:
        root = data_dir() / "workspaces"
        if not root.exists():
            return False
        return any(child.is_dir() and child.name != user_id for child in root.iterdir())


STORE = WorkspaceStore()


def isolated_temp_file(user_id: str, execution_id: str, suffix: str) -> Path:
    directory = STORE.execution_temp(user_id, execution_id)
    handle = tempfile.NamedTemporaryFile(prefix="aae_", suffix=suffix, dir=directory, delete=False)
    handle.close()
    return Path(handle.name)


def assert_owner_frames(user_id: str, dataset_ids: list[str]) -> None:
    dummy = UserRecord(user_id=user_id, username="runtime", role=Role.ANALYST)
    for dataset_id in dataset_ids:
        stored = STORE._datasets.get(dataset_id)
        if stored is None or stored.owner_id != user_id:
            raise AccessDenied("An agent attempted to access a dataset it does not own.")
        STORE.get_dataset(dummy, dataset_id)
