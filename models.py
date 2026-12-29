"""Typed models for pipeline state, auth, and reports."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal, Optional, TypedDict

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Role(str, Enum):
    ADMINISTRATOR = "administrator"
    ANALYST = "analyst"
    VIEWER = "viewer"


class Permission(str, Enum):
    VIEW_DASHBOARD = "view_dashboard"
    VIEW_REPORTS = "view_reports"
    DOWNLOAD_OWN = "download_own"
    DOWNLOAD_SHARED = "download_shared"
    UPLOAD = "upload"
    RUN_WORKFLOW = "run_workflow"
    APPROVE_CLEANING = "approve_cleaning"
    APPROVE_RELATIONSHIPS = "approve_relationships"
    APPROVE_EXTERNAL_AI = "approve_external_ai"
    SHARE_REPORT = "share_report"
    MANAGE_USERS = "manage_users"
    MANAGE_CONFIG = "manage_config"
    VIEW_AUDIT = "view_audit"
    CONFIGURE_AI = "configure_ai"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.VIEWER: frozenset(
        {
            Permission.VIEW_DASHBOARD,
            Permission.VIEW_REPORTS,
            Permission.DOWNLOAD_SHARED,
        }
    ),
    Role.ANALYST: frozenset(
        {
            Permission.VIEW_DASHBOARD,
            Permission.VIEW_REPORTS,
            Permission.DOWNLOAD_OWN,
            Permission.DOWNLOAD_SHARED,
            Permission.UPLOAD,
            Permission.RUN_WORKFLOW,
            Permission.APPROVE_CLEANING,
            Permission.APPROVE_RELATIONSHIPS,
            Permission.APPROVE_EXTERNAL_AI,
            Permission.SHARE_REPORT,
        }
    ),
    Role.ADMINISTRATOR: frozenset(
        {
            Permission.VIEW_DASHBOARD,
            Permission.VIEW_REPORTS,
            Permission.DOWNLOAD_OWN,
            Permission.DOWNLOAD_SHARED,
            Permission.UPLOAD,
            Permission.RUN_WORKFLOW,
            Permission.APPROVE_CLEANING,
            Permission.APPROVE_RELATIONSHIPS,
            Permission.APPROVE_EXTERNAL_AI,
            Permission.SHARE_REPORT,
            Permission.MANAGE_USERS,
            Permission.MANAGE_CONFIG,
            Permission.VIEW_AUDIT,
            Permission.CONFIGURE_AI,
        }
    ),
}


class StageStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    BLOCKED = "blocked"
    WAITING_APPROVAL = "waiting_approval"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class UserRecord(BaseModel):
    user_id: str
    username: str
    role: Role
    disabled: bool = False
    created_at: datetime = Field(default_factory=utc_now)


class SessionRecord(BaseModel):
    session_id: str
    user_id: str
    created_at: datetime
    expires_at: datetime
    last_seen_at: datetime
    revoked: bool = False


class AuditEvent(BaseModel):
    execution_id: str
    timestamp: datetime = Field(default_factory=utc_now)
    user_id: str
    stage: str
    agent: str
    operation: str
    validation_outcome: str
    error_status: str = "ok"
    detail: str = ""


class ColumnProfile(BaseModel):
    name: str
    dtype: str
    non_null: int
    null_count: int
    unique_count: int
    sample_kind: str = "unknown"


class DatasetProfile(BaseModel):
    dataset_id: str
    display_name: str
    rows: int
    columns: int
    column_profiles: list[ColumnProfile] = Field(default_factory=list)
    empty: bool = False
    malformed: bool = False
    warnings: list[str] = Field(default_factory=list)


class CleaningRecommendation(BaseModel):
    dataset_id: str
    action: str
    description: str
    destructive: bool
    columns: list[str] = Field(default_factory=list)
    estimated_rows_affected: int = 0


class TransformationRecord(BaseModel):
    dataset_id: str
    action: str
    columns: list[str] = Field(default_factory=list)
    rows_before: int
    rows_after: int
    notes: str = ""


class QualityIssue(BaseModel):
    dataset_id: str
    check: str
    severity: Severity
    message: str
    column: Optional[str] = None
    count: int = 0


class QualityReport(BaseModel):
    dataset_id: str
    passed: bool
    issues: list[QualityIssue] = Field(default_factory=list)
    missing_ratio: float = 0.0
    duplicate_rows: int = 0


class SchemaDiff(BaseModel):
    left_id: str
    right_id: str
    missing_in_right: list[str] = Field(default_factory=list)
    additional_in_right: list[str] = Field(default_factory=list)
    type_mismatches: list[dict[str, str]] = Field(default_factory=list)
    compatible: bool = True
    notes: list[str] = Field(default_factory=list)


class RelationshipCandidate(BaseModel):
    left_id: str
    right_id: str
    left_column: str
    right_column: str
    left_unique: bool
    right_unique: bool
    overlap_ratio: float
    cardinality: str
    confidence: float
    ambiguous: bool
    recommendation: str
    reason: str
    relationship_id: str = ""
    approved: bool = False


class KPI(BaseModel):
    name: str
    value: float | int | str
    dataset_id: str
    evidence: str


class NumericClaim(BaseModel):
    text: str
    value: Optional[float] = None
    metric: Optional[str] = None
    dataset_id: Optional[str] = None
    supported: Optional[bool] = None
    reason: str = ""


class InsightBundle(BaseModel):
    source: Literal["local", "external"] = "local"
    executive_summary: str = ""
    findings: list[str] = Field(default_factory=list)
    implications: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    claims: list[NumericClaim] = Field(default_factory=list)


class VerificationResult(BaseModel):
    accepted_findings: list[str] = Field(default_factory=list)
    rejected_claims: list[NumericClaim] = Field(default_factory=list)
    flagged_interpretations: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class StageRecord(BaseModel):
    name: str
    status: StageStatus = StageStatus.PENDING
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    message: str = ""
    attempts: int = 0


class PipelineConfig(BaseModel):
    apply_non_destructive_cleaning: bool = True
    apply_destructive_cleaning: bool = False
    approved_relationship_ids: list[str] = Field(default_factory=list)
    allow_external_ai: bool = False
    approve_sensitive_external_ai: bool = False
    mask_sensitive_columns: bool = True


class PipelineResult(BaseModel):
    execution_id: str
    user_id: str
    status: str
    stages: list[StageRecord] = Field(default_factory=list)
    profiles: list[DatasetProfile] = Field(default_factory=list)
    recommendations: list[CleaningRecommendation] = Field(default_factory=list)
    transformations: list[TransformationRecord] = Field(default_factory=list)
    quality: list[QualityReport] = Field(default_factory=list)
    schema_diffs: list[SchemaDiff] = Field(default_factory=list)
    relationships: list[RelationshipCandidate] = Field(default_factory=list)
    kpis: list[KPI] = Field(default_factory=list)
    statistics: dict[str, Any] = Field(default_factory=dict)
    charts: dict[str, Any] = Field(default_factory=dict)
    insights: Optional[InsightBundle] = None
    verification: Optional[VerificationResult] = None
    report_markdown: str = ""
    errors: list[str] = Field(default_factory=list)
    blocked_reason: str = ""


class PipelineState(TypedDict, total=False):
    execution_id: str
    user_id: str
    dataset_ids: list[str]
    config: dict[str, Any]
    stages: dict[str, dict[str, Any]]
    profiles: list[dict[str, Any]]
    recommendations: list[dict[str, Any]]
    transformations: list[dict[str, Any]]
    quality: list[dict[str, Any]]
    schema_diffs: list[dict[str, Any]]
    relationships: list[dict[str, Any]]
    kpis: list[dict[str, Any]]
    statistics: dict[str, Any]
    charts: dict[str, Any]
    insights: dict[str, Any]
    verification: dict[str, Any]
    report_markdown: str
    errors: list[str]
    blocked: bool
    blocked_reason: str
    validation_failed: bool
    retry_count: int
    current_stage: str
    skip_relationships: bool
    skip_ai: bool
    halt: bool
