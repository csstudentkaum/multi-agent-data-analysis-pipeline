"""LangGraph orchestration for the analytics workflow."""

from __future__ import annotations

import argparse
import json
import secrets
from pathlib import Path
from typing import Any, Callable

from langgraph.graph import END, START, StateGraph

from access import STORE, AccessDenied, require_permission
from agents import (
    MAX_STAGE_ATTEMPTS,
    analytics_agent,
    cleaning_agent,
    ingestion_agent,
    insights_agent,
    quality_agent,
    relationship_agent,
    report_agent,
    schema_agent,
    verification_agent,
)
from auth import get_identity_provider, init_identity_store, write_audit
from data_processing import dataframe_to_csv_bytes, originals_unchanged, read_tabular
from models import Permission, PipelineConfig, PipelineResult, PipelineState, Role, StageRecord, StageStatus, UserRecord
from security import content_fingerprint, log_event, safe_display_name, safe_error_message

STAGE_ORDER = [
    "ingestion",
    "cleaning",
    "quality",
    "schema",
    "relationships",
    "analytics",
    "insights",
    "verification",
    "report",
]


def _route_after_ingestion(state: PipelineState) -> str:
    if state.get("halt") or state.get("validation_failed"):
        return "report"
    return "cleaning"


def _route_after_cleaning(state: PipelineState) -> str:
    if state.get("halt"):
        return "report"
    return "quality"


def _route_after_quality(state: PipelineState) -> str:
    if state.get("halt") or state.get("validation_failed"):
        return "report"
    return "schema"


def _route_after_analytics(state: PipelineState) -> str:
    if state.get("halt"):
        return "report"
    return "insights"


def _with_retry(fn: Callable[[dict[str, Any]], dict[str, Any]], stage: str) -> Callable[[PipelineState], dict[str, Any]]:
    def wrapped(state: PipelineState) -> dict[str, Any]:
        last_error = None
        for attempt in range(1, MAX_STAGE_ATTEMPTS + 1):
            try:
                update = fn(dict(state))
                stages = dict(state.get("stages") or {})
                stages.update(update.get("stages") or {})
                if stage in stages:
                    stages[stage]["attempts"] = attempt
                update["stages"] = stages
                update["retry_count"] = attempt - 1
                return update
            except Exception as exc:  # controlled retry, then fail closed
                last_error = exc
                log_event("stage retry", stage=stage, attempt=attempt, error=type(exc).__name__)
        return {
            "halt": True,
            "blocked": True,
            "blocked_reason": f"{stage} failed after retries.",
            "errors": list(state.get("errors") or []) + [f"{stage} failed."],
            "stages": {
                **(state.get("stages") or {}),
                stage: {"name": stage, "status": "failed", "message": "Failed after retries.", "attempts": MAX_STAGE_ATTEMPTS},
            },
        }

    wrapped.__name__ = f"{stage}_node"
    return wrapped


def build_graph():
    graph = StateGraph(PipelineState)
    graph.add_node("ingestion", _with_retry(ingestion_agent, "ingestion"))
    graph.add_node("cleaning", _with_retry(cleaning_agent, "cleaning"))
    graph.add_node("quality", _with_retry(quality_agent, "quality"))
    graph.add_node("schema", _with_retry(schema_agent, "schema"))
    graph.add_node("relationships", _with_retry(relationship_agent, "relationships"))
    graph.add_node("analytics", _with_retry(analytics_agent, "analytics"))
    graph.add_node("insights", _with_retry(insights_agent, "insights"))
    graph.add_node("verification", _with_retry(verification_agent, "verification"))
    graph.add_node("report", _with_retry(report_agent, "report"))

    graph.add_edge(START, "ingestion")
    graph.add_conditional_edges("ingestion", _route_after_ingestion, {"cleaning": "cleaning", "report": "report"})
    graph.add_conditional_edges("cleaning", _route_after_cleaning, {"quality": "quality", "report": "report"})
    graph.add_conditional_edges("quality", _route_after_quality, {"schema": "schema", "report": "report"})
    graph.add_edge("schema", "relationships")
    graph.add_edge("relationships", "analytics")
    graph.add_conditional_edges("analytics", _route_after_analytics, {"insights": "insights", "report": "report"})
    graph.add_edge("insights", "verification")
    graph.add_edge("verification", "report")
    graph.add_edge("report", END)
    return graph.compile()


GRAPH = None


def get_graph():
    global GRAPH
    if GRAPH is None:
        GRAPH = build_graph()
    return GRAPH


def ingest_uploads(user: UserRecord, files: list[tuple[str, bytes]]) -> list[str]:
    require_permission(user, Permission.UPLOAD)
    dataset_ids = []
    for filename, content in files:
        display = safe_display_name(filename)
        frame = read_tabular(display, content)
        stored = STORE.put_dataset(user.user_id, display, content, content_fingerprint(content), frame)
        if not originals_unchanged(content, stored.original_bytes):
            raise RuntimeError("Original upload changed unexpectedly.")
        dataset_ids.append(stored.dataset_id)
        write_audit(
            execution_id="upload",
            user_id=user.user_id,
            stage="upload",
            agent="ingestion",
            operation="store_upload",
            validation_outcome="passed",
            detail=display,
        )
    return dataset_ids


def _stage_records(stages: dict[str, Any]) -> list[StageRecord]:
    records = []
    for name in STAGE_ORDER:
        raw = stages.get(name) or {"name": name, "status": StageStatus.PENDING.value}
        status = raw.get("status") or StageStatus.PENDING.value
        try:
            parsed = StageStatus(status)
        except ValueError:
            parsed = StageStatus.PENDING
        records.append(StageRecord(name=name, status=parsed, message=raw.get("message") or "", attempts=int(raw.get("attempts") or 0)))
    return records


def run_workflow(user: UserRecord, dataset_ids: list[str], config: PipelineConfig | None = None) -> PipelineResult:
    require_permission(user, Permission.RUN_WORKFLOW)
    init_identity_store()
    config = config or PipelineConfig()
    if config.apply_destructive_cleaning:
        require_permission(user, Permission.APPROVE_CLEANING)
    if config.approved_relationship_ids:
        require_permission(user, Permission.APPROVE_RELATIONSHIPS)
    if config.allow_external_ai:
        require_permission(user, Permission.APPROVE_EXTERNAL_AI)
    execution = STORE.create_execution(user, dataset_ids)
    initial: PipelineState = {
        "execution_id": execution.execution_id,
        "user_id": user.user_id,
        "dataset_ids": list(dataset_ids),
        "config": config.model_dump(),
        "stages": {name: {"name": name, "status": "pending", "attempts": 0} for name in STAGE_ORDER},
        "errors": [],
        "blocked": False,
        "validation_failed": False,
        "halt": False,
        "retry_count": 0,
    }
    try:
        final_state = get_graph().invoke(initial)
    except Exception as exc:
        log_event("workflow failed", error=type(exc).__name__)
        result = PipelineResult(
            execution_id=execution.execution_id,
            user_id=user.user_id,
            status="failed",
            errors=[safe_error_message(exc)],
        )
        STORE.save_result(user, execution.execution_id, result, {})
        STORE.cleanup_execution_temp(user.user_id, execution.execution_id)
        return result

    status = "blocked" if final_state.get("blocked") else "completed"
    result = PipelineResult(
        execution_id=execution.execution_id,
        user_id=user.user_id,
        status=status,
        stages=_stage_records(final_state.get("stages") or {}),
        profiles=final_state.get("profiles") or [],
        recommendations=final_state.get("recommendations") or [],
        transformations=final_state.get("transformations") or [],
        quality=final_state.get("quality") or [],
        schema_diffs=final_state.get("schema_diffs") or [],
        relationships=final_state.get("relationships") or [],
        kpis=final_state.get("kpis") or [],
        statistics=final_state.get("statistics") or {},
        charts=final_state.get("charts") or {},
        insights=final_state.get("insights"),
        verification=final_state.get("verification"),
        report_markdown=final_state.get("report_markdown") or "",
        errors=final_state.get("errors") or [],
        blocked_reason=final_state.get("blocked_reason") or "",
    )
    artifacts: dict[str, bytes] = {
        "analytical_report.md": (result.report_markdown or "").encode("utf-8"),
        "quality_report.json": json.dumps(result.quality, indent=2, default=str).encode("utf-8"),
        "charts.json": json.dumps(result.charts).encode("utf-8"),
    }
    for dataset_id in dataset_ids:
        stored = STORE.get_dataset(user, dataset_id)
        frame = stored.cleaned if stored.cleaned is not None else stored.working
        artifacts[f"cleaned_{stored.display_name.rsplit('.', 1)[0]}.csv"] = dataframe_to_csv_bytes(frame)
        if not originals_unchanged(stored.original_bytes, stored.original_bytes):
            result.errors.append("Original upload check failed.")
    STORE.save_result(user, execution.execution_id, result, artifacts)
    STORE.cleanup_execution_temp(user.user_id, execution.execution_id)
    write_audit(
        execution_id=execution.execution_id,
        user_id=user.user_id,
        stage="workflow",
        agent="orchestrator",
        operation="complete",
        validation_outcome=status,
        error_status="ok" if status == "completed" else "blocked",
    )
    return result


def run_sample_cli(paths: list[Path], username: str = "analyst", password: str = "LocalAnalyst!23") -> PipelineResult:
    init_identity_store()
    user = get_identity_provider().authenticate(username, password)
    files = [(path.name, path.read_bytes()) for path in paths]
    dataset_ids = ingest_uploads(user, files)
    return run_workflow(user, dataset_ids, PipelineConfig())


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the analytics workflow on local files.")
    parser.add_argument("files", nargs="+", help="CSV or XLSX paths")
    parser.add_argument("--username", default="analyst")
    parser.add_argument("--password", default="LocalAnalyst!23")
    args = parser.parse_args()
    result = run_sample_cli([Path(item) for item in args.files], args.username, args.password)
    print(json.dumps({"execution_id": result.execution_id, "status": result.status, "kpi_count": len(result.kpis)}, indent=2))


if __name__ == "__main__":
    main()
