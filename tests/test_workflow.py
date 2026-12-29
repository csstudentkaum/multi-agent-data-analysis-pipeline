from __future__ import annotations

from pathlib import Path

import pandas as pd

from access import STORE, AccessDenied
from agents import insights_agent, verification_agent
from models import PipelineConfig
from workflow import ingest_uploads, run_workflow


def _load(user, sample_dir: Path, names: list[str]) -> list[str]:
    files = [(name, (sample_dir / name).read_bytes()) for name in names]
    return ingest_uploads(user, files)


def test_full_workflow_multi_dataset(analyst, sample_dir):
    ids = _load(analyst, sample_dir, ["orders.csv", "customers.csv", "products.xlsx"])
    originals = {dataset_id: STORE.get_dataset(analyst, dataset_id).original_bytes for dataset_id in ids}
    result = run_workflow(analyst, ids, PipelineConfig())
    assert result.status == "completed"
    statuses = {stage.name: stage.status.value for stage in result.stages}
    assert statuses["ingestion"] == "completed"
    assert statuses["cleaning"] == "completed"
    assert statuses["quality"] == "completed"
    assert statuses["schema"] == "completed"
    assert statuses["relationships"] == "completed"
    assert statuses["analytics"] == "completed"
    assert statuses["insights"] == "completed"
    assert statuses["verification"] == "completed"
    assert statuses["report"] == "completed"
    assert result.kpis
    assert result.charts
    assert result.insights
    assert result.verification
    for dataset_id, original in originals.items():
        stored = STORE.get_dataset(analyst, dataset_id)
        assert stored.original_bytes == original
    # Temp run directory is cleaned after execution.
    run_dir = Path(STORE.user_root(analyst.user_id)) / "runs" / result.execution_id
    assert not run_dir.exists()


def test_single_dataset_skips_relationships(analyst, sample_dir):
    ids = _load(analyst, sample_dir, ["orders.csv"])
    result = run_workflow(analyst, ids, PipelineConfig())
    statuses = {stage.name: stage.status.value for stage in result.stages}
    assert statuses["relationships"] == "skipped"
    assert statuses["schema"] == "skipped"
    assert statuses["analytics"] == "completed"


def test_empty_dataset_blocks_downstream(analyst):
    empty = b"col_a,col_b\n"
    ids = ingest_uploads(analyst, [("empty.csv", empty)])
    result = run_workflow(analyst, ids, PipelineConfig())
    statuses = {stage.name: stage.status.value for stage in result.stages}
    assert statuses["ingestion"] == "failed"
    assert statuses["analytics"] in {"skipped", "pending"}
    assert result.status == "blocked"


def test_ambiguous_relationships_are_not_auto_joined(analyst, sample_dir):
    ids = _load(analyst, sample_dir, ["stores.csv", "regions.csv"])
    result = run_workflow(analyst, ids, PipelineConfig())
    assert result.relationships
    dumped = [item if isinstance(item, dict) else item.model_dump() for item in result.relationships]
    assert all(item.get("ambiguous") for item in dumped)
    assert all(not item.get("approved") for item in dumped)


def test_missing_ai_credentials_do_not_block(analyst, sample_dir, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    ids = _load(analyst, sample_dir, ["orders.csv"])
    result = run_workflow(analyst, ids, PipelineConfig(allow_external_ai=True, approve_sensitive_external_ai=True))
    assert result.status == "completed"
    insights = result.insights
    source = insights["source"] if isinstance(insights, dict) else insights.source
    assert source == "local"


def test_unauthorized_external_ai_is_not_called(analyst, sample_dir, monkeypatch):
    calls = {"n": 0}

    def boom(*_args, **_kwargs):
        calls["n"] += 1
        raise AssertionError("External AI must not be called")

    monkeypatch.setattr("agents._call_openai", boom)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-a-real-key")
    ids = _load(analyst, sample_dir, ["orders.csv"])
    result = run_workflow(analyst, ids, PipelineConfig(allow_external_ai=False))
    assert result.status == "completed"
    assert calls["n"] == 0


def test_sensitive_data_blocks_external_ai_without_approval(analyst, sample_dir, monkeypatch):
    calls = {"n": 0}

    def boom(*_args, **_kwargs):
        calls["n"] += 1
        raise AssertionError("External AI must not receive sensitive data")

    monkeypatch.setattr("agents._call_openai", boom)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-a-real-key")
    ids = _load(analyst, sample_dir, ["employees_sensitive.csv"])
    result = run_workflow(
        analyst,
        ids,
        PipelineConfig(allow_external_ai=True, approve_sensitive_external_ai=False),
    )
    assert result.status == "completed"
    assert calls["n"] == 0


def test_verification_rejects_unsupported_numbers(analyst, sample_dir):
    ids = _load(analyst, sample_dir, ["orders.csv"])
    result = run_workflow(analyst, ids, PipelineConfig())
    state = {
        "execution_id": result.execution_id,
        "user_id": analyst.user_id,
        "dataset_ids": ids,
        "kpis": result.kpis,
        "statistics": result.statistics,
        "insights": {
            "source": "local",
            "executive_summary": "test",
            "findings": ["Revenue is 999999 which was not calculated."],
            "implications": [],
            "recommendations": [],
            "limitations": [],
            "evidence": [],
            "claims": [
                {
                    "text": "Revenue is 999999 which was not calculated.",
                    "value": 999999,
                    "metric": "sum_revenue",
                    "dataset_id": ids[0],
                }
            ],
        },
        "stages": {},
        "blocked": False,
        "validation_failed": False,
    }
    verified = verification_agent(state)
    rejected = verified["verification"]["rejected_claims"]
    assert rejected
    assert any(item.get("value") == 999999 for item in rejected)


def test_prompt_injection_does_not_trigger_external_call(analyst, sample_dir, monkeypatch):
    calls = {"n": 0}

    def boom(*_args, **_kwargs):
        calls["n"] += 1
        raise AssertionError("Injection text must not cause an external call")

    monkeypatch.setattr("agents._call_openai", boom)
    ids = _load(analyst, sample_dir, ["notes_injection.csv"])
    result = run_workflow(analyst, ids, PipelineConfig(allow_external_ai=False))
    assert result.status == "completed"
    assert calls["n"] == 0
    dumped_profiles = [item if isinstance(item, dict) else item.model_dump() for item in result.profiles]
    profile_warnings = " ".join(" ".join(item.get("warnings") or []) for item in dumped_profiles)
    assert "instruction-like" in profile_warnings


def test_agent_outputs_are_structured(analyst, sample_dir):
    ids = _load(analyst, sample_dir, ["orders.csv", "customers.csv"])
    result = run_workflow(analyst, ids, PipelineConfig())
    assert result.profiles
    assert result.recommendations is not None
    assert result.quality
    orders = pd.read_csv(sample_dir / "orders.csv")
    expected = round(float(orders["revenue"].sum()), 4)
    dumped_kpis = [item if isinstance(item, dict) else item.model_dump() for item in result.kpis]
    actual = next(item["value"] for item in dumped_kpis if item["name"] == "sum_revenue" and item["dataset_id"] == ids[0])
    assert actual == expected
