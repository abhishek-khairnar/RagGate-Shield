"""Tests for deterministic v0.2 benchmark runner, schema contract, and regression metrics."""

from __future__ import annotations

import json
from pathlib import Path

from raggate_shield.benchmark import run_benchmark


def test_benchmark_runs_all_scenarios_and_writes_artifacts(tmp_path: Path) -> None:
    report = run_benchmark(output_dir=tmp_path)
    assert report.schema_version == "0.3.0"
    assert report.overall_passed is True
    assert report.audit_chain_valid is True
    assert report.adapter_contract_passed is True
    assert report.rate_limit_checks["passed"] is True
    assert len(report.scenarios) == 6
    assert report.cold_start_ms >= 0
    assert report.warm_latency.count > 0
    assert report.warm_latency.p50_ms >= 0
    assert report.warm_latency.p95_ms >= report.warm_latency.p50_ms
    assert report.warm_latency.p99_ms >= report.warm_latency.p95_ms
    assert report.overall_latency.p99_ms >= report.overall_latency.p95_ms

    json_file = tmp_path / "benchmark_report.json"
    md_file = tmp_path / "benchmark_summary.md"
    events_jsonl = tmp_path / "benchmark_events.jsonl"
    assert json_file.is_file()
    assert md_file.is_file()
    assert events_jsonl.is_file()

    payload = json.loads(json_file.read_text(encoding="utf-8"))
    for key in (
        "schema_version",
        "cold_start_ms",
        "warm_latency",
        "overall_latency",
        "audit_chain_valid",
        "rate_limit_checks",
        "adapter_contract_passed",
        "headline_metrics",
        "scenarios",
        "index_diff",
    ):
        assert key in payload

    hm = payload["headline_metrics"]
    assert hm["index_drift_post_repair"] == 0
    assert hm["true_positive_rate"] == 1.0
    assert hm["false_positive_rate"] == 0.0
    assert hm["concurrency_budget_passed"] is True
    assert hm["audit_chain_valid"] is True
    assert hm["adapter_contract_passed"] is True
    assert hm["rate_limit_checks_passed"] is True
    assert "p99" in md_file.read_text(encoding="utf-8")
    assert "Cold Start" in md_file.read_text(encoding="utf-8")
    assert "hash chain valid" in md_file.read_text(encoding="utf-8")
