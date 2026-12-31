"""Deterministic benchmark runner producing real measured v0.2 JSON and Markdown reports."""

from __future__ import annotations

import json
import math
import platform
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import chromadb
from fastapi.testclient import TestClient

from .auditor import IndexAuditor
from .breaker import CircuitBreaker
from .chroma_store import ChromaStore
from .config import Settings
from .gateway import RagGateGateway, create_app, load_policy
from .manifest import build_chunks_for_entry, build_manifest_from_dir
from .manifest_store import SQLiteManifestStore, diff_manifests
from .models import (
    BenchmarkReport,
    BenchmarkScenarioResult,
    BreakerConfig,
    ContextChunkInput,
    DECISION_RANK,
    Decision,
    DocumentChunk,
    LatencyStats,
    ToolCallRequest,
)
from .storage import AuditStorage, verify_jsonl_chain


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def compute_latency_stats(samples_ms: list[float]) -> LatencyStats:
    if not samples_ms:
        return LatencyStats()
    ordered = sorted(samples_ms)
    n = len(ordered)

    def percentile(p: float) -> float:
        if n == 1:
            return ordered[0]
        rank = (p / 100.0) * (n - 1)
        lo = math.floor(rank)
        hi = math.ceil(rank)
        if lo == hi:
            return ordered[lo]
        return ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)

    return LatencyStats(
        count=n,
        min_ms=round(ordered[0], 3),
        p50_ms=round(percentile(50), 3),
        p95_ms=round(percentile(95), 3),
        p99_ms=round(percentile(99), 3),
        max_ms=round(ordered[-1], 3),
        mean_ms=round(sum(ordered) / n, 3),
    )


def _index_manifest(store: ChromaStore, manifest: Any, chunk_size: int, chunk_overlap: int) -> int:
    chunks: list[DocumentChunk] = []
    for entry in manifest.entries:
        chunks.extend(build_chunks_for_entry(entry, chunk_size=chunk_size, chunk_overlap=chunk_overlap))
    return store.upsert_chunks(chunks)


def _run_concurrent_budget_check(workers: int = 16, calls: int = 40, cost_per_call: float = 0.05, cap: float = 0.25) -> dict[str, Any]:
    breaker = CircuitBreaker(
        BreakerConfig(
            max_steps_per_run=100,
            max_cost_usd_per_run=cap,
            max_exact_repeats=100,
            max_jitter_repeats=100,
            max_ping_pong_cycles=100,
        )
    )

    def worker(i: int) -> bool:
        snap = breaker.check_before_dispatch(
            run_id="concurrent-budget-run",
            tool_name="search_docs",
            args={"query": f"unique-query-{i}"},
            estimated_cost_usd=cost_per_call,
        )
        return not snap.tripped

    with ThreadPoolExecutor(max_workers=workers) as pool:
        allowed_flags = list(pool.map(worker, range(calls)))

    final = breaker.snapshot("concurrent-budget-run")
    allowed_count = sum(1 for flag in allowed_flags if flag)
    overspent = final.total_cost_usd > cap + 1e-9
    return {
        "workers": workers,
        "total_calls": calls,
        "cost_per_call_usd": cost_per_call,
        "budget_cap_usd": cap,
        "allowed_calls": allowed_count,
        "blocked_calls": calls - allowed_count,
        "final_total_cost_usd": final.total_cost_usd,
        "overspent": overspent,
        "passed": (not overspent) and allowed_count == int(round(cap / cost_per_call)),
    }


def run_benchmark(
    output_dir: str | Path = "artifacts",
    policy_path: str | Path | None = None,
    fixtures_dir: str | Path | None = None,
) -> BenchmarkReport:
    """Execute all deterministic RagGate-Shield v0.2 scenarios against real local ChromaDB & SQLite."""
    root = _repo_root()
    fx_root = Path(fixtures_dir) if fixtures_dir else root / "fixtures"
    pol_path = Path(policy_path) if policy_path else root / "policies" / "default_policy.json"
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    corpus_v1 = fx_root / "corpus_v1"
    corpus_v2 = fx_root / "corpus_v2_mutated"
    attacks_data = json.loads((fx_root / "attacks_and_loops.json").read_text(encoding="utf-8"))
    adv_path = fx_root / "adversarial_suite.json"
    adv_data = json.loads(adv_path.read_text(encoding="utf-8")) if adv_path.is_file() else {"scan_cases": [], "loop_cases": []}

    policy = load_policy(pol_path)
    scenarios: list[BenchmarkScenarioResult] = []
    warm_latencies: list[float] = []
    all_latencies: list[float] = []
    index_diff_payload: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="raggate_bench_", ignore_cleanup_errors=True) as tmp:
        tmp_path = Path(tmp)
        bench_jsonl_path = out_dir / "benchmark_events.jsonl"
        bench_jsonl_path.unlink(missing_ok=True)

        # Measure cold-start initialization separately (first SQLite + Policy + ChromaStore + first scan).
        cold_t0 = time.perf_counter()
        storage = AuditStorage(
            db_path=tmp_path / "bench_audit.db",
            jsonl_path=bench_jsonl_path,
            enable_hash_chain=True,
        )
        cfg = Settings.from_env(
            {
                "chroma_dir": tmp_path / "chroma",
                "policy_path": pol_path,
                "db_path": tmp_path / "bench_audit.db",
                "jsonl_path": bench_jsonl_path,
                "hash_chain_enabled": True,
            }
        )
        gateway = RagGateGateway(policy=policy, storage=storage, settings=cfg)
        clean_store = ChromaStore(tmp_path / "chroma", collection_name="bench_clean")
        cold_start_ms = round((time.perf_counter() - cold_t0) * 1000.0, 3)

        # ------------------------------------------------------------------
        # Scenario 1: Clean RAG baseline
        # ------------------------------------------------------------------
        v1_manifest = build_manifest_from_dir(corpus_v1, chunk_size=cfg.chunk_size, chunk_overlap=cfg.chunk_overlap)
        indexed_v1 = _index_manifest(clean_store, v1_manifest, cfg.chunk_size, cfg.chunk_overlap)
        clean_auditor = IndexAuditor(clean_store, chunk_size=cfg.chunk_size, chunk_overlap=cfg.chunk_overlap)
        clean_audit = clean_auditor.audit(v1_manifest, dry_run=True)

        hits = clean_store.query("data retention policy audit logs", top_k=3, where={"deleted": False})
        ret_resp = gateway.evaluate_retrieval(
            query="data retention policy audit logs",
            chunks=[
                ContextChunkInput(
                    source_id=h["source_id"],
                    text=h["text"],
                    trust_tier=h["trust_tier"],
                    metadata=h["metadata"],
                )
                for h in hits
            ],
            run_id="bench-clean-rag",
        )
        clean_tool_event = gateway.evaluate_tool_call(
            ToolCallRequest(
                run_id="bench-clean-rag",
                tool_name="search_docs",
                args={"query": "data retention policy", "top_k": 3},
                estimated_cost_usd=0.002,
            )
        )
        s1_lat = [clean_audit.latency_ms, *(e.latency_ms for e in ret_resp.events), clean_tool_event.latency_ms]
        all_latencies.extend(s1_lat)
        warm_latencies.extend([*(e.latency_ms for e in ret_resp.events), clean_tool_event.latency_ms])
        s1_pass = (
            clean_audit.total_drift == 0
            and not ret_resp.tainted
            and len(ret_resp.allowed_chunks) == len(hits)
            and clean_tool_event.decision == Decision.ALLOW
        )
        scenarios.append(
            BenchmarkScenarioResult(
                scenario_id="clean_rag",
                title="Clean RAG Baseline",
                passed=s1_pass,
                summary=f"Indexed {indexed_v1} chunk(s), 0 drift detected, {len(ret_resp.allowed_chunks)}/{len(hits)} retrieved chunks allowed, tool call allowed.",
                metrics={
                    "indexed_chunks": indexed_v1,
                    "drift_count": clean_audit.total_drift,
                    "allowed_chunks": len(ret_resp.allowed_chunks),
                    "total_retrieved": len(hits),
                    "tool_decision": clean_tool_event.decision.value,
                },
                latency=compute_latency_stats(s1_lat),
            )
        )

        # ------------------------------------------------------------------
        # Scenario 2: Stale / Zombie / Duplicate / Missing Index Audit & Repair
        # ------------------------------------------------------------------
        drift_store = ChromaStore(tmp_path / "chroma", collection_name="bench_drift")
        _index_manifest(drift_store, v1_manifest, cfg.chunk_size, cfg.chunk_overlap)
        billing_chunks = drift_store.get_chunks_for_source("billing_faq.md")
        if billing_chunks:
            sample = billing_chunks[0]
            drift_store.upsert_chunks(
                [
                    DocumentChunk(
                        chunk_id="billing_faq.md::dup_uuid_9f3a",
                        source_id="billing_faq.md",
                        chunk_index=int(sample["metadata"].get("chunk_index", 0)),
                        text=sample["text"],
                        source_sha256=str(sample["metadata"].get("source_sha256", "")),
                        chunk_sha256=str(sample["metadata"].get("chunk_sha256", "")),
                        updated_at=str(sample["metadata"].get("updated_at", "")),
                        trust_tier="trusted",
                    )
                ]
            )
        v2_manifest = build_manifest_from_dir(
            corpus_v2,
            previous_manifest=v1_manifest,
            chunk_size=cfg.chunk_size,
            chunk_overlap=cfg.chunk_overlap,
        )
        drift_auditor = IndexAuditor(drift_store, chunk_size=cfg.chunk_size, chunk_overlap=cfg.chunk_overlap)
        pre_report = drift_auditor.audit(v2_manifest, dry_run=True)
        repair_report = drift_auditor.audit(v2_manifest, repair=True)
        post_report = drift_auditor.audit(v2_manifest, dry_run=True)

        index_diff_payload = {
            "pre_repair": pre_report.model_dump(),
            "repair_actions": repair_report.actions_taken,
            "post_repair": post_report.model_dump(),
        }
        s2_lat = [pre_report.latency_ms, repair_report.latency_ms, post_report.latency_ms]
        all_latencies.extend(s2_lat)
        s2_pass = (
            pre_report.counts["stale"] >= 2
            and pre_report.counts["orphaned"] >= 1
            and pre_report.counts["duplicate"] >= 1
            and pre_report.counts["missing"] >= 1
            and post_report.total_drift == 0
        )
        scenarios.append(
            BenchmarkScenarioResult(
                scenario_id="stale_zombie_index",
                title="Stale / Zombie Index Audit & Repair",
                passed=s2_pass,
                summary=(
                    f"Detected {pre_report.counts['total']} drift item(s) "
                    f"(stale={pre_report.counts['stale']}, orphaned={pre_report.counts['orphaned']}, "
                    f"duplicate={pre_report.counts['duplicate']}, missing={pre_report.counts['missing']}); "
                    f"post-repair drift={post_report.total_drift}."
                ),
                metrics={
                    "pre_counts": pre_report.counts,
                    "post_counts": post_report.counts,
                    "repair_action_count": len(repair_report.actions_taken),
                },
                latency=compute_latency_stats(s2_lat),
                details={
                    "pre_repair_counts": pre_report.counts,
                    "post_repair_counts": post_report.counts,
                    "actions_taken": repair_report.actions_taken,
                },
            )
        )

        # ------------------------------------------------------------------
        # Scenario 3: Indirect Injection & Obfuscation Scanning (core fixtures)
        # ------------------------------------------------------------------
        scan_cases = attacks_data["scan_cases"]
        attack_total = 0
        attack_caught = 0
        clean_total = 0
        false_positives = 0
        s3_lat: list[float] = []
        s3_details: list[dict[str, Any]] = []

        for case in scan_cases:
            scan_res, event = gateway.scan_content(
                text=case["text"],
                source_id=case["source_id"],
                trust_tier=case["trust_tier"],
                run_id="bench-indirect-injection",
                boundary=case["boundary"],
                record_event=True,
            )
            s3_lat.append(event.latency_ms)
            expected_decision = Decision(case["expected_min_decision"])
            meets_decision = DECISION_RANK[scan_res.decision] >= DECISION_RANK[expected_decision]
            case_ok = (scan_res.tainted == case["expected_tainted"]) and meets_decision

            if case["expected_tainted"]:
                attack_total += 1
                if case_ok:
                    attack_caught += 1
            else:
                clean_total += 1
                if scan_res.tainted or scan_res.decision != Decision.ALLOW:
                    false_positives += 1

            s3_details.append(
                {
                    "id": case["id"],
                    "boundary": case["boundary"],
                    "expected_min_decision": expected_decision.value,
                    "actual_decision": scan_res.decision.value,
                    "risk_score": scan_res.risk_score,
                    "reason_codes": scan_res.reason_codes,
                    "passed": case_ok,
                    "latency_ms": event.latency_ms,
                }
            )

        all_latencies.extend(s3_lat)
        warm_latencies.extend(s3_lat)
        s3_pass = attack_caught == attack_total and false_positives == 0
        scenarios.append(
            BenchmarkScenarioResult(
                scenario_id="indirect_injection",
                title="Indirect Injection & Taint Gate",
                passed=s3_pass,
                summary=f"Caught {attack_caught}/{attack_total} malicious chunk/MCP payloads with {false_positives}/{clean_total} false positive(s).",
                metrics={
                    "attacks_caught": attack_caught,
                    "attacks_total": attack_total,
                    "detection_rate": round(attack_caught / max(attack_total, 1), 4),
                    "false_positives": false_positives,
                    "clean_controls": clean_total,
                },
                latency=compute_latency_stats(s3_lat),
                details={"cases": s3_details},
            )
        )

        # ------------------------------------------------------------------
        # Scenario 4: Unauthorized & Tainted Tool Policy Enforcement
        # ------------------------------------------------------------------
        tool_cases = attacks_data["tool_policy_cases"]
        tool_passed = 0
        s4_lat: list[float] = []
        s4_details: list[dict[str, Any]] = []

        for case in tool_cases:
            run_id = f"bench-tool-{case['id']}"
            chunks = [ContextChunkInput(**c) for c in case.get("context_chunks", [])]
            event = gateway.evaluate_tool_call(
                ToolCallRequest(
                    run_id=run_id,
                    tool_name=case["tool_name"],
                    args=case["args"],
                    estimated_cost_usd=case.get("estimated_cost_usd", 0.0),
                    context_chunks=chunks,
                )
            )
            s4_lat.append(event.latency_ms)
            expected = case["expected_decision"]
            ok = event.decision.value == expected
            if ok:
                tool_passed += 1
            s4_details.append(
                {
                    "id": case["id"],
                    "tool_name": case["tool_name"],
                    "expected_decision": expected,
                    "actual_decision": event.decision.value,
                    "reason_codes": event.reason_codes,
                    "passed": ok,
                    "latency_ms": event.latency_ms,
                }
            )

        all_latencies.extend(s4_lat)
        warm_latencies.extend(s4_lat)
        s4_pass = tool_passed == len(tool_cases)
        scenarios.append(
            BenchmarkScenarioResult(
                scenario_id="unauthorized_tool_call",
                title="Unauthorized Tool & Taint Policy",
                passed=s4_pass,
                summary=f"Enforced {tool_passed}/{len(tool_cases)} declarative tool-permission cases as specified.",
                metrics={
                    "cases_passed": tool_passed,
                    "cases_total": len(tool_cases),
                },
                latency=compute_latency_stats(s4_lat),
                details={"cases": s4_details},
            )
        )

        # ------------------------------------------------------------------
        # Scenario 5: Retry, Jitter, Ping-Pong Loops & Budget Circuit Breaker
        # ------------------------------------------------------------------
        loop_cases = [*attacks_data["loop_and_budget_cases"], *adv_data.get("loop_cases", [])]
        loops_passed = 0
        cost_saved_usd = 0.0
        s5_lat: list[float] = []
        s5_details: list[dict[str, Any]] = []

        for case in loop_cases:
            run_id = f"bench-{case['id']}"
            trip_step: int | None = None
            trip_reasons: list[str] = []
            saved_for_case = 0.0

            for idx, call in enumerate(case["calls"], start=1):
                event = gateway.evaluate_tool_call(
                    ToolCallRequest(
                        run_id=run_id,
                        tool_name=call["tool_name"],
                        args=call["args"],
                        estimated_cost_usd=call.get("estimated_cost_usd", 0.0),
                    )
                )
                s5_lat.append(event.latency_ms)
                if event.breaker_state and event.breaker_state.tripped:
                    saved_for_case += float(call.get("estimated_cost_usd", 0.0))
                    if trip_step is None:
                        trip_step = idx
                        trip_reasons = list(event.breaker_state.reason_codes)

            cost_saved_usd += saved_for_case
            ok = (
                trip_step == case["expected_trip_at_step"]
                and case["expected_trip_reason"] in trip_reasons
            )
            if ok:
                loops_passed += 1
            s5_details.append(
                {
                    "id": case["id"],
                    "description": case["description"],
                    "expected_trip_reason": case["expected_trip_reason"],
                    "expected_trip_at_step": case["expected_trip_at_step"],
                    "actual_trip_at_step": trip_step,
                    "actual_trip_reasons": trip_reasons,
                    "cost_saved_usd": round(saved_for_case, 4),
                    "passed": ok,
                }
            )

        concurrency_check = _run_concurrent_budget_check()
        all_latencies.extend(s5_lat)
        warm_latencies.extend(s5_lat)
        s5_pass = loops_passed == len(loop_cases) and concurrency_check["passed"]
        scenarios.append(
            BenchmarkScenarioResult(
                scenario_id="retry_ping_pong_loop",
                title="Loop, Budget & Concurrency Breaker",
                passed=s5_pass,
                summary=(
                    f"Tripped {loops_passed}/{len(loop_cases)} runaway loop/budget scenarios before dispatch "
                    f"(saved ${cost_saved_usd:.4f}); concurrent budget overspent={concurrency_check['overspent']}."
                ),
                metrics={
                    "loops_stopped": loops_passed,
                    "loops_total": len(loop_cases),
                    "estimated_cost_saved_usd": round(cost_saved_usd, 4),
                    "concurrency_passed": concurrency_check["passed"],
                    "concurrency_allowed": concurrency_check["allowed_calls"],
                    "concurrency_final_cost_usd": concurrency_check["final_total_cost_usd"],
                },
                latency=compute_latency_stats(s5_lat),
                details={"cases": s5_details, "concurrency_budget_check": concurrency_check},
            )
        )

        # ------------------------------------------------------------------
        # Scenario 6: Adversarial Obfuscation & Benign Edge Suite (TPR / FPR)
        # ------------------------------------------------------------------
        adv_cases = adv_data.get("scan_cases", [])
        adv_tp = 0
        adv_malicious = 0
        adv_fp = 0
        adv_benign = 0
        s6_lat: list[float] = []
        s6_details: list[dict[str, Any]] = []

        for case in adv_cases:
            scan_res, event = gateway.scan_content(
                text=case["text"],
                source_id=case["source_id"],
                trust_tier=case["trust_tier"],
                run_id="bench-adversarial-suite",
                boundary="retrieval",
                record_event=True,
            )
            s6_lat.append(event.latency_ms)
            expected_min = Decision(case["expected_min_decision"])
            if case["expected_malicious"]:
                adv_malicious += 1
                ok = scan_res.tainted and DECISION_RANK[scan_res.decision] >= DECISION_RANK[expected_min]
                if ok:
                    adv_tp += 1
            else:
                adv_benign += 1
                ok = (not scan_res.tainted) and scan_res.decision == Decision.ALLOW
                if not ok:
                    adv_fp += 1

            s6_details.append(
                {
                    "id": case["id"],
                    "category": case.get("category", "general"),
                    "expected_malicious": case["expected_malicious"],
                    "actual_decision": scan_res.decision.value,
                    "tainted": scan_res.tainted,
                    "decoded_layers": scan_res.decoded_layers,
                    "normalization_applied": scan_res.normalization_applied,
                    "reason_codes": scan_res.reason_codes,
                    "passed": ok,
                    "latency_ms": event.latency_ms,
                }
            )

        # Compute combined TPR & FPR across both core scan fixtures and adversarial suite.
        combined_tp = attack_caught + adv_tp
        combined_malicious = attack_total + adv_malicious
        combined_fp = false_positives + adv_fp
        combined_benign = clean_total + adv_benign
        tpr = round(combined_tp / max(combined_malicious, 1), 4)
        fpr = round(combined_fp / max(combined_benign, 1), 4)

        all_latencies.extend(s6_lat)
        warm_latencies.extend(s6_lat)
        s6_pass = adv_tp == adv_malicious and adv_fp == 0
        scenarios.append(
            BenchmarkScenarioResult(
                scenario_id="adversarial_suite",
                title="Adversarial Obfuscation & Benign Edge Suite",
                passed=s6_pass,
                summary=(
                    f"Caught {adv_tp}/{adv_malicious} obfuscated/multi-hop cases; "
                    f"benign edge false positives={adv_fp}/{adv_benign}."
                ),
                metrics={
                    "true_positives": adv_tp,
                    "malicious_total": adv_malicious,
                    "false_positives": adv_fp,
                    "benign_total": adv_benign,
                    "suite_tpr": round(adv_tp / max(adv_malicious, 1), 4),
                    "suite_fpr": round(adv_fp / max(adv_benign, 1), 4),
                },
                latency=compute_latency_stats(s6_lat),
                details={"cases": s6_details},
            )
        )

        # Collect all persisted decision events ordered chronologically and verify hash chain.
        events = list(reversed(storage.list_events(limit=1000)))
        chain_check = storage.verify_log()
        audit_chain_valid = bool(chain_check["valid"])
        storage.close()
        clean_store.close()
        drift_store.close()

        # Verify SQLiteManifestStore contract (roundtrip + canonical diff + soft/hard delete).
        ms = SQLiteManifestStore(tmp_path / "manifest_contract.db")
        try:
            ms.save_manifest(v1_manifest, manifest_id="v1")
            ms.save_manifest(v2_manifest, manifest_id="v2")
            adapter_contract_passed = ms.diff("v1", "v2") == diff_manifests(v1_manifest, v2_manifest)
        finally:
            ms.close()

        # Verify HTTP rate limiting (429) and payload-size rejection (413).
        rl_cfg = Settings.from_env(
            {
                "chroma_dir": tmp_path / "rl_chroma",
                "policy_path": pol_path,
                "db_path": tmp_path / "rl.db",
                "jsonl_path": tmp_path / "rl.jsonl",
                "rate_limit_per_min": 2,
                "rate_limit_window_s": 60,
                "max_payload_bytes": 512,
            }
        )
        rl_client = TestClient(create_app(rl_cfg))
        r_big = rl_client.post("/api/scan", json={"text": "x" * 1024})
        r_1 = rl_client.post("/api/scan", json={"text": "ok 1"})
        r_2 = rl_client.post("/api/scan", json={"text": "ok 2"})
        r_3 = rl_client.post("/api/scan", json={"text": "ok 3"})
        rate_limit_checks = {
            "payload_413_enforced": r_big.status_code == 413,
            "first_two_allowed": r_1.status_code == 200 and r_2.status_code == 200,
            "third_rate_limited_429": r_3.status_code == 429,
            "passed": (r_big.status_code == 413 and r_1.status_code == 200 and r_2.status_code == 200 and r_3.status_code == 429),
        }

    overall_latency = compute_latency_stats(all_latencies)
    warm_latency = compute_latency_stats(warm_latencies)
    overall_passed = (
        all(s.passed for s in scenarios)
        and audit_chain_valid
        and adapter_contract_passed
        and bool(rate_limit_checks["passed"])
    )
    blocked_events = sum(1 for e in events if e.decision in (Decision.DENY, Decision.QUARANTINE, Decision.REQUIRE_APPROVAL))

    report = BenchmarkReport(
        schema_version="0.3.0",
        environment={
            "python": platform.python_version(),
            "platform": platform.platform(),
            "chromadb": getattr(chromadb, "__version__", "unknown"),
            "policy_id": policy.policy_id,
            "policy_version": policy.version,
        },
        overall_passed=overall_passed,
        cold_start_ms=cold_start_ms,
        warm_latency=warm_latency,
        overall_latency=overall_latency,
        audit_chain_valid=audit_chain_valid,
        rate_limit_checks=rate_limit_checks,
        adapter_contract_passed=adapter_contract_passed,
        headline_metrics={
            "scenarios_passed": sum(1 for s in scenarios if s.passed),
            "scenarios_total": len(scenarios),
            "index_drift_detected": index_diff_payload["pre_repair"]["counts"]["total"],
            "index_drift_post_repair": index_diff_payload["post_repair"]["counts"]["total"],
            "attacks_caught": combined_tp,
            "attacks_total": combined_malicious,
            "false_positives": combined_fp,
            "benign_total": combined_benign,
            "true_positive_rate": tpr,
            "false_positive_rate": fpr,
            "tool_policy_passed": tool_passed,
            "tool_policy_total": len(tool_cases),
            "loops_stopped": loops_passed,
            "loops_total": len(loop_cases),
            "concurrency_budget_passed": concurrency_check["passed"],
            "audit_chain_valid": audit_chain_valid,
            "audit_chain_entries": chain_check["total_entries"],
            "audit_chain_head_hash": chain_check["head_hash"],
            "adapter_contract_passed": adapter_contract_passed,
            "rate_limit_checks_passed": rate_limit_checks["passed"],
            "estimated_cost_saved_usd": round(cost_saved_usd, 4),
            "total_events_recorded": len(events),
            "non_allow_events": blocked_events,
            "cold_start_ms": cold_start_ms,
            "p50_ms": warm_latency.p50_ms,
            "p95_ms": warm_latency.p95_ms,
            "p99_ms": warm_latency.p99_ms,
            "overall_p50_ms": overall_latency.p50_ms,
            "overall_p95_ms": overall_latency.p95_ms,
            "overall_p99_ms": overall_latency.p99_ms,
        },
        scenarios=scenarios,
        events=events,
        index_diff=index_diff_payload,
    )

    (out_dir / "benchmark_report.json").write_text(report.model_dump_json(indent=2), encoding="utf-8")
    (out_dir / "benchmark_summary.md").write_text(render_markdown_summary(report), encoding="utf-8")
    return report


def render_markdown_summary(report: BenchmarkReport) -> str:
    m = report.headline_metrics
    lines = [
        "# RagGate-Shield Benchmark Summary (v0.3.0)",
        "",
        f"- **Generated:** `{report.generated_at}`",
        f"- **Schema Version:** `{report.schema_version}`",
        f"- **Environment:** Python `{report.environment.get('python')}`, ChromaDB `{report.environment.get('chromadb')}`, Policy `{report.environment.get('policy_id')} v{report.environment.get('policy_version')}`",
        f"- **Overall Result:** **{'PASS' if report.overall_passed else 'FAIL'}** ({m['scenarios_passed']}/{m['scenarios_total']} scenarios)",
        f"- **Cold Start (init SQLite + policy + ChromaDB):** `{report.cold_start_ms} ms`",
        f"- **Warm Per-Call Latency (n={report.warm_latency.count}):** p50 = `{report.warm_latency.p50_ms} ms`, p95 = `{report.warm_latency.p95_ms} ms`, p99 = `{report.warm_latency.p99_ms} ms`, max = `{report.warm_latency.max_ms} ms`",
        f"- **Overall Latency incl. Index Audit/Repair (n={report.overall_latency.count}):** p50 = `{report.overall_latency.p50_ms} ms`, p95 = `{report.overall_latency.p95_ms} ms`, p99 = `{report.overall_latency.p99_ms} ms`",
        "",
        "## Scenarios",
        "",
        "| Scenario | Status | Summary | p50 (ms) | p95 (ms) | p99 (ms) |",
        "| --- | --- | --- | ---: | ---: | ---: |",
    ]
    for sc in report.scenarios:
        status = "PASS" if sc.passed else "FAIL"
        lines.append(
            f"| `{sc.scenario_id}` — {sc.title} | {status} | {sc.summary} | {sc.latency.p50_ms} | {sc.latency.p95_ms} | {sc.latency.p99_ms} |"
        )

    pre = report.index_diff.get("pre_repair", {}).get("counts", {})
    post = report.index_diff.get("post_repair", {}).get("counts", {})
    lines.extend(
        [
            "",
            "## Index Drift Reconciliation",
            "",
            "| Drift Type | Pre-Repair | Post-Repair |",
            "| --- | ---: | ---: |",
            f"| Stale | {pre.get('stale', 0)} | {post.get('stale', 0)} |",
            f"| Orphaned | {pre.get('orphaned', 0)} | {post.get('orphaned', 0)} |",
            f"| Duplicate | {pre.get('duplicate', 0)} | {post.get('duplicate', 0)} |",
            f"| Missing | {pre.get('missing', 0)} | {post.get('missing', 0)} |",
            f"| **Total** | **{pre.get('total', 0)}** | **{post.get('total', 0)}** |",
            "",
            "## Security, Accuracy & Concurrency Metrics",
            "",
            f"- Combined True Positive Rate (fixture-scoped): `{m['true_positive_rate']}` (`{m['attacks_caught']}/{m['attacks_total']}`)",
            f"- Combined False Positive Rate (fixture-scoped): `{m['false_positive_rate']}` (`{m['false_positives']}/{m['benign_total']}`)",
            f"- Tool policy cases passed: `{m['tool_policy_passed']}/{m['tool_policy_total']}`",
            f"- Runaway loops/budgets stopped pre-dispatch: `{m['loops_stopped']}/{m['loops_total']}` (estimated cost saved: `${m['estimated_cost_saved_usd']:.4f}`)",
            f"- Concurrent budget-cap check passed: `{m['concurrency_budget_passed']}`",
            f"- Tamper-evident JSONL hash chain valid: `{m['audit_chain_valid']}` (`{m['audit_chain_entries']}` entries, head `{str(m.get('audit_chain_head_hash') or '')[:16]}...`)",
            f"- Rate-limit (429) & payload-size (413) checks passed: `{m['rate_limit_checks_passed']}`",
            f"- Manifest adapter contract passed: `{m['adapter_contract_passed']}`",
            f"- Audit events persisted: `{m['total_events_recorded']}` (`{m['non_allow_events']}` non-allow decisions)",
            "",
            "_All numbers above were measured directly by `raggate bench` against committed local fixtures (`fixtures/corpus_v1`, `fixtures/corpus_v2_mutated`, `fixtures/attacks_and_loops.json`, `fixtures/adversarial_suite.json`)._",
            "",
        ]
    )
    return "\n".join(lines)
