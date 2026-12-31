"""Command-line interface for RagGate-Shield (`raggate`)."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path

import uvicorn

from .benchmark import run_benchmark
from .config import Settings
from .gateway import RagGateGateway, create_app, load_policy
from .manifest import build_manifest_from_dir, save_manifest
from .storage import AuditStorage, verify_jsonl_chain


def _cmd_audit(args: argparse.Namespace) -> int:
    cfg = Settings.from_env(
        {
            "chroma_dir": args.chroma_dir,
            "collection_name": args.collection,
            "policy_path": args.policy,
            "db_path": args.db,
            "jsonl_path": args.jsonl,
        }
    )
    policy = load_policy(cfg.policy_path)
    storage = AuditStorage(cfg.db_path, cfg.jsonl_path)
    gateway = RagGateGateway(policy=policy, storage=storage, settings=cfg)

    try:
        if args.manifest:
            manifest_path: str | Path | None = args.manifest
            corpus_dir: str | Path | None = None
        elif args.corpus:
            manifest_path = None
            corpus_dir = args.corpus
            if args.write_manifest:
                manifest = build_manifest_from_dir(
                    args.corpus,
                    chunk_size=cfg.chunk_size,
                    chunk_overlap=cfg.chunk_overlap,
                )
                save_manifest(manifest, args.write_manifest)
        else:
            print("Error: specify --corpus <dir> or --manifest <path>", file=sys.stderr)
            return 2

        report = gateway.run_audit(
            manifest_path=manifest_path,
            corpus_dir=corpus_dir,
            chroma_dir=cfg.chroma_dir,
            collection_name=cfg.collection_name,
            dry_run=not args.repair,
            repair=args.repair,
        )
    finally:
        storage.close()

    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        mode = "REPAIR" if args.repair else "DRY-RUN"
        print(f"[raggate audit | {mode}] collection={report.collection_name} latency={report.latency_ms}ms")
        print(
            f"  manifest_sources={report.total_manifest_sources} (active={report.active_manifest_sources}) "
            f"indexed_chunks={report.total_index_chunks}"
        )
        print(
            f"  drift: stale={report.counts['stale']} orphaned={report.counts['orphaned']} "
            f"duplicate={report.counts['duplicate']} missing={report.counts['missing']} "
            f"total={report.counts['total']}"
        )
        for action in report.actions_taken:
            print(f"  action: {action}")
        if args.repair and report.total_drift > 0:
            print("  note: re-run with --dry-run to confirm zero remaining drift.")

    return 0 if (args.repair or report.total_drift == 0) else 1


def _cmd_scan(args: argparse.Namespace) -> int:
    cfg = Settings.from_env({"policy_path": args.policy, "db_path": args.db, "jsonl_path": args.jsonl})
    policy = load_policy(cfg.policy_path)
    storage = AuditStorage(cfg.db_path, cfg.jsonl_path)
    gateway = RagGateGateway(policy=policy, storage=storage, settings=cfg)

    try:
        if args.file:
            text = Path(args.file).read_text(encoding="utf-8")
            source_id = args.source_id or str(args.file)
        elif args.text is not None:
            text = args.text
            source_id = args.source_id or "cli-inline"
        else:
            print("Error: specify --text or --file", file=sys.stderr)
            return 2

        result, event = gateway.scan_content(
            text=text,
            source_id=source_id,
            trust_tier=args.trust_tier,
            run_id=args.run_id,
            boundary=args.boundary,
        )
    finally:
        storage.close()

    if args.json:
        print(json.dumps({"scan": result.model_dump(), "event": event.model_dump()}, indent=2))
    else:
        print(
            f"[raggate scan] decision={result.decision.value} tainted={result.tainted} "
            f"risk={result.risk_score}/100 latency={result.latency_ms}ms"
        )
        print(f"  reasons: {', '.join(result.reason_codes) if result.reason_codes else 'none'}")
        for f in result.findings:
            print(f"  - [{f.severity}] {f.rule_id}: {f.message}")

    return 0 if result.decision.value == "allow" else 1


def _cmd_proxy(args: argparse.Namespace) -> int:
    cfg = Settings.from_env(
        {
            "host": args.host,
            "port": args.port,
            "policy_path": args.policy,
            "chroma_dir": args.chroma_dir,
            "db_path": args.db,
            "jsonl_path": args.jsonl,
            "artifacts_dir": args.artifacts_dir,
        }
    )
    app = create_app(cfg)
    print(f"RagGate-Shield proxy & Trace Inspector listening on http://{cfg.host}:{cfg.port}")
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="info")
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    report = run_benchmark(
        output_dir=args.output_dir,
        policy_path=args.policy,
        fixtures_dir=args.fixtures_dir,
    )
    out = Path(args.output_dir)
    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        m = report.headline_metrics
        print(
            f"[raggate bench] overall={'PASS' if report.overall_passed else 'FAIL'} "
            f"({m['scenarios_passed']}/{m['scenarios_total']} scenarios) "
            f"p50={m['p50_ms']}ms p95={m['p95_ms']}ms"
        )
        for sc in report.scenarios:
            status = "PASS" if sc.passed else "FAIL"
            print(f"  [{status}] {sc.scenario_id}: {sc.summary}")
        print(f"  wrote: {out / 'benchmark_report.json'}")
        print(f"  wrote: {out / 'benchmark_summary.md'}")
    return 0 if report.overall_passed else 1


def _cmd_events(args: argparse.Namespace) -> int:
    cfg = Settings.from_env({"db_path": args.db, "jsonl_path": args.jsonl})
    storage = AuditStorage(cfg.db_path, cfg.jsonl_path)
    try:
        events = storage.list_events(decision=args.decision, boundary=args.boundary, run_id=args.run_id, limit=args.limit)
        summary = storage.summary()
    finally:
        storage.close()
    print(json.dumps({"summary": summary, "events": [e.model_dump() for e in events]}, indent=2))
    return 0


def _cmd_verify_log(args: argparse.Namespace) -> int:
    cfg = Settings.from_env({"jsonl_path": args.jsonl})
    result = verify_jsonl_chain(cfg.jsonl_path)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        status = "VALID" if result["valid"] else "INVALID"
        print(f"[raggate verify-log] status={status} entries={result['total_entries']} path={cfg.jsonl_path}")
        if result["head_hash"]:
            print(f"  head_hash: {result['head_hash']}")
        for err in result["errors"]:
            print(f"  error: {err}")
    return 0 if result["valid"] else 1


def _cmd_doctor(args: argparse.Namespace) -> int:
    cfg = Settings.from_env({"policy_path": args.policy, "db_path": args.db, "artifacts_dir": args.artifacts_dir})
    checks: list[dict[str, object]] = []

    py_ok = sys.version_info >= (3, 11)
    checks.append({
        "check": "python_version",
        "ok": py_ok,
        "detail": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro} (requires >=3.11)",
    })

    for mod in ("chromadb", "fastapi", "uvicorn", "pydantic", "yaml", "httpx"):
        present = importlib.util.find_spec(mod) is not None
        checks.append({"check": f"core_dep:{mod}", "ok": present, "detail": "installed" if present else "missing"})

    for mod in ("psycopg", "ruff", "pytest"):
        present = importlib.util.find_spec(mod) is not None
        checks.append({"check": f"optional_dep:{mod}", "ok": True, "detail": "installed" if present else "not installed (optional)"})

    policy_ok = False
    policy_detail = ""
    try:
        pol = load_policy(cfg.policy_path)
        policy_ok = True
        policy_detail = f"{pol.policy_id} v{pol.version} ({len(pol.tools)} tool rules)"
    except Exception as exc:
        policy_detail = f"failed to load {cfg.policy_path}: {exc}"
    checks.append({"check": "policy_file", "ok": policy_ok, "detail": policy_detail})

    parent_dir = cfg.db_path.parent
    writable = False
    write_detail = ""
    try:
        parent_dir.mkdir(parents=True, exist_ok=True)
        probe = parent_dir / ".raggate_write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        writable = True
        write_detail = f"writable ({parent_dir})"
    except Exception as exc:
        write_detail = f"not writable ({parent_dir}): {exc}"
    checks.append({"check": "db_dir_permissions", "ok": writable, "detail": write_detail})

    bench_path = cfg.artifacts_dir / "benchmark_report.json"
    checks.append({
        "check": "benchmark_artifact",
        "ok": True,
        "detail": f"present ({bench_path})" if bench_path.is_file() else f"not generated yet ({bench_path})",
    })

    checks.append({
        "check": "pg_dsn_env",
        "ok": True,
        "detail": "RAGGATE_PG_DSN set" if os.getenv("RAGGATE_PG_DSN") else "unset (using offline ChromaStore/SQLite)",
    })

    overall_ok = all(bool(c["ok"]) for c in checks)
    payload = {"ok": overall_ok, "checks": checks}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"[raggate doctor] status={'OK' if overall_ok else 'ISSUES_FOUND'}")
        for c in checks:
            mark = "OK" if c["ok"] else "FAIL"
            print(f"  [{mark}] {c['check']}: {c['detail']}")
    return 0 if overall_ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="raggate",
        description="RagGate-Shield: Pre-execution RAG Index Sync Auditor & Agent Security Gateway",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Audit or repair a ChromaDB collection against a source manifest.")
    p_audit.add_argument("--corpus", help="Path to source document corpus directory.")
    p_audit.add_argument("--manifest", help="Path to an existing JSON manifest.")
    p_audit.add_argument("--write-manifest", help="Optional path to persist the generated manifest.")
    p_audit.add_argument("--chroma-dir", help="ChromaDB persistence directory.")
    p_audit.add_argument("--collection", help="ChromaDB collection name.")
    p_audit.add_argument("--policy", help="Path to policy JSON/YAML file.")
    p_audit.add_argument("--db", help="SQLite audit DB path.")
    p_audit.add_argument("--jsonl", help="JSONL event log path.")
    mode = p_audit.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", default=True, help="Report drift without mutating ChromaDB (default).")
    mode.add_argument("--repair", action="store_true", help="Delete orphans/duplicates/stale chunks and upsert changed sources.")
    p_audit.add_argument("--json", action="store_true", help="Print JSON report.")
    p_audit.set_defaults(func=_cmd_audit)

    p_scan = sub.add_parser("scan", help="Scan a chunk or tool/MCP output for taint and injection.")
    src = p_scan.add_mutually_exclusive_group(required=True)
    src.add_argument("--text", help="Inline text content to scan.")
    src.add_argument("--file", help="Path to file to scan.")
    p_scan.add_argument("--source-id", help="Logical source ID for audit logging.")
    p_scan.add_argument("--trust-tier", default="trusted", choices=["trusted", "external", "untrusted"])
    p_scan.add_argument("--boundary", default="retrieval", choices=["retrieval", "mcp_output"])
    p_scan.add_argument("--run-id", default="cli-scan")
    p_scan.add_argument("--policy", help="Path to policy JSON/YAML file.")
    p_scan.add_argument("--db", help="SQLite audit DB path.")
    p_scan.add_argument("--jsonl", help="JSONL event log path.")
    p_scan.add_argument("--json", action="store_true", help="Print JSON output.")
    p_scan.set_defaults(func=_cmd_scan)

    p_proxy = sub.add_parser("proxy", help="Start the FastAPI gateway proxy and Trace & Diff Inspector web UI.")
    p_proxy.add_argument("--host", default="127.0.0.1")
    p_proxy.add_argument("--port", type=int, default=8000)
    p_proxy.add_argument("--policy", help="Path to policy JSON/YAML file.")
    p_proxy.add_argument("--chroma-dir", help="ChromaDB persistence directory.")
    p_proxy.add_argument("--db", help="SQLite audit DB path.")
    p_proxy.add_argument("--jsonl", help="JSONL event log path.")
    p_proxy.add_argument("--artifacts-dir", help="Directory containing benchmark_report.json.")
    p_proxy.set_defaults(func=_cmd_proxy)

    p_bench = sub.add_parser("bench", help="Run deterministic fixtures and write benchmark_report.json + Markdown summary.")
    p_bench.add_argument("--output-dir", default="artifacts")
    p_bench.add_argument("--policy", help="Path to policy JSON/YAML file.")
    p_bench.add_argument("--fixtures-dir", help="Override fixtures directory.")
    p_bench.add_argument("--json", action="store_true", help="Print full JSON report to stdout.")
    p_bench.set_defaults(func=_cmd_bench)

    p_events = sub.add_parser("events", help="Query persisted SQLite decision events.")
    p_events.add_argument("--db", help="SQLite audit DB path.")
    p_events.add_argument("--jsonl", help="JSONL event log path.")
    p_events.add_argument("--decision", choices=["allow", "quarantine", "require_approval", "deny"])
    p_events.add_argument("--boundary", choices=["retrieval", "tool_call", "mcp_output", "index_audit", "approval"])
    p_events.add_argument("--run-id")
    p_events.add_argument("--limit", type=int, default=50)
    p_events.set_defaults(func=_cmd_events)

    p_verify = sub.add_parser("verify-log", help="Verify SHA-256 hash chain integrity of a JSONL audit log.")
    p_verify.add_argument("--jsonl", help="Path to JSONL audit log.")
    p_verify.add_argument("--json", action="store_true", help="Print JSON verification result.")
    p_verify.set_defaults(func=_cmd_verify_log)

    p_doctor = sub.add_parser("doctor", help="Check Python version, dependencies, policy, and DB permissions.")
    p_doctor.add_argument("--policy", help="Path to policy JSON/YAML file.")
    p_doctor.add_argument("--db", help="SQLite audit DB path.")
    p_doctor.add_argument("--artifacts-dir", help="Artifacts directory.")
    p_doctor.add_argument("--json", action="store_true", help="Print JSON diagnostic output.")
    p_doctor.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
