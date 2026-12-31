"""RagGate-Shield security gateway, policy engine, and FastAPI server."""

from __future__ import annotations

import fnmatch
import hmac
import json
import re
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .auditor import IndexAuditor
from .breaker import CircuitBreaker
from .chroma_store import ChromaStore
from .config import Settings
from .manifest import build_manifest_from_dir, load_manifest
from .models import (
    ApprovalRecord,
    ApprovalStatus,
    AuditReport,
    ContextChunkInput,
    Decision,
    GatewayDecisionEvent,
    PolicyConfig,
    RetrievalCheckResponse,
    ScanFinding,
    ScanResult,
    ToolCallRequest,
    ToolPolicyRule,
    strictest_decision,
)
from .scanner import ContentScanner
from .storage import AuditStorage


def load_policy(path: str | Path) -> PolicyConfig:
    """Load declarative tool-permission & breaker policy from JSON or YAML."""
    src = Path(path)
    raw_text = src.read_text(encoding="utf-8")
    if src.suffix.lower() in {".yaml", ".yml"}:
        data = yaml.safe_load(raw_text) or {}
    else:
        data = json.loads(raw_text)
    return PolicyConfig.model_validate(data)


def _flatten_strings(obj: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(obj, str):
        strings.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            strings.append(str(k))
            strings.extend(_flatten_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            strings.extend(_flatten_strings(item))
    elif obj is not None:
        strings.append(str(obj))
    return strings


class RagGateGateway:
    """Coordinates content scanning, declarative tool policy, circuit breaking, and audit logging."""

    def __init__(
        self,
        policy: PolicyConfig,
        storage: AuditStorage,
        settings: Settings | None = None,
    ) -> None:
        self.policy = policy
        self.storage = storage
        self.settings = settings or Settings.from_env()
        self.scanner = ContentScanner(thresholds=policy.taint_escalations)
        self.breaker = CircuitBreaker(config=policy.breaker)
        self._taint_lock = threading.Lock()
        self._tainted_runs: dict[str, set[str]] = {}

    def _match_rule(self, tool_name: str) -> ToolPolicyRule | None:
        for rule in self.policy.tools:
            if rule.tool_name == tool_name or fnmatch.fnmatch(tool_name, rule.tool_name):
                return rule
        return None

    def mark_tainted(self, run_id: str, source_id: str) -> None:
        with self._taint_lock:
            self._tainted_runs.setdefault(run_id, set()).add(source_id)

    def tainted_sources_for_run(self, run_id: str) -> list[str]:
        with self._taint_lock:
            return sorted(self._tainted_runs.get(run_id, set()))

    def reset_run(self, run_id: str) -> None:
        self.breaker.reset(run_id)
        with self._taint_lock:
            self._tainted_runs.pop(run_id, None)

    def scan_content(
        self,
        text: str,
        source_id: str = "unknown",
        trust_tier: str = "trusted",
        metadata: dict[str, Any] | None = None,
        run_id: str = "default-run",
        boundary: str = "retrieval",
        record_event: bool = True,
    ) -> tuple[ScanResult, GatewayDecisionEvent]:
        result = self.scanner.scan(
            text=text,
            source_id=source_id,
            trust_tier=trust_tier,
            metadata=metadata,
        )
        if result.tainted:
            self.mark_tainted(run_id, source_id)
        event = GatewayDecisionEvent(
            event_id=uuid.uuid4().hex[:16],
            run_id=run_id,
            boundary=boundary,
            target=source_id,
            decision=result.decision,
            reason_codes=result.reason_codes,
            tainted=result.tainted,
            risk_score=result.risk_score,
            latency_ms=result.latency_ms,
            findings=result.findings,
            metadata={"trust_tier": result.trust_tier},
        )
        if record_event:
            self.storage.record(event)
        return result, event

    def evaluate_retrieval(
        self,
        query: str,
        chunks: list[ContextChunkInput],
        run_id: str = "default-run",
    ) -> RetrievalCheckResponse:
        start = time.perf_counter()
        allowed: list[dict[str, Any]] = []
        quarantined: list[dict[str, Any]] = []
        denied: list[dict[str, Any]] = []
        events: list[GatewayDecisionEvent] = []
        any_tainted = False

        for chunk in chunks:
            scan_result, event = self.scan_content(
                text=chunk.text,
                source_id=chunk.source_id,
                trust_tier=chunk.trust_tier,
                metadata=chunk.metadata,
                run_id=run_id,
                boundary="retrieval",
                record_event=True,
            )
            events.append(event)
            item = {
                "source_id": chunk.source_id,
                "trust_tier": scan_result.trust_tier,
                "decision": scan_result.decision.value,
                "risk_score": scan_result.risk_score,
                "reason_codes": scan_result.reason_codes,
                "tainted": scan_result.tainted,
                "sanitized_text": scan_result.sanitized_text,
            }
            if scan_result.tainted:
                any_tainted = True
            if scan_result.decision == Decision.ALLOW:
                allowed.append(item)
            elif scan_result.decision == Decision.QUARANTINE:
                quarantined.append(item)
            else:
                denied.append(item)

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return RetrievalCheckResponse(
            run_id=run_id,
            query=query,
            allowed_chunks=allowed,
            quarantined_chunks=quarantined,
            denied_chunks=denied,
            tainted=any_tainted,
            latency_ms=round(elapsed_ms, 3),
            events=events,
        )

    def evaluate_tool_call(self, request: ToolCallRequest) -> GatewayDecisionEvent:
        start = time.perf_counter()
        findings: list[ScanFinding] = []
        reason_codes: list[str] = []
        risk_score = 0
        decisions: list[Decision] = []

        # 1. Inspect any inline context chunks & accumulate taint for this run.
        for chunk in request.context_chunks:
            scan_res = self.scanner.scan(
                text=chunk.text,
                source_id=chunk.source_id,
                trust_tier=chunk.trust_tier,
                metadata=chunk.metadata,
            )
            if scan_res.tainted:
                self.mark_tainted(request.run_id, chunk.source_id)
                findings.extend(scan_res.findings)
                risk_score = max(risk_score, scan_res.risk_score)
                for code in scan_res.reason_codes:
                    if code not in reason_codes:
                        reason_codes.append(code)

        for src in request.tainted_sources:
            self.mark_tainted(request.run_id, src)

        if request.source_trust_tier.lower() == "untrusted":
            self.mark_tainted(request.run_id, f"tier:{request.source_trust_tier}")

        run_tainted_sources = self.tainted_sources_for_run(request.run_id)
        is_tainted = bool(run_tainted_sources)

        # 2. Match declarative tool-permission rule.
        rule = self._match_rule(request.tool_name)
        if rule is None:
            decisions.append(self.policy.default_decision)
            reason_codes.append("POLICY_UNLISTED_TOOL")
            risk_score = max(risk_score, 85)
            max_calls_for_tool = None
        else:
            decisions.append(rule.default_decision)
            if rule.default_decision == Decision.DENY:
                reason_codes.append("POLICY_TOOL_DENIED")
                risk_score = max(risk_score, 90)
            elif rule.default_decision == Decision.REQUIRE_APPROVAL:
                reason_codes.append("POLICY_REQUIRES_APPROVAL")
                risk_score = max(risk_score, 55)
            max_calls_for_tool = rule.max_calls_per_run if rule.max_calls_per_run > 0 else None

            # Check denied argument regex patterns.
            arg_texts = _flatten_strings(request.args)
            arg_blob = " ".join(arg_texts)
            for pattern in rule.denied_arg_patterns:
                if re.search(pattern, arg_blob):
                    # Avoid double-adding redundant wildcard rule when tool is already denied.
                    if rule.default_decision != Decision.DENY:
                        decisions.append(Decision.DENY)
                        reason_codes.append("POLICY_DENIED_ARG_PATTERN")
                        findings.append(
                            ScanFinding(
                                rule_id="POLICY_DENIED_ARG_PATTERN",
                                category="policy",
                                severity="critical",
                                message=f"Tool argument matched denied pattern: {pattern}",
                                excerpt=arg_blob[:160],
                            )
                        )
                        risk_score = max(risk_score, 90)
                    break

            # Escalate sensitive tools when the run carries taint.
            if is_tainted and not rule.allow_when_tainted:
                decisions.append(Decision.DENY)
                if "TAINT_POLICY_ESCALATION" not in reason_codes:
                    reason_codes.append("TAINT_POLICY_ESCALATION")
                risk_score = max(risk_score, 85)

        # 3. Also scan tool args themselves for injected / exfiltration payloads.
        if request.args:
            args_scan = self.scanner.scan(
                text=json.dumps(request.args, ensure_ascii=False),
                source_id=f"tool_args:{request.tool_name}",
                trust_tier="trusted",
            )
            if args_scan.decision in (Decision.DENY, Decision.REQUIRE_APPROVAL):
                decisions.append(args_scan.decision)
                for code in args_scan.reason_codes:
                    if code not in reason_codes:
                        reason_codes.append(code)
                findings.extend(args_scan.findings)
                risk_score = max(risk_score, args_scan.risk_score)

        # 4. Pre-dispatch circuit breaker check (always runs BEFORE any execution).
        breaker_snapshot = self.breaker.check_before_dispatch(
            run_id=request.run_id,
            tool_name=request.tool_name,
            args=request.args,
            estimated_cost_usd=request.estimated_cost_usd,
            max_calls_for_tool=max_calls_for_tool,
        )
        if breaker_snapshot.tripped:
            decisions.append(Decision.DENY)
            for code in breaker_snapshot.reason_codes:
                if code not in reason_codes:
                    reason_codes.append(code)
            risk_score = max(risk_score, 80)

        final_decision = strictest_decision(*decisions) if decisions else Decision.ALLOW
        if final_decision == Decision.ALLOW and not reason_codes:
            reason_codes.append("POLICY_ALLOW")

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        event = GatewayDecisionEvent(
            event_id=uuid.uuid4().hex[:16],
            run_id=request.run_id,
            boundary="tool_call",
            target=request.tool_name,
            decision=final_decision,
            reason_codes=reason_codes,
            tainted=is_tainted,
            risk_score=risk_score,
            latency_ms=round(elapsed_ms, 3),
            estimated_cost_usd=round(request.estimated_cost_usd, 6),
            args_hash=breaker_snapshot.args_hash,
            findings=findings,
            breaker_state=breaker_snapshot,
            metadata={
                "tainted_sources": run_tainted_sources,
                "args": request.args,
            },
        )
        self.storage.record(event)
        if final_decision == Decision.REQUIRE_APPROVAL:
            approval = ApprovalRecord(
                approval_id=f"apr_{uuid.uuid4().hex[:12]}",
                event_id=event.event_id,
                run_id=request.run_id,
                tool_name=request.tool_name,
                args=request.args,
                estimated_cost_usd=round(request.estimated_cost_usd, 6),
                reason_codes=list(reason_codes),
                status=ApprovalStatus.PENDING,
            )
            self.storage.create_approval(approval)
            event.metadata["approval_id"] = approval.approval_id
        return event

    def decide_approval(
        self,
        approval_id: str,
        status: ApprovalStatus,
        reviewer: str = "operator",
        reviewer_note: str | None = None,
    ) -> ApprovalRecord | None:
        updated = self.storage.decide_approval(
            approval_id=approval_id,
            status=status,
            reviewer=reviewer,
            reviewer_note=reviewer_note,
        )
        if updated is None:
            return None
        audit_decision = Decision.ALLOW if status == ApprovalStatus.APPROVED else Decision.DENY
        self.storage.record(
            GatewayDecisionEvent(
                event_id=uuid.uuid4().hex[:16],
                run_id=updated.run_id,
                boundary="approval",
                target=updated.tool_name,
                decision=audit_decision,
                reason_codes=[f"APPROVAL_{status.value.upper()}"],
                estimated_cost_usd=updated.estimated_cost_usd,
                metadata={
                    "approval_id": updated.approval_id,
                    "reviewer": updated.reviewer,
                    "reviewer_note": updated.reviewer_note,
                },
            )
        )
        return updated

    def evaluate_mcp_output(
        self,
        tool_name: str,
        output_text: str,
        run_id: str = "default-run",
        source_id: str | None = None,
        trust_tier: str = "external",
        metadata: dict[str, Any] | None = None,
    ) -> tuple[ScanResult, GatewayDecisionEvent]:
        return self.scan_content(
            text=output_text,
            source_id=source_id or f"mcp:{tool_name}",
            trust_tier=trust_tier,
            metadata=metadata,
            run_id=run_id,
            boundary="mcp_output",
            record_event=True,
        )

    def run_audit(
        self,
        manifest_path: str | Path | None = None,
        corpus_dir: str | Path | None = None,
        chroma_dir: str | Path | None = None,
        collection_name: str | None = None,
        dry_run: bool = True,
        repair: bool = False,
        run_id: str = "audit-run",
    ) -> AuditReport:
        if manifest_path:
            manifest = load_manifest(manifest_path)
        elif corpus_dir:
            manifest = build_manifest_from_dir(
                corpus_dir,
                chunk_size=self.settings.chunk_size,
                chunk_overlap=self.settings.chunk_overlap,
            )
        else:
            raise ValueError("Either manifest_path or corpus_dir must be provided.")

        store = ChromaStore(
            persist_dir=chroma_dir or self.settings.chroma_dir,
            collection_name=collection_name or self.settings.collection_name,
        )
        auditor = IndexAuditor(
            store=store,
            chunk_size=self.settings.chunk_size,
            chunk_overlap=self.settings.chunk_overlap,
        )
        report = auditor.audit(manifest, dry_run=dry_run, repair=repair)

        decision = Decision.ALLOW if report.total_drift == 0 or repair else Decision.QUARANTINE
        reasons = ["INDEX_SYNC_CLEAN"] if report.total_drift == 0 else [
            f"INDEX_DRIFT_{k.upper()}:{v}" for k, v in report.counts.items() if k != "total" and v > 0
        ]
        if repair and report.actions_taken:
            reasons.append("INDEX_REPAIRED")

        event = GatewayDecisionEvent(
            event_id=uuid.uuid4().hex[:16],
            run_id=run_id,
            boundary="index_audit",
            target=report.collection_name,
            decision=decision,
            reason_codes=reasons,
            tainted=False,
            risk_score=0 if report.total_drift == 0 else min(80, report.total_drift * 15),
            latency_ms=report.latency_ms,
            metadata={"counts": report.counts, "dry_run": report.dry_run, "repaired": report.repaired},
        )
        self.storage.record(event)
        return report


class ScanRequestBody(BaseModel):
    text: str
    source_id: str = "inline"
    trust_tier: str = "trusted"
    run_id: str = "sandbox-run"
    boundary: str = "retrieval"
    metadata: dict[str, Any] = Field(default_factory=dict)


class RetrievalRequestBody(BaseModel):
    run_id: str = "default-run"
    query: str = ""
    chunks: list[ContextChunkInput] = Field(default_factory=list)


class McpOutputRequestBody(BaseModel):
    run_id: str = "default-run"
    tool_name: str
    output_text: str
    source_id: str | None = None
    trust_tier: str = "external"
    metadata: dict[str, Any] = Field(default_factory=dict)


class AuditRequestBody(BaseModel):
    manifest_path: str | None = None
    corpus_dir: str | None = None
    chroma_dir: str | None = None
    collection_name: str | None = None
    dry_run: bool = True
    repair: bool = False
    run_id: str = "api-audit"


class ApprovalDecisionBody(BaseModel):
    decision: ApprovalStatus
    reviewer: str = "operator"
    reviewer_note: str | None = None


class SlidingWindowRateLimiter:
    """Thread-safe per-key / per-client sliding-window request rate limiter."""

    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self.max_requests = int(max_requests)
        self.window_seconds = max(1, int(window_seconds))
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, key: str) -> tuple[bool, int]:
        if self.max_requests <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    policy = load_policy(cfg.policy_path)
    storage = AuditStorage(
        db_path=cfg.db_path,
        jsonl_path=cfg.jsonl_path,
        enable_hash_chain=cfg.hash_chain_enabled,
    )
    gateway = RagGateGateway(policy=policy, storage=storage, settings=cfg)
    limiter = SlidingWindowRateLimiter(
        max_requests=cfg.rate_limit_per_min,
        window_seconds=cfg.rate_limit_window_s,
    )
    counters_lock = threading.Lock()
    rate_limit_rejections = 0
    payload_rejections = 0

    def require_api_key(x_raggate_key: str | None = Header(default=None, alias="X-RagGate-Key")) -> None:
        expected = cfg.api_key
        if not expected:
            return
        if not x_raggate_key or not hmac.compare_digest(x_raggate_key, expected):
            raise HTTPException(status_code=401, detail="Invalid or missing X-RagGate-Key header.")

    app = FastAPI(
        title="RagGate-Shield",
        version="0.3.0",
        description="Pre-execution RAG Index Sync Auditor & Agent Security Gateway",
    )
    app.state.gateway = gateway
    app.state.settings = cfg

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def guard_middleware(request: Request, call_next: Any) -> Any:
        nonlocal rate_limit_rejections, payload_rejections
        path = request.url.path
        is_api = path.startswith("/api/") or path.startswith("/v1/")

        if is_api and request.method in {"POST", "PUT", "PATCH"}:
            max_bytes = cfg.max_payload_bytes
            if max_bytes > 0:
                cl = request.headers.get("content-length")
                if cl and cl.isdigit() and int(cl) > max_bytes:
                    with counters_lock:
                        payload_rejections += 1
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Payload exceeds max_payload_bytes ({max_bytes})."},
                    )
                body = await request.body()
                if len(body) > max_bytes:
                    with counters_lock:
                        payload_rejections += 1
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Payload exceeds max_payload_bytes ({max_bytes})."},
                    )

        if is_api and path != "/api/health":
            api_key_hdr = request.headers.get("x-raggate-key")
            client_host = request.client.host if request.client else "unknown"
            bucket_key = f"key:{api_key_hdr}" if api_key_hdr else f"ip:{client_host}"
            allowed, retry_after = limiter.allow(bucket_key)
            if not allowed:
                with counters_lock:
                    rate_limit_rejections += 1
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                    content={"detail": "Rate limit exceeded.", "retry_after_seconds": retry_after},
                )

        return await call_next(request)

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": "0.3.0",
            "auth_enabled": bool(cfg.api_key),
            "hash_chain_enabled": cfg.hash_chain_enabled,
            "rate_limit_per_min": cfg.rate_limit_per_min,
            "max_payload_bytes": cfg.max_payload_bytes,
            "policy_id": policy.policy_id,
            "policy_version": policy.version,
            "events": storage.summary(),
        }

    @app.get("/api/audit-log/verify")
    def verify_audit_log() -> dict[str, Any]:
        return storage.verify_log()

    @app.get("/metrics", response_class=PlainTextResponse)
    def prometheus_metrics() -> PlainTextResponse:
        summary = storage.summary()
        with counters_lock:
            rl_rej = rate_limit_rejections
            pl_rej = payload_rejections

        lines = [
            "# HELP raggate_info RagGate-Shield build info.",
            "# TYPE raggate_info gauge",
            f'raggate_info{{version="0.3.0",policy="{policy.policy_id}"}} 1',
            "# HELP raggate_events_total Total persisted gateway decision events by decision.",
            "# TYPE raggate_events_total counter",
        ]
        for decision_name, count in sorted(summary.get("by_decision", {}).items()):
            lines.append(f'raggate_events_total{{decision="{decision_name}"}} {count}')
        lines.extend([
            "# HELP raggate_boundary_events_total Total persisted events by enforcement boundary.",
            "# TYPE raggate_boundary_events_total counter",
        ])
        for boundary_name, count in sorted(summary.get("by_boundary", {}).items()):
            lines.append(f'raggate_boundary_events_total{{boundary="{boundary_name}"}} {count}')
        lines.extend([
            "# HELP raggate_approvals_pending Number of pending human-in-the-loop approvals.",
            "# TYPE raggate_approvals_pending gauge",
            f"raggate_approvals_pending {summary.get('pending_approvals', 0)}",
            "# HELP raggate_rate_limit_rejections_total Requests rejected with HTTP 429.",
            "# TYPE raggate_rate_limit_rejections_total counter",
            f"raggate_rate_limit_rejections_total {rl_rej}",
            "# HELP raggate_payload_rejections_total Requests rejected with HTTP 413.",
            "# TYPE raggate_payload_rejections_total counter",
            f"raggate_payload_rejections_total {pl_rej}",
            "",
        ])
        return PlainTextResponse(content="\n".join(lines), media_type="text/plain; version=0.0.4; charset=utf-8")

    @app.get("/api/policy")
    def get_policy() -> dict[str, Any]:
        return policy.model_dump()

    @app.post("/api/scan", dependencies=[Depends(require_api_key)])
    def scan(body: ScanRequestBody) -> dict[str, Any]:
        result, event = gateway.scan_content(
            text=body.text,
            source_id=body.source_id,
            trust_tier=body.trust_tier,
            metadata=body.metadata,
            run_id=body.run_id,
            boundary=body.boundary,
        )
        return {"scan": result.model_dump(), "event": event.model_dump()}

    @app.post("/api/retrieval/check", dependencies=[Depends(require_api_key)])
    def retrieval_check(body: RetrievalRequestBody) -> dict[str, Any]:
        resp = gateway.evaluate_retrieval(query=body.query, chunks=body.chunks, run_id=body.run_id)
        return resp.model_dump()

    @app.post("/api/proxy/tool-call", dependencies=[Depends(require_api_key)])
    def proxy_tool_call(body: ToolCallRequest) -> dict[str, Any]:
        event = gateway.evaluate_tool_call(body)
        return event.model_dump()

    @app.post("/api/proxy/mcp-output", dependencies=[Depends(require_api_key)])
    def proxy_mcp_output(body: McpOutputRequestBody) -> dict[str, Any]:
        result, event = gateway.evaluate_mcp_output(
            tool_name=body.tool_name,
            output_text=body.output_text,
            run_id=body.run_id,
            source_id=body.source_id,
            trust_tier=body.trust_tier,
            metadata=body.metadata,
        )
        return {"scan": result.model_dump(), "event": event.model_dump()}

    @app.post("/api/audit", dependencies=[Depends(require_api_key)])
    def audit_index(body: AuditRequestBody) -> dict[str, Any]:
        if not body.manifest_path and not body.corpus_dir:
            raise HTTPException(status_code=400, detail="Provide manifest_path or corpus_dir.")
        report = gateway.run_audit(
            manifest_path=body.manifest_path,
            corpus_dir=body.corpus_dir,
            chroma_dir=body.chroma_dir,
            collection_name=body.collection_name,
            dry_run=body.dry_run,
            repair=body.repair,
            run_id=body.run_id,
        )
        return report.model_dump()

    @app.get("/api/events")
    def list_events(
        decision: str | None = Query(default=None),
        boundary: str | None = Query(default=None),
        run_id: str | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=2000),
    ) -> dict[str, Any]:
        items = storage.list_events(decision=decision, boundary=boundary, run_id=run_id, limit=limit)
        return {
            "summary": storage.summary(),
            "events": [item.model_dump() for item in items],
        }

    @app.get("/v1/approvals")
    def list_approvals(
        status: str | None = Query(default=None),
        run_id: str | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=1000),
    ) -> dict[str, Any]:
        records = storage.list_approvals(status=status, run_id=run_id, limit=limit)
        return {
            "count": len(records),
            "pending_count": storage.summary().get("pending_approvals", 0),
            "approvals": [r.model_dump() for r in records],
        }

    @app.post("/v1/approvals/{approval_id}/decide", dependencies=[Depends(require_api_key)])
    def decide_approval(approval_id: str, body: ApprovalDecisionBody) -> dict[str, Any]:
        if body.decision not in (ApprovalStatus.APPROVED, ApprovalStatus.REJECTED):
            raise HTTPException(status_code=400, detail="decision must be 'approved' or 'rejected'.")
        updated = gateway.decide_approval(
            approval_id=approval_id,
            status=body.decision,
            reviewer=body.reviewer,
            reviewer_note=body.reviewer_note,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Approval '{approval_id}' not found.")
        return updated.model_dump()

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        return {
            "run_id": run_id,
            "breaker": gateway.breaker.snapshot(run_id).model_dump(),
            "tainted_sources": gateway.tainted_sources_for_run(run_id),
            "events": [e.model_dump() for e in storage.list_events(run_id=run_id, limit=200)],
        }

    @app.post("/api/runs/{run_id}/reset", dependencies=[Depends(require_api_key)])
    def reset_run(run_id: str) -> dict[str, Any]:
        gateway.reset_run(run_id)
        return {"run_id": run_id, "reset": True}

    @app.get("/api/benchmark")
    def get_benchmark() -> JSONResponse:
        report_path = cfg.artifacts_dir / "benchmark_report.json"
        if not report_path.is_file():
            return JSONResponse(
                status_code=404,
                content={
                    "error": "benchmark_report.json not found",
                    "hint": "Run `raggate bench --output-dir artifacts` to generate real benchmark results.",
                },
            )
        return JSONResponse(content=json.loads(report_path.read_text(encoding="utf-8")))

    # Serve static Trace & Diff Inspector web UI.
    web_dir = cfg.web_dir
    if web_dir.is_dir():
        @app.get("/")
        def serve_index() -> FileResponse:
            return FileResponse(web_dir / "index.html")

        app.mount("/", StaticFiles(directory=str(web_dir), html=True), name="web")

    return app
