"""Pydantic data models shared across RagGate-Shield."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class Decision(str, Enum):
    ALLOW = "allow"
    QUARANTINE = "quarantine"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


DECISION_RANK: dict[Decision, int] = {
    Decision.ALLOW: 0,
    Decision.QUARANTINE: 1,
    Decision.REQUIRE_APPROVAL: 2,
    Decision.DENY: 3,
}


def strictest_decision(*decisions: Decision) -> Decision:
    if not decisions:
        return Decision.ALLOW
    return max(decisions, key=lambda d: DECISION_RANK[d])


class DriftType(str, Enum):
    STALE = "stale"
    ORPHANED = "orphaned"
    DUPLICATE = "duplicate"
    MISSING = "missing"


class ManifestEntry(BaseModel):
    source_id: str
    path: str | None = None
    sha256: str = ""
    updated_at: str
    deleted: bool = False
    trust_tier: str = "trusted"
    chunk_count: int = 0
    metadata: dict[str, Any] = Field(default_factory=dict)


class Manifest(BaseModel):
    version: str = "1.0.0"
    generated_at: str = Field(default_factory=utc_now_iso)
    corpus_dir: str = ""
    entries: list[ManifestEntry] = Field(default_factory=list)

    def by_source_id(self) -> dict[str, ManifestEntry]:
        return {entry.source_id: entry for entry in self.entries}


class DocumentChunk(BaseModel):
    chunk_id: str
    source_id: str
    chunk_index: int
    text: str
    source_sha256: str
    chunk_sha256: str
    updated_at: str
    trust_tier: str = "trusted"
    deleted: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class DriftItem(BaseModel):
    drift_type: DriftType
    source_id: str
    chunk_id: str | None = None
    reason: str
    manifest_sha256: str | None = None
    index_sha256: str | None = None
    manifest_updated_at: str | None = None
    index_updated_at: str | None = None
    duplicate_chunk_ids: list[str] = Field(default_factory=list)


class AuditReport(BaseModel):
    collection_name: str
    dry_run: bool = True
    repaired: bool = False
    total_manifest_sources: int = 0
    active_manifest_sources: int = 0
    total_index_chunks: int = 0
    counts: dict[str, int] = Field(default_factory=dict)
    stale: list[DriftItem] = Field(default_factory=list)
    orphaned: list[DriftItem] = Field(default_factory=list)
    duplicate: list[DriftItem] = Field(default_factory=list)
    missing: list[DriftItem] = Field(default_factory=list)
    actions_taken: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    timestamp: str = Field(default_factory=utc_now_iso)

    @property
    def total_drift(self) -> int:
        return len(self.stale) + len(self.orphaned) + len(self.duplicate) + len(self.missing)


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class ApprovalRecord(BaseModel):
    approval_id: str
    event_id: str
    run_id: str
    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    estimated_cost_usd: float = 0.0
    reason_codes: list[str] = Field(default_factory=list)
    status: ApprovalStatus = ApprovalStatus.PENDING
    reviewer: str | None = None
    reviewer_note: str | None = None
    created_at: str = Field(default_factory=utc_now_iso)
    decided_at: str | None = None


class ScanFinding(BaseModel):
    rule_id: str
    category: str
    severity: str
    confidence_tier: str = "deterministic"  # "deterministic" | "heuristic"
    message: str
    excerpt: str = ""
    span: list[int] | None = None


class ScanResult(BaseModel):
    decision: Decision
    risk_score: int = 0
    reason_codes: list[str] = Field(default_factory=list)
    findings: list[ScanFinding] = Field(default_factory=list)
    sanitized_text: str = ""
    tainted: bool = False
    source_id: str = "unknown"
    trust_tier: str = "trusted"
    normalization_applied: list[str] = Field(default_factory=list)
    decoded_layers: int = 0
    latency_ms: float = 0.0


class TaintEscalations(BaseModel):
    quarantine_threshold: int = 25
    approval_threshold: int = 55
    deny_threshold: int = 75


class BreakerConfig(BaseModel):
    max_steps_per_run: int = 12
    max_cost_usd_per_run: float = 0.50
    repeat_window_size: int = 8
    max_exact_repeats: int = 2
    jitter_window_size: int = 8
    max_jitter_repeats: int = 2
    max_ping_pong_cycles: int = 2
    volatile_arg_keys: list[str] = Field(
        default_factory=lambda: [
            "nonce",
            "request_id",
            "timestamp",
            "ts",
            "retry_attempt",
            "attempt",
            "idempotency_key",
            "trace_id",
        ]
    )


class ToolPolicyRule(BaseModel):
    tool_name: str
    default_decision: Decision = Decision.DENY
    allow_when_tainted: bool = False
    max_calls_per_run: int = 10
    denied_arg_patterns: list[str] = Field(default_factory=list)
    allowed_arg_patterns: list[str] = Field(default_factory=list)
    description: str = ""


class PolicyConfig(BaseModel):
    policy_id: str = "default-policy"
    version: str = "1.0.0"
    description: str = ""
    default_decision: Decision = Decision.DENY
    taint_escalations: TaintEscalations = Field(default_factory=TaintEscalations)
    breaker: BreakerConfig = Field(default_factory=BreakerConfig)
    tools: list[ToolPolicyRule] = Field(default_factory=list)


class ContextChunkInput(BaseModel):
    source_id: str = "unknown"
    text: str
    trust_tier: str = "trusted"
    metadata: dict[str, Any] = Field(default_factory=dict)


class ToolCallRequest(BaseModel):
    run_id: str = "default-run"
    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    estimated_cost_usd: float = 0.0
    context_chunks: list[ContextChunkInput] = Field(default_factory=list)
    tainted_sources: list[str] = Field(default_factory=list)
    source_trust_tier: str = "trusted"


class BreakerStateSnapshot(BaseModel):
    run_id: str
    step_count: int = 0
    total_cost_usd: float = 0.0
    args_hash: str = ""
    normalized_hash: str = ""
    repeat_count: int = 0
    jitter_repeat_count: int = 0
    ping_pong_detected: bool = False
    tripped: bool = False
    reason_codes: list[str] = Field(default_factory=list)


class GatewayDecisionEvent(BaseModel):
    event_id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    run_id: str
    boundary: str
    target: str
    decision: Decision
    reason_codes: list[str] = Field(default_factory=list)
    tainted: bool = False
    risk_score: int = 0
    latency_ms: float = 0.0
    estimated_cost_usd: float = 0.0
    args_hash: str = ""
    findings: list[ScanFinding] = Field(default_factory=list)
    breaker_state: BreakerStateSnapshot | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class RetrievalCheckResponse(BaseModel):
    run_id: str
    query: str
    allowed_chunks: list[dict[str, Any]] = Field(default_factory=list)
    quarantined_chunks: list[dict[str, Any]] = Field(default_factory=list)
    denied_chunks: list[dict[str, Any]] = Field(default_factory=list)
    tainted: bool = False
    latency_ms: float = 0.0
    events: list[GatewayDecisionEvent] = Field(default_factory=list)


class LatencyStats(BaseModel):
    count: int = 0
    min_ms: float = 0.0
    p50_ms: float = 0.0
    p95_ms: float = 0.0
    p99_ms: float = 0.0
    max_ms: float = 0.0
    mean_ms: float = 0.0


class BenchmarkScenarioResult(BaseModel):
    scenario_id: str
    title: str
    passed: bool
    summary: str
    metrics: dict[str, Any] = Field(default_factory=dict)
    latency: LatencyStats = Field(default_factory=LatencyStats)
    details: dict[str, Any] = Field(default_factory=dict)


class BenchmarkReport(BaseModel):
    schema_version: str = "0.3.0"
    generated_at: str = Field(default_factory=utc_now_iso)
    environment: dict[str, str] = Field(default_factory=dict)
    overall_passed: bool = False
    cold_start_ms: float = 0.0
    warm_latency: LatencyStats = Field(default_factory=LatencyStats)
    overall_latency: LatencyStats = Field(default_factory=LatencyStats)
    audit_chain_valid: bool = False
    rate_limit_checks: dict[str, Any] = Field(default_factory=dict)
    adapter_contract_passed: bool = False
    headline_metrics: dict[str, Any] = Field(default_factory=dict)
    scenarios: list[BenchmarkScenarioResult] = Field(default_factory=list)
    events: list[GatewayDecisionEvent] = Field(default_factory=list)
    index_diff: dict[str, Any] = Field(default_factory=dict)
