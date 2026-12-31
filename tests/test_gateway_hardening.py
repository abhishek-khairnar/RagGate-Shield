"""Tests for v0.3.0 gateway hardening: redaction, hash-chained audit logs, rate limiting, payload caps, and /metrics."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from raggate_shield.config import Settings
from raggate_shield.gateway import create_app
from raggate_shield.storage import REDACTED_MARKER, AuditStorage, redact_sensitive, verify_jsonl_chain

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "policies" / "default_policy.json"


def _make_cfg(tmp_path: Path, **overrides: object) -> Settings:
    data: dict[str, object] = {
        "chroma_dir": tmp_path / "chroma",
        "policy_path": POLICY_PATH,
        "db_path": tmp_path / "audit.db",
        "jsonl_path": tmp_path / "events.jsonl",
        "artifacts_dir": tmp_path / "artifacts",
        "web_dir": ROOT / "web",
    }
    data.update(overrides)
    return Settings.from_env(data)


def test_sensitive_arg_redaction_in_events_and_approvals(tmp_path: Path) -> None:
    nested = {
        "api_key": "sk-super-secret",
        "headers": {"Authorization": "Bearer abcdef1234567890", "X-Custom": "ok"},
        "nested": {"password": "hunter2", "safe": "value"},
    }
    cleaned = redact_sensitive(nested)
    assert cleaned["api_key"] == REDACTED_MARKER
    assert cleaned["headers"]["Authorization"] == REDACTED_MARKER
    assert cleaned["headers"]["X-Custom"] == "ok"
    assert cleaned["nested"]["password"] == REDACTED_MARKER
    assert cleaned["nested"]["safe"] == "value"

    cfg = _make_cfg(tmp_path)
    client = TestClient(create_app(cfg))
    resp = client.post(
        "/api/proxy/tool-call",
        json={
            "run_id": "redact-run",
            "tool_name": "send_email",
            "args": {
                "to": "ops@company.example",
                "api_key": "sk-never-persist-me",
                "note": "Authorization header was Bearer verylongsecret999",
            },
        },
    )
    assert resp.status_code == 200
    approval_id = resp.json()["metadata"]["approval_id"]

    # Neither JSONL log nor SQLite approval record may contain raw secrets.
    raw_jsonl = cfg.jsonl_path.read_text(encoding="utf-8")
    assert "sk-never-persist-me" not in raw_jsonl
    assert "verylongsecret999" not in raw_jsonl
    assert REDACTED_MARKER in raw_jsonl

    apr = client.get("/v1/approvals").json()["approvals"]
    target = next(a for a in apr if a["approval_id"] == approval_id)
    assert target["args"]["api_key"] == REDACTED_MARKER
    assert "verylongsecret999" not in target["args"]["note"]


def test_hash_chain_detects_tampering_and_truncation(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, hash_chain_enabled=True)
    client = TestClient(create_app(cfg))
    for i in range(3):
        assert client.post("/api/scan", json={"text": f"clean text {i}", "source_id": f"doc_{i}.md"}).status_code == 200

    ok = verify_jsonl_chain(cfg.jsonl_path)
    assert ok["valid"] is True
    assert ok["total_entries"] == 3
    assert ok["head_hash"] is not None

    # Verify HTTP endpoint reports valid chain.
    verify_resp = client.get("/api/audit-log/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True

    # Tamper with line 2 content.
    lines = cfg.jsonl_path.read_text(encoding="utf-8").splitlines()
    obj = json.loads(lines[1])
    obj["risk_score"] = 99
    tampered = tmp_path / "tampered.jsonl"
    tampered.write_text("\n".join([lines[0], json.dumps(obj), lines[2]]) + "\n", encoding="utf-8")
    res_tamper = verify_jsonl_chain(tampered)
    assert res_tamper["valid"] is False
    assert res_tamper["broken_at_line"] == 2

    # Truncate (delete) line 1.
    truncated = tmp_path / "truncated.jsonl"
    truncated.write_text("\n".join([lines[1], lines[2]]) + "\n", encoding="utf-8")
    res_trunc = verify_jsonl_chain(truncated)
    assert res_trunc["valid"] is False
    assert res_trunc["broken_at_line"] == 1

    # Re-opening AuditStorage resumes the existing valid chain seamlessly.
    reopened = AuditStorage(cfg.db_path, cfg.jsonl_path, enable_hash_chain=True)
    try:
        from raggate_shield.models import Decision, GatewayDecisionEvent

        reopened.record(
            GatewayDecisionEvent(
                event_id="resume_001",
                run_id="r",
                boundary="retrieval",
                target="doc_3.md",
                decision=Decision.ALLOW,
            )
        )
        assert reopened.verify_log()["valid"] is True
        assert reopened.verify_log()["total_entries"] == 4
    finally:
        reopened.close()


def test_rate_limiting_payload_size_and_metrics(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, rate_limit_per_min=2, rate_limit_window_s=60, max_payload_bytes=512)
    client = TestClient(create_app(cfg))

    # Payload exceeding 512 bytes returns HTTP 413.
    big = client.post("/api/scan", json={"text": "x" * 1024})
    assert big.status_code == 413

    # First two calls allowed; third call hits HTTP 429.
    assert client.post("/api/scan", json={"text": "ok 1"}).status_code == 200
    assert client.post("/api/scan", json={"text": "ok 2"}).status_code == 200
    limited = client.post("/api/scan", json={"text": "ok 3"})
    assert limited.status_code == 429
    assert "retry-after" in {k.lower() for k in limited.headers.keys()}

    # /api/health bypasses rate limit.
    assert client.get("/api/health").status_code == 200

    # /metrics exposes Prometheus text format (new client with generous limit to test /metrics directly).
    metrics_cfg = _make_cfg(tmp_path / "m", rate_limit_per_min=50)
    mc = TestClient(create_app(metrics_cfg))
    mc.post("/api/scan", json={"text": "hello"})
    m_resp = mc.get("/metrics")
    assert m_resp.status_code == 200
    text = m_resp.text
    assert 'raggate_info{version="0.3.0"' in text
    assert 'raggate_events_total{decision="allow"} 1' in text
    assert "raggate_rate_limit_rejections_total 0" in text
    assert "raggate_payload_rejections_total 0" in text
