"""Tests for persistent human-in-the-loop approvals, optional X-RagGate-Key auth, SDK wrapper, and manifest adapters."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from raggate_shield.config import Settings
from raggate_shield.gateway import RagGateGateway, create_app, load_policy
from raggate_shield.manifest import build_manifest_from_dir
from raggate_shield.manifest_store import PgVectorManifestAdapter, SQLiteManifestStore
from raggate_shield.sdk import ToolCallBlockedError, dispatch_openai_tool_calls, guard_tool_call
from raggate_shield.storage import AuditStorage

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "policies" / "default_policy.json"


def _settings(tmp_path: Path, api_key: str | None = None) -> Settings:
    return Settings.from_env(
        {
            "chroma_dir": tmp_path / "chroma",
            "policy_path": POLICY_PATH,
            "db_path": tmp_path / "audit.db",
            "jsonl_path": tmp_path / "events.jsonl",
            "artifacts_dir": tmp_path / "artifacts",
            "web_dir": ROOT / "web",
            "api_key": api_key,
        }
    )


def test_approval_lifecycle_persistence(tmp_path: Path) -> None:
    cfg = _settings(tmp_path)
    app = create_app(cfg)
    client = TestClient(app)

    # Clean send_email triggers require_approval and persists a pending approval.
    res = client.post(
        "/api/proxy/tool-call",
        json={
            "run_id": "apr-run-1",
            "tool_name": "send_email",
            "args": {"to": "ops@company.example", "subject": "Digest", "body": "All checks green."},
            "estimated_cost_usd": 0.003,
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["decision"] == "require_approval"
    approval_id = body["metadata"]["approval_id"]
    assert approval_id.startswith("apr_")

    listed = client.get("/v1/approvals?status=pending")
    assert listed.status_code == 200
    assert listed.json()["pending_count"] == 1
    assert listed.json()["approvals"][0]["approval_id"] == approval_id

    decided = client.post(
        f"/v1/approvals/{approval_id}/decide",
        json={"decision": "approved", "reviewer": "alice", "reviewer_note": "Verified recipient."},
    )
    assert decided.status_code == 200
    payload = decided.json()
    assert payload["status"] == "approved"
    assert payload["reviewer"] == "alice"
    assert payload["reviewer_note"] == "Verified recipient."
    assert payload["decided_at"] is not None

    # Confirm approval state survives opening a new AuditStorage connection on the same SQLite file.
    reopened = AuditStorage(cfg.db_path, cfg.jsonl_path)
    try:
        persisted = reopened.get_approval(approval_id)
        assert persisted is not None
        assert persisted.status.value == "approved"
    finally:
        reopened.close()

    # Unknown approval returns 404.
    assert client.post("/v1/approvals/apr_missing/decide", json={"decision": "rejected"}).status_code == 404


def test_optional_api_key_auth_protects_mutating_routes(tmp_path: Path) -> None:
    cfg = _settings(tmp_path, api_key="secret-test-key-42")
    client = TestClient(create_app(cfg))

    # Public read-only health check remains accessible.
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["auth_enabled"] is True

    # Mutating routes reject missing or wrong header.
    assert client.post("/api/scan", json={"text": "hello"}).status_code == 401
    assert client.post("/api/scan", headers={"X-RagGate-Key": "wrong"}, json={"text": "hello"}).status_code == 401
    assert client.post("/api/proxy/tool-call", json={"tool_name": "search_docs", "args": {}}).status_code == 401
    assert client.post("/v1/approvals/apr_x/decide", json={"decision": "rejected"}).status_code == 401

    # Valid header succeeds.
    ok = client.post("/api/scan", headers={"X-RagGate-Key": "secret-test-key-42"}, json={"text": "hello"})
    assert ok.status_code == 200
    assert ok.json()["scan"]["decision"] == "allow"


def test_guard_tool_call_and_openai_dispatcher(tmp_path: Path) -> None:
    policy = load_policy(POLICY_PATH)
    storage = AuditStorage(tmp_path / "sdk.db", tmp_path / "sdk.jsonl")
    gateway = RagGateGateway(policy=policy, storage=storage, settings=_settings(tmp_path))

    try:
        @guard_tool_call(gateway, tool_name="search_docs", run_id="sdk-1", estimated_cost_usd=0.01)
        def search_docs(query: str) -> str:
            return f"Result for {query}"

        assert search_docs(query="retention") == "Result for retention"

        @guard_tool_call(gateway, tool_name="exec_shell", run_id="sdk-1")
        def run_cmd(command: str) -> str:
            return f"EXECUTED:{command}"

        with pytest.raises(ToolCallBlockedError):
            run_cmd(command="whoami")

        tool_messages = dispatch_openai_tool_calls(
            gateway,
            tool_calls=[
                {"id": "c1", "type": "function", "function": {"name": "search_docs", "arguments": json.dumps({"query": "billing"})}},
                {"id": "c2", "type": "function", "function": {"name": "exec_shell", "arguments": json.dumps({"command": "id"})}},
            ],
            registry={"search_docs": lambda query: f"doc:{query}"},
            run_id="openai-1",
        )
        assert len(tool_messages) == 2
        assert tool_messages[0]["content"] == "doc:billing"
        blocked_payload = json.loads(tool_messages[1]["content"])
        assert blocked_payload["blocked"] is True
        assert blocked_payload["decision"] == "deny"
    finally:
        storage.close()


def test_sqlite_manifest_store_and_optional_pgvector_error(tmp_path: Path) -> None:
    store = SQLiteManifestStore(tmp_path / "manifests.db")
    try:
        manifest = build_manifest_from_dir(ROOT / "fixtures" / "corpus_v1")
        store.save_manifest(manifest, manifest_id="v1")
        loaded = store.load_manifest("v1")
        assert loaded is not None
        assert len(loaded.entries) == 5
        assert len(store.list_entries("v1", include_deleted=False)) == 5
    finally:
        store.close()

    # PgVector adapter cleanly raises RuntimeError if psycopg is not installed.
    try:
        import psycopg  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        with pytest.raises(RuntimeError, match="psycopg"):
            PgVectorManifestAdapter("postgresql://localhost/nonexistent")
