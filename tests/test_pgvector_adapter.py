"""Contract and optional live integration tests for SQLiteManifestStore and PgVectorManifestAdapter."""

from __future__ import annotations

import os
import uuid
from pathlib import Path

import pytest

from raggate_shield.manifest import build_manifest_from_dir
from raggate_shield.manifest_store import ManifestStore, PgVectorManifestAdapter, SQLiteManifestStore, diff_manifests
from raggate_shield.models import ManifestEntry

ROOT = Path(__file__).resolve().parents[1]
CORPUS_V1 = ROOT / "fixtures" / "corpus_v1"
CORPUS_V2 = ROOT / "fixtures" / "corpus_v2_mutated"


def _exercise_manifest_contract(store: ManifestStore) -> dict[str, list[str]]:
    m1 = build_manifest_from_dir(CORPUS_V1)
    m2 = build_manifest_from_dir(CORPUS_V2, previous_manifest=m1)

    store.save_manifest(m1, manifest_id="v1")
    store.save_manifest(m2, manifest_id="v2")

    loaded_v1 = store.load_manifest("v1")
    loaded_v2 = store.load_manifest("v2")
    assert loaded_v1 is not None and len(loaded_v1.entries) == 5
    assert loaded_v2 is not None and len(loaded_v2.entries) == 6
    assert len(store.list_entries("v2", include_deleted=False)) == 5

    adapter_diff = store.diff("v1", "v2")
    canonical_diff = diff_manifests(m1, m2)
    assert adapter_diff == canonical_diff
    assert adapter_diff["added"] == ["incident_response_2026.md"]
    assert adapter_diff["deleted"] == ["legacy_vpn_guide.md"]
    assert set(adapter_diff["modified"]) == {"retention_policy.md", "security_runbook.md"}
    assert set(adapter_diff["unchanged"]) == {"architecture_overview.md", "billing_faq.md"}

    # Upsert + soft-delete + hard-delete contract
    store.upsert_entry(
        ManifestEntry(source_id="extra.md", sha256="abc123", updated_at="2026-03-01T00:00:00Z", chunk_count=1),
        manifest_id="v2",
    )
    assert store.delete_entry("extra.md", manifest_id="v2", soft=True) is True
    active_ids = {e.source_id for e in store.list_entries("v2", include_deleted=False)}
    all_ids = {e.source_id for e in store.list_entries("v2", include_deleted=True)}
    assert "extra.md" not in active_ids
    assert "extra.md" in all_ids

    assert store.delete_entry("extra.md", manifest_id="v2", soft=False) is True
    assert "extra.md" not in {e.source_id for e in store.list_entries("v2", include_deleted=True)}
    return adapter_diff


def test_sqlite_manifest_store_contract(tmp_path: Path) -> None:
    store = SQLiteManifestStore(tmp_path / "manifests.db")
    try:
        assert isinstance(store, ManifestStore)
        _exercise_manifest_contract(store)
    finally:
        store.close()


@pytest.mark.skipif(
    not os.getenv("RAGGATE_PG_DSN"),
    reason="RAGGATE_PG_DSN is not set; skipping live PostgreSQL/pgvector integration test.",
)
def test_pgvector_manifest_adapter_live_integration() -> None:
    dsn = os.environ["RAGGATE_PG_DSN"]
    prefix = f"raggate_test_{uuid.uuid4().hex[:8]}"
    adapter = PgVectorManifestAdapter(dsn=dsn, table_prefix=prefix, enable_pgvector_extension=True)
    try:
        assert isinstance(adapter, ManifestStore)
        _exercise_manifest_contract(adapter)
    finally:
        with adapter._conn.cursor() as cur:
            cur.execute(f"DROP TABLE IF EXISTS {prefix}_manifest_entries")
            cur.execute(f"DROP TABLE IF EXISTS {prefix}_manifests")
        adapter.close()
