"""Tests for manifest generation, ChromaDB storage, and IndexAuditor drift detection & repair."""

from __future__ import annotations

from pathlib import Path

from raggate_shield.auditor import IndexAuditor
from raggate_shield.chroma_store import ChromaStore
from raggate_shield.manifest import (
    build_chunks_for_entry,
    build_manifest_from_dir,
    load_manifest,
    save_manifest,
)
from raggate_shield.models import DocumentChunk

ROOT = Path(__file__).resolve().parents[1]
CORPUS_V1 = ROOT / "fixtures" / "corpus_v1"
CORPUS_V2 = ROOT / "fixtures" / "corpus_v2_mutated"


def _index_all(store: ChromaStore, manifest) -> int:
    chunks: list[DocumentChunk] = []
    for entry in manifest.entries:
        chunks.extend(build_chunks_for_entry(entry))
    return store.upsert_chunks(chunks)


def test_manifest_roundtrip_and_tombstones(tmp_path: Path) -> None:
    m1 = build_manifest_from_dir(CORPUS_V1)
    assert len(m1.entries) == 5
    saved = save_manifest(m1, tmp_path / "manifest_v1.json")
    loaded = load_manifest(saved)
    assert [e.source_id for e in loaded.entries] == [e.source_id for e in m1.entries]

    m2 = build_manifest_from_dir(CORPUS_V2, previous_manifest=m1)
    by_id = m2.by_source_id()
    assert by_id["legacy_vpn_guide.md"].deleted is True
    assert by_id["incident_response_2026.md"].deleted is False
    assert by_id["security_runbook.md"].sha256 != m1.by_source_id()["security_runbook.md"].sha256


def test_auditor_detects_all_drift_types_and_repairs_cleanly(tmp_path: Path) -> None:
    store = ChromaStore(tmp_path / "chroma", collection_name="test_sync")
    m1 = build_manifest_from_dir(CORPUS_V1)
    _index_all(store, m1)

    auditor = IndexAuditor(store)
    baseline = auditor.audit(m1, dry_run=True)
    assert baseline.total_drift == 0
    assert baseline.dry_run is True

    # Inject duplicate chunk under non-canonical ID.
    billing = store.get_chunks_for_source("billing_faq.md")[0]
    store.upsert_chunks(
        [
            DocumentChunk(
                chunk_id="billing_faq.md::dup_001",
                source_id="billing_faq.md",
                chunk_index=int(billing["metadata"]["chunk_index"]),
                text=billing["text"],
                source_sha256=str(billing["metadata"]["source_sha256"]),
                chunk_sha256=str(billing["metadata"]["chunk_sha256"]),
                updated_at=str(billing["metadata"]["updated_at"]),
                trust_tier="trusted",
            )
        ]
    )

    m2 = build_manifest_from_dir(CORPUS_V2, previous_manifest=m1)
    dry_report = auditor.audit(m2, dry_run=True)
    assert dry_report.counts["stale"] >= 2
    assert dry_report.counts["orphaned"] >= 1
    assert dry_report.counts["duplicate"] == 1
    assert dry_report.counts["missing"] >= 1
    # Dry-run must NOT mutate ChromaDB.
    assert len(store.get_chunks_for_source("legacy_vpn_guide.md")) >= 1

    # Repair must remove orphans/duplicates/stale and upsert missing/changed.
    repair_report = auditor.audit(m2, repair=True)
    assert repair_report.repaired is True
    assert len(repair_report.actions_taken) >= 4

    # Follow-up dry-run must report zero drift.
    post_report = auditor.audit(m2, dry_run=True)
    assert post_report.total_drift == 0
    assert store.get_chunks_for_source("legacy_vpn_guide.md") == []
    assert len(store.get_chunks_for_source("incident_response_2026.md")) >= 1
    assert len(store.get_chunks_for_source("billing_faq.md")) == 1


def test_chroma_store_explicit_where_filters(tmp_path: Path) -> None:
    store = ChromaStore(tmp_path / "chroma_where", collection_name="where_test")
    m1 = build_manifest_from_dir(CORPUS_V1)
    _index_all(store, m1)

    hits = store.query("retention audit logs", top_k=2, where={"source_id": "retention_policy.md"})
    assert hits
    assert all(h["source_id"] == "retention_policy.md" for h in hits)

    active = store.get_active_chunks(trust_tier="trusted")
    assert len(active) == store.count()
