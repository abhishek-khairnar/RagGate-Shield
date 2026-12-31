"""Reconciles a source document manifest against a ChromaDB collection."""

from __future__ import annotations

import time
from collections import defaultdict
from datetime import datetime
from typing import Any

from .chroma_store import ChromaStore
from .manifest import build_chunks_for_entry
from .models import AuditReport, DriftItem, DriftType, Manifest, ManifestEntry


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _is_canonical_id(chunk_id: str, source_id: str, chunk_index: int) -> bool:
    return chunk_id == f"{source_id}::chunk::{chunk_index}"


class IndexAuditor:
    """Detects and safely repairs stale, orphaned, duplicate, and missing chunks in ChromaDB."""

    def __init__(
        self,
        store: ChromaStore,
        chunk_size: int = 600,
        chunk_overlap: int = 80,
    ) -> None:
        self.store = store
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap

    def _compute_drift(
        self,
        manifest: Manifest,
        indexed_chunks: list[dict[str, Any]],
    ) -> tuple[list[DriftItem], list[DriftItem], list[DriftItem], list[DriftItem], dict[str, ManifestEntry]]:
        manifest_map = manifest.by_source_id()
        by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for rec in indexed_chunks:
            source_id = str(rec["metadata"].get("source_id") or "")
            by_source[source_id].append(rec)

        stale: list[DriftItem] = []
        orphaned: list[DriftItem] = []
        duplicate: list[DriftItem] = []
        missing: list[DriftItem] = []

        # 1. Inspect every indexed source against the manifest.
        for source_id in sorted(by_source.keys()):
            chunks = by_source[source_id]
            entry = manifest_map.get(source_id)

            # Orphaned: source absent from manifest or marked deleted.
            if entry is None or entry.deleted:
                reason = (
                    "Source marked deleted in manifest but chunk remains indexed (zombie chunk)."
                    if entry is not None and entry.deleted
                    else "Source does not exist in manifest."
                )
                for rec in sorted(chunks, key=lambda r: r["chunk_id"]):
                    orphaned.append(
                        DriftItem(
                            drift_type=DriftType.ORPHANED,
                            source_id=source_id,
                            chunk_id=rec["chunk_id"],
                            reason=reason,
                            manifest_sha256=entry.sha256 if entry else None,
                            index_sha256=str(rec["metadata"].get("source_sha256") or ""),
                            manifest_updated_at=entry.updated_at if entry else None,
                            index_updated_at=str(rec["metadata"].get("updated_at") or ""),
                        )
                    )
                continue

            # Duplicate: repeated (source_id, chunk_index) or identical (source_id, chunk_sha256).
            groups_by_key: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
            seen_ids_flagged: set[str] = set()
            for rec in chunks:
                meta = rec["metadata"]
                c_sha = str(meta.get("chunk_sha256") or "")
                c_idx = int(meta.get("chunk_index", -1))
                if c_sha:
                    groups_by_key[("sha", c_sha)].append(rec)
                if c_idx >= 0:
                    groups_by_key[("idx", str(c_idx))].append(rec)

            for (kind, key_val), group in sorted(groups_by_key.items()):
                if len(group) <= 1:
                    continue
                # Prefer keeping canonical ID, then lexicographically first.
                ordered = sorted(
                    group,
                    key=lambda r: (
                        0 if _is_canonical_id(r["chunk_id"], source_id, int(r["metadata"].get("chunk_index", -1))) else 1,
                        r["chunk_id"],
                    ),
                )
                extras = [r for r in ordered[1:] if r["chunk_id"] not in seen_ids_flagged]
                for extra in extras:
                    seen_ids_flagged.add(extra["chunk_id"])
                    duplicate.append(
                        DriftItem(
                            drift_type=DriftType.DUPLICATE,
                            source_id=source_id,
                            chunk_id=extra["chunk_id"],
                            reason=f"Duplicate chunk detected by {'content digest' if kind == 'sha' else 'chunk_index'}={key_val}; canonical copy is {ordered[0]['chunk_id']}.",
                            manifest_sha256=entry.sha256,
                            index_sha256=str(extra["metadata"].get("source_sha256") or ""),
                            duplicate_chunk_ids=[r["chunk_id"] for r in ordered],
                        )
                    )

            # Stale: source_sha256 mismatch, older updated_at, or leftover extra chunk_index.
            manifest_ts = _parse_iso(entry.updated_at)
            expected_indices = set(range(entry.chunk_count)) if entry.chunk_count > 0 else set()

            for rec in sorted(chunks, key=lambda r: r["chunk_id"]):
                if rec["chunk_id"] in seen_ids_flagged:
                    continue
                meta = rec["metadata"]
                idx_sha = str(meta.get("source_sha256") or "")
                idx_ts_str = str(meta.get("updated_at") or "")
                idx_ts = _parse_iso(idx_ts_str)
                chunk_idx = int(meta.get("chunk_index", 0))

                if entry.sha256 and idx_sha != entry.sha256:
                    stale.append(
                        DriftItem(
                            drift_type=DriftType.STALE,
                            source_id=source_id,
                            chunk_id=rec["chunk_id"],
                            reason="Indexed source_sha256 differs from current manifest digest.",
                            manifest_sha256=entry.sha256,
                            index_sha256=idx_sha,
                            manifest_updated_at=entry.updated_at,
                            index_updated_at=idx_ts_str,
                        )
                    )
                elif manifest_ts and idx_ts and idx_ts < manifest_ts:
                    stale.append(
                        DriftItem(
                            drift_type=DriftType.STALE,
                            source_id=source_id,
                            chunk_id=rec["chunk_id"],
                            reason="Indexed updated_at timestamp is older than manifest updated_at.",
                            manifest_sha256=entry.sha256,
                            index_sha256=idx_sha,
                            manifest_updated_at=entry.updated_at,
                            index_updated_at=idx_ts_str,
                        )
                    )
                elif expected_indices and chunk_idx not in expected_indices:
                    stale.append(
                        DriftItem(
                            drift_type=DriftType.STALE,
                            source_id=source_id,
                            chunk_id=rec["chunk_id"],
                            reason=f"Leftover chunk_index={chunk_idx} exceeds current manifest chunk_count={entry.chunk_count}.",
                            manifest_sha256=entry.sha256,
                            index_sha256=idx_sha,
                            manifest_updated_at=entry.updated_at,
                            index_updated_at=idx_ts_str,
                        )
                    )

        # 2. Check active manifest entries for missing chunks.
        for source_id in sorted(manifest_map.keys()):
            entry = manifest_map[source_id]
            if entry.deleted:
                continue
            indexed = by_source.get(source_id, [])
            if not indexed:
                missing.append(
                    DriftItem(
                        drift_type=DriftType.MISSING,
                        source_id=source_id,
                        chunk_id=None,
                        reason="Active manifest source has zero indexed chunks in ChromaDB.",
                        manifest_sha256=entry.sha256,
                        manifest_updated_at=entry.updated_at,
                    )
                )
            elif entry.chunk_count > 0:
                present_indices = {int(r["metadata"].get("chunk_index", -1)) for r in indexed}
                for expected_idx in range(entry.chunk_count):
                    if expected_idx not in present_indices:
                        missing.append(
                            DriftItem(
                                drift_type=DriftType.MISSING,
                                source_id=source_id,
                                chunk_id=f"{source_id}::chunk::{expected_idx}",
                                reason=f"Expected chunk_index={expected_idx} is missing from ChromaDB.",
                                manifest_sha256=entry.sha256,
                                manifest_updated_at=entry.updated_at,
                            )
                        )

        return stale, orphaned, duplicate, missing, manifest_map

    def audit(
        self,
        manifest: Manifest,
        dry_run: bool = True,
        repair: bool = False,
    ) -> AuditReport:
        start = time.perf_counter()
        if repair:
            dry_run = False

        indexed = self.store.get_all_chunks()
        stale, orphaned, duplicate, missing, manifest_map = self._compute_drift(manifest, indexed)
        actions: list[str] = []

        if repair:
            # 1. Remove orphaned chunks via explicit ChromaDB `where` filters per source_id.
            orphan_sources = sorted({item.source_id for item in orphaned})
            for source_id in orphan_sources:
                removed = self.store.delete_by_source(source_id)
                if removed:
                    actions.append(f"Deleted {removed} orphaned chunk(s) for source_id='{source_id}' using where filter.")

            # 2. Remove duplicate extra chunk IDs.
            dup_ids = sorted({item.chunk_id for item in duplicate if item.chunk_id})
            if dup_ids:
                self.store.delete_by_ids(dup_ids)
                actions.append(f"Deleted {len(dup_ids)} duplicate chunk(s): {', '.join(dup_ids)}.")

            # 3. Safely replace stale sources (delete old chunks via where filter, then upsert fresh chunks).
            stale_sources = sorted({item.source_id for item in stale})
            missing_sources = sorted({item.source_id for item in missing})
            upsert_targets = sorted(set(stale_sources) | set(missing_sources))

            for source_id in stale_sources:
                removed = self.store.delete_by_source(source_id)
                if removed:
                    actions.append(f"Purged {removed} stale chunk(s) for source_id='{source_id}'.")

            for source_id in upsert_targets:
                entry = manifest_map.get(source_id)
                if entry is None or entry.deleted:
                    continue
                fresh_chunks = build_chunks_for_entry(
                    entry,
                    chunk_size=self.chunk_size,
                    chunk_overlap=self.chunk_overlap,
                )
                if fresh_chunks:
                    count = self.store.upsert_chunks(fresh_chunks)
                    actions.append(f"Upserted {count} fresh chunk(s) for source_id='{source_id}'.")

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        active_sources = sum(1 for e in manifest.entries if not e.deleted)
        return AuditReport(
            collection_name=self.store.collection_name,
            dry_run=dry_run,
            repaired=repair,
            total_manifest_sources=len(manifest.entries),
            active_manifest_sources=active_sources,
            total_index_chunks=len(indexed),
            counts={
                "stale": len(stale),
                "orphaned": len(orphaned),
                "duplicate": len(duplicate),
                "missing": len(missing),
                "total": len(stale) + len(orphaned) + len(duplicate) + len(missing),
            },
            stale=stale,
            orphaned=orphaned,
            duplicate=duplicate,
            missing=missing,
            actions_taken=actions,
            latency_ms=round(elapsed_ms, 3),
        )
