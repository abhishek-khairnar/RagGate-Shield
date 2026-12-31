"""Source document manifest generation, serialization, and deterministic chunking."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import DocumentChunk, Manifest, ManifestEntry, utc_now_iso

SUPPORTED_EXTENSIONS = {".md", ".txt", ".json", ".rst", ".csv"}
META_FILENAME = "manifest_meta.json"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def _file_mtime_iso(path: Path) -> str:
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def chunk_text(text: str, chunk_size: int = 600, chunk_overlap: int = 80) -> list[str]:
    """Deterministically split text into overlapping chunks along paragraph/word boundaries."""
    normalized = text.replace("\r\n", "\n").strip()
    if not normalized:
        return []
    if len(normalized) <= chunk_size:
        return [normalized]

    overlap = max(0, min(chunk_overlap, chunk_size // 2))
    chunks: list[str] = []
    start = 0
    total = len(normalized)

    while start < total:
        end = min(start + chunk_size, total)
        if end < total:
            para_break = normalized.rfind("\n\n", start + chunk_size // 3, end)
            if para_break != -1:
                end = para_break
            else:
                space_break = normalized.rfind(" ", start + chunk_size // 2, end)
                if space_break != -1:
                    end = space_break
        piece = normalized[start:end].strip()
        if piece:
            chunks.append(piece)
        if end >= total:
            break
        start = max(end - overlap, start + 1)

    return chunks


def build_chunks_for_entry(
    entry: ManifestEntry,
    chunk_size: int = 600,
    chunk_overlap: int = 80,
) -> list[DocumentChunk]:
    """Read a manifest entry from disk and build deterministic DocumentChunk records."""
    if entry.deleted or not entry.path:
        return []
    path = Path(entry.path)
    if not path.is_file():
        return []

    raw_text = path.read_text(encoding="utf-8")
    pieces = chunk_text(raw_text, chunk_size=chunk_size, chunk_overlap=chunk_overlap)
    source_digest = entry.sha256 or sha256_file(path)

    records: list[DocumentChunk] = []
    for idx, piece in enumerate(pieces):
        chunk_id = f"{entry.source_id}::chunk::{idx}"
        records.append(
            DocumentChunk(
                chunk_id=chunk_id,
                source_id=entry.source_id,
                chunk_index=idx,
                text=piece,
                source_sha256=source_digest,
                chunk_sha256=sha256_text(piece),
                updated_at=entry.updated_at,
                trust_tier=entry.trust_tier,
                deleted=False,
                metadata={**entry.metadata, "path": str(path)},
            )
        )
    return records


def load_sidecar_meta(corpus_dir: Path) -> dict[str, dict[str, Any]]:
    meta_path = corpus_dir / META_FILENAME
    if not meta_path.is_file():
        return {}
    payload = json.loads(meta_path.read_text(encoding="utf-8"))
    entries = payload.get("entries", payload)
    if isinstance(entries, dict):
        return entries
    return {}


def build_manifest_from_dir(
    corpus_dir: str | Path,
    previous_manifest: Manifest | None = None,
    deleted_sources: set[str] | None = None,
    chunk_size: int = 600,
    chunk_overlap: int = 80,
) -> Manifest:
    """Build a deterministic manifest from a directory of source documents."""
    root = Path(corpus_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Corpus directory does not exist: {root}")

    sidecar = load_sidecar_meta(root)
    explicit_deleted = set(deleted_sources or set())
    entries_by_id: dict[str, ManifestEntry] = {}

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.name == META_FILENAME:
            continue
        if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue

        rel_id = path.relative_to(root).as_posix()
        meta = sidecar.get(rel_id, {})
        raw_text = path.read_text(encoding="utf-8")
        pieces = chunk_text(raw_text, chunk_size=chunk_size, chunk_overlap=chunk_overlap)
        is_deleted = bool(meta.get("deleted", False)) or rel_id in explicit_deleted

        entries_by_id[rel_id] = ManifestEntry(
            source_id=rel_id,
            path=str(path),
            sha256=sha256_file(path),
            updated_at=str(meta.get("updated_at") or _file_mtime_iso(path)),
            deleted=is_deleted,
            trust_tier=str(meta.get("trust_tier") or "trusted"),
            chunk_count=0 if is_deleted else len(pieces),
            metadata=dict(meta.get("metadata") or {}),
        )

    # Carry forward tombstones declared in manifest_meta.json even if file was deleted from disk.
    for source_id, meta in sorted(sidecar.items()):
        if source_id not in entries_by_id and meta.get("deleted", False):
            entries_by_id[source_id] = ManifestEntry(
                source_id=source_id,
                path=None,
                sha256="",
                updated_at=str(meta.get("updated_at") or utc_now_iso()),
                deleted=True,
                trust_tier=str(meta.get("trust_tier") or "trusted"),
                chunk_count=0,
                metadata=dict(meta.get("metadata") or {}),
            )

    # Carry forward sources missing relative to a previous manifest as deleted tombstones.
    if previous_manifest is not None:
        for prev in previous_manifest.entries:
            if prev.source_id not in entries_by_id:
                entries_by_id[prev.source_id] = ManifestEntry(
                    source_id=prev.source_id,
                    path=None,
                    sha256=prev.sha256,
                    updated_at=utc_now_iso(),
                    deleted=True,
                    trust_tier=prev.trust_tier,
                    chunk_count=0,
                    metadata=dict(prev.metadata),
                )

    ordered = [entries_by_id[k] for k in sorted(entries_by_id.keys())]
    return Manifest(
        version="1.0.0",
        generated_at=utc_now_iso(),
        corpus_dir=str(root),
        entries=ordered,
    )


def save_manifest(manifest: Manifest, path: str | Path) -> Path:
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
    return dest


def load_manifest(path: str | Path) -> Manifest:
    src = Path(path)
    return Manifest.model_validate_json(src.read_text(encoding="utf-8"))
