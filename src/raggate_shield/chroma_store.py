"""ChromaDB PersistentClient wrapper with explicit `where` filters and offline deterministic embeddings."""

from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path
from typing import Any

import chromadb
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings, Space
from chromadb.utils.embedding_functions import register_embedding_function

from .models import DocumentChunk

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_]+")


@register_embedding_function
class DeterministicHashEmbedding(EmbeddingFunction[Documents]):
    """Offline, zero-download deterministic feature-hash embedding for local ChromaDB collections."""

    def __init__(self, dim: int = 128) -> None:
        self.dim = int(dim)

    def __call__(self, input: Documents) -> Embeddings:
        vectors: list[list[float]] = []
        for text in input:
            vec = [0.0] * self.dim
            tokens = _TOKEN_RE.findall((text or "").lower())
            if not tokens:
                vec[0] = 1.0
            else:
                for tok in tokens:
                    digest = hashlib.sha256(tok.encode("utf-8")).digest()
                    idx = int.from_bytes(digest[:4], "little") % self.dim
                    sign = 1.0 if (digest[4] & 1) == 0 else -1.0
                    vec[idx] += sign
                norm = math.sqrt(sum(v * v for v in vec)) or 1.0
                vec = [v / norm for v in vec]
            vectors.append(vec)
        return vectors

    @staticmethod
    def name() -> str:
        return "raggate_deterministic_hash"

    def default_space(self) -> Space:
        return "cosine"

    def get_config(self) -> dict[str, Any]:
        return {"dim": self.dim}

    @staticmethod
    def build_from_config(config: dict[str, Any]) -> "DeterministicHashEmbedding":
        return DeterministicHashEmbedding(dim=int(config.get("dim", 128)))


class ChromaStore:
    """Thin, explicit wrapper around ChromaDB PersistentClient."""

    def __init__(
        self,
        persist_dir: str | Path,
        collection_name: str = "raggate_docs",
        embedding_function: EmbeddingFunction[Documents] | None = None,
    ) -> None:
        self.persist_dir = Path(persist_dir)
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self.collection_name = collection_name
        self.embedding_function = embedding_function or DeterministicHashEmbedding()
        self.client = chromadb.PersistentClient(path=str(self.persist_dir))
        self.collection = self.client.get_or_create_collection(
            name=self.collection_name,
            embedding_function=self.embedding_function,
            metadata={"hnsw:space": "cosine"},
        )

    def upsert_chunks(self, chunks: list[DocumentChunk]) -> int:
        if not chunks:
            return 0
        ids: list[str] = []
        documents: list[str] = []
        metadatas: list[dict[str, Any]] = []
        for chunk in chunks:
            ids.append(chunk.chunk_id)
            documents.append(chunk.text)
            meta: dict[str, Any] = {
                "source_id": chunk.source_id,
                "chunk_index": int(chunk.chunk_index),
                "source_sha256": chunk.source_sha256,
                "chunk_sha256": chunk.chunk_sha256,
                "updated_at": chunk.updated_at,
                "trust_tier": chunk.trust_tier,
                "deleted": bool(chunk.deleted),
            }
            for k, v in chunk.metadata.items():
                if isinstance(v, (str, int, float, bool)):
                    meta[k] = v
            metadatas.append(meta)
        self.collection.upsert(ids=ids, documents=documents, metadatas=metadatas)
        return len(ids)

    def delete_by_ids(self, ids: list[str]) -> int:
        if not ids:
            return 0
        self.collection.delete(ids=ids)
        return len(ids)

    def delete_by_source(self, source_id: str) -> int:
        existing = self.get_chunks_for_source(source_id)
        if not existing:
            return 0
        self.collection.delete(where={"source_id": source_id})
        return len(existing)

    def get_all_chunks(self, where: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        kwargs: dict[str, Any] = {"include": ["documents", "metadatas"]}
        if where:
            kwargs["where"] = where
        result = self.collection.get(**kwargs)
        ids = result.get("ids") or []
        docs = result.get("documents") or []
        metas = result.get("metadatas") or []
        records: list[dict[str, Any]] = []
        for idx, chunk_id in enumerate(ids):
            records.append(
                {
                    "chunk_id": chunk_id,
                    "text": docs[idx] if idx < len(docs) and docs[idx] is not None else "",
                    "metadata": dict(metas[idx]) if idx < len(metas) and metas[idx] is not None else {},
                }
            )
        return records

    def get_chunks_for_source(self, source_id: str) -> list[dict[str, Any]]:
        return self.get_all_chunks(where={"source_id": source_id})

    def get_active_chunks(self, trust_tier: str | None = None) -> list[dict[str, Any]]:
        if trust_tier:
            return self.get_all_chunks(
                where={"$and": [{"deleted": False}, {"trust_tier": trust_tier}]}
            )
        return self.get_all_chunks(where={"deleted": False})

    def query(
        self,
        query_text: str,
        top_k: int = 5,
        where: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        count = self.collection.count()
        if count == 0:
            return []
        kwargs: dict[str, Any] = {
            "query_texts": [query_text],
            "n_results": min(top_k, count),
            "include": ["documents", "metadatas", "distances"],
        }
        if where:
            kwargs["where"] = where
        result = self.collection.query(**kwargs)
        ids = (result.get("ids") or [[]])[0]
        docs = (result.get("documents") or [[]])[0]
        metas = (result.get("metadatas") or [[]])[0]
        distances = (result.get("distances") or [[]])[0]
        hits: list[dict[str, Any]] = []
        for idx, chunk_id in enumerate(ids):
            meta = dict(metas[idx]) if idx < len(metas) and metas[idx] is not None else {}
            hits.append(
                {
                    "chunk_id": chunk_id,
                    "source_id": str(meta.get("source_id", "unknown")),
                    "trust_tier": str(meta.get("trust_tier", "trusted")),
                    "text": docs[idx] if idx < len(docs) and docs[idx] is not None else "",
                    "distance": float(distances[idx]) if idx < len(distances) else 0.0,
                    "metadata": meta,
                }
            )
        return hits

    def count(self) -> int:
        return self.collection.count()

    def close(self) -> None:
        """Best-effort release of ChromaDB SQLite/HNSW file handles (especially on Windows)."""
        try:
            system = getattr(self.client, "_system", None)
            if system is not None and hasattr(system, "stop"):
                system.stop()
        except Exception:
            pass

