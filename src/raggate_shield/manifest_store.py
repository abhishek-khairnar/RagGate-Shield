"""Optional SQLite and PostgreSQL/pgvector manifest store adapters.

`ChromaStore` remains the default offline vector store and `SQLiteManifestStore`
is the default offline manifest registry. `PgVectorManifestAdapter` provides the
same `ManifestStore` contract (including `diff_manifests` and soft/hard delete)
backed by PostgreSQL with optional `pgvector` extension initialization.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .models import Manifest, ManifestEntry, utc_now_iso


def diff_manifests(base: Manifest | None, target: Manifest) -> dict[str, list[str]]:
    """Compute canonical manifest diff categories shared across all ManifestStore adapters."""
    base_map = base.by_source_id() if base is not None else {}
    target_map = target.by_source_id()

    added: list[str] = []
    modified: list[str] = []
    deleted: list[str] = []
    unchanged: list[str] = []

    for source_id in sorted(set(base_map.keys()) | set(target_map.keys())):
        old_e = base_map.get(source_id)
        new_e = target_map.get(source_id)
        if old_e is None and new_e is not None:
            if new_e.deleted:
                deleted.append(source_id)
            else:
                added.append(source_id)
        elif new_e is None and old_e is not None:
            if not old_e.deleted:
                deleted.append(source_id)
        elif old_e is not None and new_e is not None:
            if new_e.deleted and not old_e.deleted:
                deleted.append(source_id)
            elif old_e.deleted and not new_e.deleted:
                added.append(source_id)
            elif old_e.sha256 != new_e.sha256 or old_e.updated_at != new_e.updated_at:
                modified.append(source_id)
            else:
                unchanged.append(source_id)

    return {
        "added": added,
        "modified": modified,
        "deleted": deleted,
        "unchanged": unchanged,
    }


@runtime_checkable
class ManifestStore(Protocol):
    """Pluggable persistence interface for source document manifests."""

    def save_manifest(self, manifest: Manifest, manifest_id: str = "default") -> None: ...

    def load_manifest(self, manifest_id: str = "default") -> Manifest | None: ...

    def upsert_entry(self, entry: ManifestEntry, manifest_id: str = "default") -> None: ...

    def delete_entry(self, source_id: str, manifest_id: str = "default", soft: bool = True) -> bool: ...

    def list_entries(self, manifest_id: str = "default", include_deleted: bool = True) -> list[ManifestEntry]: ...

    def diff(self, base_manifest_id: str, target_manifest_id: str) -> dict[str, list[str]]: ...

    def close(self) -> None: ...


class SQLiteManifestStore:
    """Offline SQLite-backed manifest registry implementing ManifestStore."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS manifests (
                    manifest_id TEXT PRIMARY KEY,
                    version TEXT NOT NULL,
                    generated_at TEXT NOT NULL,
                    corpus_dir TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS manifest_entries (
                    manifest_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    path TEXT,
                    sha256 TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    deleted INTEGER NOT NULL,
                    trust_tier TEXT NOT NULL,
                    chunk_count INTEGER NOT NULL,
                    metadata_json TEXT NOT NULL,
                    PRIMARY KEY (manifest_id, source_id)
                );
                """
            )
            self._conn.commit()

    def save_manifest(self, manifest: Manifest, manifest_id: str = "default") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO manifests (manifest_id, version, generated_at, corpus_dir) VALUES (?, ?, ?, ?)",
                (manifest_id, manifest.version, manifest.generated_at, manifest.corpus_dir),
            )
            self._conn.execute("DELETE FROM manifest_entries WHERE manifest_id = ?", (manifest_id,))
            for entry in manifest.entries:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO manifest_entries (
                        manifest_id, source_id, path, sha256, updated_at,
                        deleted, trust_tier, chunk_count, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        manifest_id,
                        entry.source_id,
                        entry.path,
                        entry.sha256,
                        entry.updated_at,
                        1 if entry.deleted else 0,
                        entry.trust_tier,
                        int(entry.chunk_count),
                        json.dumps(entry.metadata),
                    ),
                )
            self._conn.commit()

    def upsert_entry(self, entry: ManifestEntry, manifest_id: str = "default") -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO manifest_entries (
                    manifest_id, source_id, path, sha256, updated_at,
                    deleted, trust_tier, chunk_count, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    manifest_id,
                    entry.source_id,
                    entry.path,
                    entry.sha256,
                    entry.updated_at,
                    1 if entry.deleted else 0,
                    entry.trust_tier,
                    int(entry.chunk_count),
                    json.dumps(entry.metadata),
                ),
            )
            self._conn.commit()

    def delete_entry(self, source_id: str, manifest_id: str = "default", soft: bool = True) -> bool:
        with self._lock:
            if soft:
                cur = self._conn.execute(
                    "UPDATE manifest_entries SET deleted = 1, chunk_count = 0, updated_at = ? WHERE manifest_id = ? AND source_id = ?",
                    (utc_now_iso(), manifest_id, source_id),
                )
            else:
                cur = self._conn.execute(
                    "DELETE FROM manifest_entries WHERE manifest_id = ? AND source_id = ?",
                    (manifest_id, source_id),
                )
            self._conn.commit()
            return cur.rowcount > 0

    def list_entries(self, manifest_id: str = "default", include_deleted: bool = True) -> list[ManifestEntry]:
        sql = "SELECT * FROM manifest_entries WHERE manifest_id = ?"
        params: list[Any] = [manifest_id]
        if not include_deleted:
            sql += " AND deleted = 0"
        sql += " ORDER BY source_id ASC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [
            ManifestEntry(
                source_id=row["source_id"],
                path=row["path"],
                sha256=row["sha256"],
                updated_at=row["updated_at"],
                deleted=bool(row["deleted"]),
                trust_tier=row["trust_tier"],
                chunk_count=int(row["chunk_count"]),
                metadata=json.loads(row["metadata_json"]),
            )
            for row in rows
        ]

    def load_manifest(self, manifest_id: str = "default") -> Manifest | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM manifests WHERE manifest_id = ?",
                (manifest_id,),
            ).fetchone()
        if row is None:
            return None
        return Manifest(
            version=row["version"],
            generated_at=row["generated_at"],
            corpus_dir=row["corpus_dir"],
            entries=self.list_entries(manifest_id=manifest_id, include_deleted=True),
        )

    def diff(self, base_manifest_id: str, target_manifest_id: str) -> dict[str, list[str]]:
        base = self.load_manifest(base_manifest_id)
        target = self.load_manifest(target_manifest_id)
        if target is None:
            raise KeyError(f"Target manifest '{target_manifest_id}' not found.")
        return diff_manifests(base, target)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class PgVectorManifestAdapter:
    """Optional PostgreSQL/pgvector-backed manifest adapter implementing `ManifestStore`.

    Requirements:
        - `pip install -e ".[pgvector]"` (`psycopg[binary]>=3.1.0`)
        - A reachable PostgreSQL database DSN (`RAGGATE_PG_DSN`).

    Schema notes:
        - Creates `<prefix>_manifests` and `<prefix>_manifest_entries` (JSONB metadata, indexed on `deleted`).
        - Attempts `CREATE EXTENSION IF NOT EXISTS vector` when `enable_pgvector_extension=True` so the
          same database can host pgvector chunk tables alongside manifest records; gracefully skips if the
          database user lacks extension-creation privileges or the extension is not installed.
    """

    def __init__(
        self,
        dsn: str,
        table_prefix: str = "raggate",
        enable_pgvector_extension: bool = False,
    ) -> None:
        try:
            import psycopg  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "PgVectorManifestAdapter requires `psycopg` (install with `pip install -e \".[pgvector]\"`). "
                "Use SQLiteManifestStore for offline local usage."
            ) from exc

        self.dsn = dsn
        self.table_prefix = table_prefix
        self._manifests_table = f"{table_prefix}_manifests"
        self._entries_table = f"{table_prefix}_manifest_entries"
        self._conn = psycopg.connect(dsn, autocommit=True)
        self._init_schema(enable_pgvector_extension=enable_pgvector_extension)

    def _init_schema(self, enable_pgvector_extension: bool = False) -> None:
        with self._conn.cursor() as cur:
            if enable_pgvector_extension:
                cur.execute("CREATE EXTENSION IF NOT EXISTS vector")
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self._manifests_table} (
                    manifest_id TEXT PRIMARY KEY,
                    version TEXT NOT NULL,
                    generated_at TEXT NOT NULL,
                    corpus_dir TEXT NOT NULL
                )
                """
            )
            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self._entries_table} (
                    manifest_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    path TEXT,
                    sha256 TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    deleted BOOLEAN NOT NULL DEFAULT FALSE,
                    trust_tier TEXT NOT NULL DEFAULT 'trusted',
                    chunk_count INTEGER NOT NULL DEFAULT 0,
                    metadata_json JSONB NOT NULL DEFAULT '{{}}'::jsonb,
                    PRIMARY KEY (manifest_id, source_id)
                )
                """
            )
            cur.execute(
                f"CREATE INDEX IF NOT EXISTS idx_{self.table_prefix}_entries_deleted "
                f"ON {self._entries_table}(manifest_id, deleted)"
            )

    def save_manifest(self, manifest: Manifest, manifest_id: str = "default") -> None:
        with self._conn.cursor() as cur:
            cur.execute(
                f"""
                INSERT INTO {self._manifests_table} (manifest_id, version, generated_at, corpus_dir)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (manifest_id) DO UPDATE
                SET version = EXCLUDED.version, generated_at = EXCLUDED.generated_at, corpus_dir = EXCLUDED.corpus_dir
                """,
                (manifest_id, manifest.version, manifest.generated_at, manifest.corpus_dir),
            )
            cur.execute(f"DELETE FROM {self._entries_table} WHERE manifest_id = %s", (manifest_id,))
            for entry in manifest.entries:
                self.upsert_entry(entry, manifest_id=manifest_id)

    def upsert_entry(self, entry: ManifestEntry, manifest_id: str = "default") -> None:
        with self._conn.cursor() as cur:
            cur.execute(
                f"""
                INSERT INTO {self._entries_table} (
                    manifest_id, source_id, path, sha256, updated_at,
                    deleted, trust_tier, chunk_count, metadata_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (manifest_id, source_id) DO UPDATE SET
                    path = EXCLUDED.path,
                    sha256 = EXCLUDED.sha256,
                    updated_at = EXCLUDED.updated_at,
                    deleted = EXCLUDED.deleted,
                    trust_tier = EXCLUDED.trust_tier,
                    chunk_count = EXCLUDED.chunk_count,
                    metadata_json = EXCLUDED.metadata_json
                """,
                (
                    manifest_id,
                    entry.source_id,
                    entry.path,
                    entry.sha256,
                    entry.updated_at,
                    entry.deleted,
                    entry.trust_tier,
                    int(entry.chunk_count),
                    json.dumps(entry.metadata),
                ),
            )

    def delete_entry(self, source_id: str, manifest_id: str = "default", soft: bool = True) -> bool:
        with self._conn.cursor() as cur:
            if soft:
                cur.execute(
                    f"""
                    UPDATE {self._entries_table}
                    SET deleted = TRUE, chunk_count = 0, updated_at = %s
                    WHERE manifest_id = %s AND source_id = %s
                    """,
                    (utc_now_iso(), manifest_id, source_id),
                )
            else:
                cur.execute(
                    f"DELETE FROM {self._entries_table} WHERE manifest_id = %s AND source_id = %s",
                    (manifest_id, source_id),
                )
            return cur.rowcount > 0

    def list_entries(self, manifest_id: str = "default", include_deleted: bool = True) -> list[ManifestEntry]:
        sql = (
            f"SELECT source_id, path, sha256, updated_at, deleted, trust_tier, chunk_count, metadata_json "
            f"FROM {self._entries_table} WHERE manifest_id = %s"
        )
        if not include_deleted:
            sql += " AND deleted = FALSE"
        sql += " ORDER BY source_id ASC"
        with self._conn.cursor() as cur:
            cur.execute(sql, (manifest_id,))
            rows = cur.fetchall()
        return [
            ManifestEntry(
                source_id=r[0],
                path=r[1],
                sha256=r[2],
                updated_at=r[3],
                deleted=bool(r[4]),
                trust_tier=r[5],
                chunk_count=int(r[6]),
                metadata=r[7] if isinstance(r[7], dict) else json.loads(r[7]),
            )
            for r in rows
        ]

    def load_manifest(self, manifest_id: str = "default") -> Manifest | None:
        with self._conn.cursor() as cur:
            cur.execute(
                f"SELECT version, generated_at, corpus_dir FROM {self._manifests_table} WHERE manifest_id = %s",
                (manifest_id,),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return Manifest(
            version=row[0],
            generated_at=row[1],
            corpus_dir=row[2],
            entries=self.list_entries(manifest_id=manifest_id, include_deleted=True),
        )

    def diff(self, base_manifest_id: str, target_manifest_id: str) -> dict[str, list[str]]:
        base = self.load_manifest(base_manifest_id)
        target = self.load_manifest(target_manifest_id)
        if target is None:
            raise KeyError(f"Target manifest '{target_manifest_id}' not found.")
        return diff_manifests(base, target)

    def close(self) -> None:
        self._conn.close()
