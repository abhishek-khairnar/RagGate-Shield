"""Environment-driven configuration for RagGate-Shield."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


@dataclass(slots=True)
class Settings:
    chroma_dir: Path
    collection_name: str
    policy_path: Path
    db_path: Path
    jsonl_path: Path
    artifacts_dir: Path
    web_dir: Path
    host: str = "127.0.0.1"
    port: int = 8000
    chunk_size: int = 600
    chunk_overlap: int = 80
    api_key: str | None = None
    hash_chain_enabled: bool = True
    rate_limit_per_min: int = 120
    rate_limit_window_s: int = 60
    max_payload_bytes: int = 262144

    @classmethod
    def from_env(cls, overrides: dict[str, object] | None = None) -> "Settings":
        root = _repo_root()
        raw_api_key = os.getenv("RAGGATE_API_KEY")
        raw_chain = os.getenv("RAGGATE_HASH_CHAIN", "1").strip().lower()
        data = dict(
            chroma_dir=Path(os.getenv("RAGGATE_CHROMA_DIR", root / ".raggate" / "chroma")),
            collection_name=os.getenv("RAGGATE_COLLECTION", "raggate_docs"),
            policy_path=Path(os.getenv("RAGGATE_POLICY_PATH", root / "policies" / "default_policy.json")),
            db_path=Path(os.getenv("RAGGATE_DB_PATH", root / ".raggate" / "audit.db")),
            jsonl_path=Path(os.getenv("RAGGATE_JSONL_PATH", root / ".raggate" / "events.jsonl")),
            artifacts_dir=Path(os.getenv("RAGGATE_ARTIFACTS_DIR", root / "artifacts")),
            web_dir=Path(os.getenv("RAGGATE_WEB_DIR", root / "web")),
            host=os.getenv("RAGGATE_HOST", "127.0.0.1"),
            port=int(os.getenv("RAGGATE_PORT", "8000")),
            chunk_size=int(os.getenv("RAGGATE_CHUNK_SIZE", "600")),
            chunk_overlap=int(os.getenv("RAGGATE_CHUNK_OVERLAP", "80")),
            api_key=raw_api_key if raw_api_key else None,
            hash_chain_enabled=raw_chain not in {"0", "false", "no", "off"},
            rate_limit_per_min=int(os.getenv("RAGGATE_RATE_LIMIT_PER_MIN", "120")),
            rate_limit_window_s=int(os.getenv("RAGGATE_RATE_LIMIT_WINDOW_S", "60")),
            max_payload_bytes=int(os.getenv("RAGGATE_MAX_PAYLOAD_BYTES", "262144")),
        )
        if overrides:
            for key, value in overrides.items():
                if value is not None:
                    if key.endswith("_dir") or key.endswith("_path"):
                        data[key] = Path(value)  # type: ignore[arg-type]
                    else:
                        data[key] = value
        return cls(**data)  # type: ignore[arg-type]
