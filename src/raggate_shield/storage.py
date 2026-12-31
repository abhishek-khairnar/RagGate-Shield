"""SQLite and tamper-evident hash-chained JSONL persistence with sensitive argument redaction."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .models import ApprovalRecord, ApprovalStatus, GatewayDecisionEvent, utc_now_iso

GENESIS_HASH = "0" * 64
REDACTED_MARKER = "[REDACTED]"

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|token|password|passwd|secret|authorization|cookie|private[_-]?key|credential|x-raggate-key)"
)
_BEARER_VALUE_RE = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    run_id TEXT NOT NULL,
    boundary TEXT NOT NULL,
    target TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason_codes TEXT NOT NULL,
    tainted INTEGER NOT NULL,
    risk_score INTEGER NOT NULL,
    latency_ms REAL NOT NULL,
    estimated_cost_usd REAL NOT NULL,
    args_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_run_id ON events(run_id);
CREATE INDEX IF NOT EXISTS idx_events_decision ON events(decision);
CREATE INDEX IF NOT EXISTS idx_events_boundary ON events(boundary);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    args_json TEXT NOT NULL,
    estimated_cost_usd REAL NOT NULL,
    reason_codes TEXT NOT NULL,
    status TEXT NOT NULL,
    reviewer TEXT,
    reviewer_note TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
CREATE INDEX IF NOT EXISTS idx_approvals_run_id ON approvals(run_id);
CREATE INDEX IF NOT EXISTS idx_approvals_created ON approvals(created_at DESC);
"""


def redact_sensitive(value: Any) -> Any:
    """Recursively redact sensitive argument keys and Bearer tokens before persistence."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if _SENSITIVE_KEY_RE.search(key_str):
                cleaned[key_str] = REDACTED_MARKER
            else:
                cleaned[key_str] = redact_sensitive(item)
        return cleaned
    if isinstance(value, list):
        return [redact_sensitive(v) for v in value]
    if isinstance(value, str):
        return _BEARER_VALUE_RE.sub(r"\1 [REDACTED]", value)
    return value


def _compute_entry_hash(prev_hash: str, entry_without_hash: dict[str, Any]) -> str:
    canonical = json.dumps(entry_without_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(f"{prev_hash}:{canonical}".encode("utf-8")).hexdigest()
    return digest


def verify_jsonl_chain(jsonl_path: str | Path) -> dict[str, Any]:
    """Verify integrity of a hash-chained JSONL audit log.

    Detects modified fields, truncated/deleted lines, corrupted JSON, or missing hash links.
    """
    path = Path(jsonl_path)
    if not path.is_file():
        return {
            "valid": False,
            "total_entries": 0,
            "broken_at_line": None,
            "head_hash": None,
            "errors": [f"Log file does not exist: {path}"],
        }

    expected_prev = GENESIS_HASH
    count = 0
    errors: list[str] = []
    broken_at: int | None = None
    last_hash: str | None = None

    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            count += 1
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                errors.append(f"Line {line_no}: invalid JSON ({exc.msg})")
                broken_at = broken_at or line_no
                break

            if not isinstance(obj, dict):
                errors.append(f"Line {line_no}: entry must be a JSON object")
                broken_at = broken_at or line_no
                break

            prev_hash = obj.get("prev_hash")
            entry_hash = obj.get("entry_hash")
            if not prev_hash or not entry_hash:
                errors.append(f"Line {line_no}: missing prev_hash or entry_hash")
                broken_at = broken_at or line_no
                break

            if prev_hash != expected_prev:
                errors.append(
                    f"Line {line_no}: prev_hash mismatch (expected {expected_prev[:12]}..., got {str(prev_hash)[:12]}...)"
                )
                broken_at = broken_at or line_no
                break

            payload_no_hash = {k: v for k, v in obj.items() if k != "entry_hash"}
            recomputed = _compute_entry_hash(prev_hash, payload_no_hash)
            if entry_hash != recomputed:
                errors.append(
                    f"Line {line_no}: entry_hash mismatch (tampered content detected)"
                )
                broken_at = broken_at or line_no
                break

            expected_prev = entry_hash
            last_hash = entry_hash

    return {
        "valid": not errors,
        "total_entries": count,
        "broken_at_line": broken_at,
        "head_hash": last_hash,
        "errors": errors,
    }


def _read_tail_hash(jsonl_path: Path) -> str:
    if not jsonl_path.is_file():
        return GENESIS_HASH
    last_nonempty = ""
    with jsonl_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if s:
                last_nonempty = s
    if not last_nonempty:
        return GENESIS_HASH
    try:
        parsed = json.loads(last_nonempty)
        eh = parsed.get("entry_hash")
        if isinstance(eh, str) and len(eh) == 64:
            return eh
    except Exception:
        pass
    return GENESIS_HASH


class AuditStorage:
    """Thread-safe SQLite + append-only (optionally hash-chained) JSONL audit & approval store."""

    def __init__(
        self,
        db_path: str | Path,
        jsonl_path: str | Path,
        enable_hash_chain: bool = True,
    ) -> None:
        self.db_path = Path(db_path)
        self.jsonl_path = Path(jsonl_path)
        self.enable_hash_chain = bool(enable_hash_chain)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_hash = _read_tail_hash(self.jsonl_path) if self.enable_hash_chain else GENESIS_HASH
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def record(self, event: GatewayDecisionEvent) -> None:
        # Redact sensitive fields before persistence (SQLite + JSONL).
        sanitized_event = event.model_copy(update={"metadata": redact_sensitive(event.metadata)})
        payload_dict = sanitized_event.model_dump(mode="json")
        payload_json = json.dumps(payload_dict, separators=(",", ":"), ensure_ascii=True)

        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO events (
                    event_id, timestamp, run_id, boundary, target, decision,
                    reason_codes, tainted, risk_score, latency_ms,
                    estimated_cost_usd, args_hash, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sanitized_event.event_id,
                    sanitized_event.timestamp,
                    sanitized_event.run_id,
                    sanitized_event.boundary,
                    sanitized_event.target,
                    sanitized_event.decision.value,
                    json.dumps(sanitized_event.reason_codes),
                    1 if sanitized_event.tainted else 0,
                    int(sanitized_event.risk_score),
                    float(sanitized_event.latency_ms),
                    float(sanitized_event.estimated_cost_usd),
                    sanitized_event.args_hash,
                    payload_json,
                ),
            )
            self._conn.commit()

            if self.enable_hash_chain:
                chained = {**payload_dict, "prev_hash": self._last_hash}
                entry_hash = _compute_entry_hash(self._last_hash, chained)
                chained["entry_hash"] = entry_hash
                self._last_hash = entry_hash
                line = json.dumps(chained, separators=(",", ":"), ensure_ascii=True)
            else:
                line = payload_json

            with self.jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def verify_log(self) -> dict[str, Any]:
        with self._lock:
            return verify_jsonl_chain(self.jsonl_path)

    def list_events(
        self,
        decision: str | None = None,
        boundary: str | None = None,
        run_id: str | None = None,
        limit: int = 200,
    ) -> list[GatewayDecisionEvent]:
        clauses: list[str] = []
        params: list[Any] = []
        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        if boundary:
            clauses.append("boundary = ?")
            params.append(boundary)
        if run_id:
            clauses.append("run_id = ?")
            params.append(run_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT payload_json FROM events {where_sql} ORDER BY timestamp DESC, rowid DESC LIMIT ?"
        params.append(max(1, min(limit, 5000)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [GatewayDecisionEvent.model_validate_json(row["payload_json"]) for row in rows]

    def summary(self) -> dict[str, Any]:
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            by_decision = {
                row[0]: row[1]
                for row in self._conn.execute(
                    "SELECT decision, COUNT(*) FROM events GROUP BY decision"
                ).fetchall()
            }
            by_boundary = {
                row[0]: row[1]
                for row in self._conn.execute(
                    "SELECT boundary, COUNT(*) FROM events GROUP BY boundary"
                ).fetchall()
            }
            pending_approvals = self._conn.execute(
                "SELECT COUNT(*) FROM approvals WHERE status = ?",
                (ApprovalStatus.PENDING.value,),
            ).fetchone()[0]
        return {
            "total_events": total,
            "by_decision": by_decision,
            "by_boundary": by_boundary,
            "pending_approvals": pending_approvals,
        }

    # ------------------------------------------------------------------
    # Persistent human-in-the-loop approval state
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_approval(row: sqlite3.Row) -> ApprovalRecord:
        return ApprovalRecord(
            approval_id=row["approval_id"],
            event_id=row["event_id"],
            run_id=row["run_id"],
            tool_name=row["tool_name"],
            args=json.loads(row["args_json"]),
            estimated_cost_usd=float(row["estimated_cost_usd"]),
            reason_codes=json.loads(row["reason_codes"]),
            status=ApprovalStatus(row["status"]),
            reviewer=row["reviewer"],
            reviewer_note=row["reviewer_note"],
            created_at=row["created_at"],
            decided_at=row["decided_at"],
        )

    def create_approval(self, record: ApprovalRecord) -> ApprovalRecord:
        redacted_args = redact_sensitive(record.args)
        redacted_record = record.model_copy(update={"args": redacted_args})
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO approvals (
                    approval_id, event_id, run_id, tool_name, args_json,
                    estimated_cost_usd, reason_codes, status, reviewer,
                    reviewer_note, created_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    redacted_record.approval_id,
                    redacted_record.event_id,
                    redacted_record.run_id,
                    redacted_record.tool_name,
                    json.dumps(redacted_record.args),
                    float(redacted_record.estimated_cost_usd),
                    json.dumps(redacted_record.reason_codes),
                    redacted_record.status.value,
                    redacted_record.reviewer,
                    redacted_record.reviewer_note,
                    redacted_record.created_at,
                    redacted_record.decided_at,
                ),
            )
            self._conn.commit()
        return redacted_record

    def get_approval(self, approval_id: str) -> ApprovalRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        return self._row_to_approval(row) if row is not None else None

    def list_approvals(
        self,
        status: str | None = None,
        run_id: str | None = None,
        limit: int = 200,
    ) -> list[ApprovalRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if run_id:
            clauses.append("run_id = ?")
            params.append(run_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM approvals {where_sql} ORDER BY created_at DESC, rowid DESC LIMIT ?"
        params.append(max(1, min(limit, 1000)))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_approval(row) for row in rows]

    def decide_approval(
        self,
        approval_id: str,
        status: ApprovalStatus,
        reviewer: str = "operator",
        reviewer_note: str | None = None,
    ) -> ApprovalRecord | None:
        if status not in (ApprovalStatus.APPROVED, ApprovalStatus.REJECTED):
            raise ValueError("Approval decision status must be 'approved' or 'rejected'.")
        decided_at = utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE approvals
                SET status = ?, reviewer = ?, reviewer_note = ?, decided_at = ?
                WHERE approval_id = ?
                """,
                (status.value, reviewer, reviewer_note, decided_at, approval_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        return self._row_to_approval(row) if row is not None else None

    def close(self) -> None:
        with self._lock:
            self._conn.close()
