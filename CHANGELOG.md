# Changelog

All notable changes to **RagGate-Shield** are documented in this file.

## [0.3.0] — 2026-12-31

### Added
- **Gateway hardening (`gateway.py`, `config.py`):** Per-key/per-client sliding-window rate limiting (`HTTP 429` with `Retry-After`) and request payload-size enforcement (`HTTP 413`), configurable via `RAGGATE_RATE_LIMIT_PER_MIN`, `RAGGATE_RATE_LIMIT_WINDOW_S`, and `RAGGATE_MAX_PAYLOAD_BYTES`.
- **Tamper-evident hash-chained JSONL audit log (`storage.py`):** SHA-256 `prev_hash` → `entry_hash` chain (resumed automatically across restarts, toggleable via `RAGGATE_HASH_CHAIN`), `verify_jsonl_chain()`, `GET /api/audit-log/verify`, and `raggate verify-log`.
- **Sensitive argument redaction (`storage.py`):** Recursively scrubs sensitive keys (`api_key`, `token`, `password`, `secret`, `authorization`, `cookie`, `private_key`, `credential`, `x-raggate-key`) and `Bearer` values before persisting SQLite events, JSONL entries, or approval payloads.
- **Prometheus-compatible metrics (`gateway.py`):** Dependency-free `GET /metrics` exposition endpoint (`raggate_info`, `raggate_events_total`, `raggate_boundary_events_total`, `raggate_approvals_pending`, `raggate_rate_limit_rejections_total`, `raggate_payload_rejections_total`).
- **Manifest adapter parity & Docker packaging (`manifest_store.py`, `Dockerfile`, `docker-compose.yml`):** Completed `PgVectorManifestAdapter` schema/upsert/delete/diff contract matching `SQLiteManifestStore`, added `tests/test_pgvector_adapter.py` (always-run SQLite contract test + `RAGGATE_PG_DSN`-gated live Postgres test), and added `Dockerfile` + `docker-compose.yml` (with optional `pgvector` profile).
- **Diagnostics (`cli.py`):** Added `raggate doctor` to inspect Python version, required/optional packages, policy validity, DB directory write permissions, benchmark artifact presence, and `RAGGATE_PG_DSN`.
- **Adversarial mutation suite (`tests/test_scanner_mutations.py`):** Tests comment splitting, whitespace/newline evasion, mixed URL+base64+NFKC obfuscation, and explicitly asserts known documented bypasses from `THREAT_MODEL.md` (Cyrillic homoglyphs, paraphrasing, depth-3 encoding).
- **Benchmark & Web UI:** Added `audit_chain_valid`, `rate_limit_checks`, `adapter_contract_passed`, and hash-chained `artifacts/benchmark_events.jsonl` to `benchmark.py`, plus the **Audit Integrity & Metrics** panel in `web/`.
- **CI (`.github/workflows/ci.yml`):** Added `raggate verify-log --jsonl artifacts/benchmark_events.jsonl` after `raggate bench`.

### Fixed
- **Base64 + Unicode decoding (`scanner.py`):** `_try_decode_base64()` previously rejected decoded UTF-8 payloads containing non-ASCII printable characters (e.g., full-width Unicode `U+FF21..U+FF5A`) using an ASCII-only range check. Switched to `ch.isprintable()` so valid Unicode payloads reach NFKC normalization while binary control bytes remain rejected.

## [0.2.0] — 2026-12-31

### Added
- Persistent SQLite human-in-the-loop approval state (`GET /v1/approvals`, `POST /v1/approvals/{id}/decide`) and optional constant-time `X-RagGate-Key` auth (`RAGGATE_API_KEY`).
- Multi-layer normalization in `scanner.py` (zero-width strip → Unicode NFKC → recursive base64/URL decoding up to depth 2) and explicit `confidence_tier` (`deterministic` vs `heuristic`) on findings.
- OpenAI-compatible `guard_tool_call()` decorator and `dispatch_openai_tool_calls()` helper in `sdk.py`.
- `SQLiteManifestStore` and optional `PgVectorManifestAdapter` skeleton in `manifest_store.py`.
- `fixtures/adversarial_suite.json`, `THREAT_MODEL.md`, cold-vs-warm `p50`/`p95`/`p99` latency + TPR/FPR benchmark metrics, and concurrent budget-exhaustion test.
- Upgraded `web/` UI with Approval Queue tab, Cold vs. Warm latency chart, and before/after repair drift comparison table.

### Fixed
- Base64 candidate lookbehind regex (`(?<![A-Za-z0-9+/])`) so payloads immediately following `=` (e.g., `payload=<base64>`) are decoded and scanned.

## [0.1.0] — 2026-12-31

### Added
- Initial release: ChromaDB `PersistentClient` index auditor (`stale`, `orphaned`, `duplicate`, `missing`), deterministic content scanner, pre-dispatch loop/budget circuit breaker, declarative JSON/YAML tool policy gateway, `MCPGatewayAdapter`, SQLite/JSONL logging, deterministic benchmark runner, CLI, and static/live Trace & Diff Inspector web UI.
