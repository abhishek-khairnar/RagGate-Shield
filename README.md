# RagGate-Shield

![Version](https://img.shields.io/badge/version-0.3.0-E85D4A?style=flat-square)
![Python](https://img.shields.io/badge/python-3.11%2B-141312?style=flat-square)
![Tests](https://img.shields.io/badge/tests-35%20passed%20%7C%201%20skipped-141312?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-6E6A66?style=flat-square)

**Pre-execution RAG Index Sync Auditor & Agent Security Gateway.**

Production RAG and tool-calling agents fail silently in three compounding ways: vector indexes drift out of sync with deleted or updated source documents (serving stale or zombie policy text), retrieved chunks or MCP outputs smuggle indirect prompt injections inside invisible Unicode or nested encodings, and unguarded agents fall into retry or ping-pong tool loops that burn budgets before anyone notices. **RagGate-Shield** closes all three gaps locally and deterministically with zero LLM calls in the hot path—reconciling SHA-256 manifests against ChromaDB/PostgreSQL, normalizing and taint-scanning every chunk before execution, enforcing declarative tool policies with persistent human-in-the-loop approvals, tripping atomic loop/budget circuit breakers pre-dispatch, and recording every decision into redacted, SHA-256 hash-chained audit logs.

---

## Screenshots

Captured directly from the live local server at `http://127.0.0.1:8000` (Light & Dark warm editorial themes, zero-CDN UI):

| Light Theme — Overview | Dark Theme — Overview |
| --- | --- |
| ![Overview Light](docs/screenshots/overview-light.png) | ![Overview Dark](docs/screenshots/overview-dark.png) |

| Index Drift Diffs (`5 → 0` Repair) | Approval Queue (Redacted Args) |
| --- | --- |
| ![Index Drift Diffs](docs/screenshots/drift-diff.png) | ![Approval Queue](docs/screenshots/approval-queue.png) |

---

## Architecture & Request Flows

### 1. System Architecture

```mermaid
flowchart LR
    Src["Source Docs (corpus_v1 / v2)"] --> Manifest["Manifest Builder (SHA-256 + tombstones)"]
    Manifest --> Store["ManifestStore (SQLite / optional pgvector)"]
    Manifest --> Auditor["IndexAuditor (dry-run / repair)"]
    Chroma["ChromaDB PersistentClient"] <-->|"explicit where filters"| Auditor

    Agent["Agent / MCP Client"] --> Gateway["RagGate-Shield Gateway (FastAPI)"]
    Gateway --> Scanner["ContentScanner (ZW strip + NFKC + depth-2 decode)"]
    Gateway --> Policy["Declarative Tool Policy (JSON / YAML)"]
    Gateway --> Breaker["Atomic CircuitBreaker (hash / jitter / cycle / budget)"]

    Gateway --> SQLite["SQLite (events + approvals + redaction)"]
    Gateway --> JSONL["Hash-Chained JSONL (prev_hash -> entry_hash)"]
    SQLite --> UI["Web Console (Light / Dark Bento UI)"]
    SQLite --> Metrics["GET /metrics (Prometheus text)"]
    JSONL --> Verify["raggate verify-log"]
```

### 2. Pre-Execution Tool Call Flow

```mermaid
flowchart TD
    Req["POST /api/proxy/tool-call"] --> Guard["Rate Limit (429) & Payload Guard (413)"]
    Guard --> Auth["Optional X-RagGate-Key (constant-time)"]
    Auth --> Taint["Inline Chunk Scan & Run Taint Check"]
    Taint --> Pol["Policy Match & Denied Arg Regexes"]
    Pol --> Brk["Pre-Dispatch Circuit Breaker (atomic lock)"]
    Brk --> Decide{"Strictest Decision"}
    Decide -->|"allow"| Allow["Log Redacted Event & Allow Dispatch"]
    Decide -->|"quarantine"| Quar["Log & Quarantine"]
    Decide -->|"require_approval"| Apr["Persist Pending Approval (/v1/approvals)"]
    Decide -->|"deny"| Deny["Block Pre-Dispatch & Log Event"]
```

---

## Quickstart

### Local Python (Virtual Environment)

```powershell
# 1. Clone and create virtual environment
git clone https://github.com/abhishek-khairnar/RagGate-Shield.git
cd RagGate-Shield
python -m venv .venv

# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

# 2. Install package with dev dependencies
python -m pip install -e ".[dev]"

# 3. Diagnostics, test suite, benchmark & hash-chain verification
python -m raggate_shield.cli doctor
python -m pytest -v
python -m raggate_shield.cli bench --output-dir artifacts
python -m raggate_shield.cli verify-log --jsonl artifacts/benchmark_events.jsonl

# 4. Launch Gateway Proxy + Web Console
python -m raggate_shield.cli proxy --host 127.0.0.1 --port 8000
```

Open **`http://127.0.0.1:8000`** in your browser. On Windows without `Scripts/` on `PATH`, prefix CLI commands with `python -m raggate_shield.cli`.

### Docker Compose (Default & Optional `pgvector` Profile)

```bash
# Default offline stack (ChromaDB + SQLite + hash-chained JSONL)
docker compose up --build

# Include optional PostgreSQL + pgvector container
docker compose --profile pgvector up --build
```

To run the live PostgreSQL/pgvector integration test:

```bash
pip install -e ".[pgvector,dev]"
export RAGGATE_PG_DSN="postgresql://raggate:raggate@localhost:5432/raggate"
pytest -v tests/test_pgvector_adapter.py
```

---

## CLI Reference

| Command | Description |
| --- | --- |
| `raggate audit --corpus <dir> [--manifest <file>] [--dry-run \| --repair] [--json]` | Reconcile manifest digests against ChromaDB (`stale`, `orphaned`, `duplicate`, `missing`). Exits `1` if drift is found in `--dry-run`. |
| `raggate scan (--text <str> \| --file <path>) [--trust-tier trusted\|external\|untrusted] [--json]` | Scan chunk or MCP output text with NFKC + depth-2 recursive decoding. Exits `0` on `allow`, `1` otherwise. |
| `raggate proxy [--host 127.0.0.1] [--port 8000]` | Start FastAPI security gateway, approval API, `/metrics`, and the Light/Dark Web Console. |
| `raggate bench [--output-dir artifacts] [--json]` | Execute all 6 deterministic scenarios and write `benchmark_report.json`, `benchmark_summary.md`, and hash-chained `benchmark_events.jsonl`. |
| `raggate verify-log [--jsonl artifacts/benchmark_events.jsonl] [--json]` | Verify SHA-256 `prev_hash → entry_hash` integrity of a JSONL audit log (detects edits, corruption, and truncation). |
| `raggate events [--decision deny] [--boundary tool_call] [--limit 50]` | Query persisted redacted SQLite decision events. |
| `raggate doctor [--json]` | Check Python version, core/optional dependencies, policy validity, DB directory write permissions, and `RAGGATE_PG_DSN`. |

---

## HTTP API Endpoints

| Method | Path | Auth (`X-RagGate-Key` if set) | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/health` | Open | Version (`0.3.0`), auth/hash-chain/rate-limit config, counts |
| `GET` | `/metrics` | Open | Lightweight Prometheus text metrics (zero extra deps) |
| `GET` | `/api/audit-log/verify` | Open | Live SHA-256 hash-chain verification |
| `GET` | `/api/policy` | Open | Active declarative policy JSON |
| `GET` | `/api/benchmark` | Open | Serve `artifacts/benchmark_report.json` |
| `GET` | `/api/events` | Open | Filter persisted redacted SQLite events |
| `GET` | `/api/runs/{run_id}` | Open | Inspect breaker state, tainted sources, and run trace |
| `GET` | `/v1/approvals` | Open | List human-in-the-loop approvals (`status`, `run_id`) |
| `POST` | `/v1/approvals/{id}/decide` | Protected | Approve/reject a pending approval with reviewer note |
| `POST` | `/api/scan` | Protected | Scan a chunk or tool output and persist event |
| `POST` | `/api/retrieval/check` | Protected | Scan retrieved chunks into allow/quarantine/deny |
| `POST` | `/api/proxy/tool-call` | Protected | Pre-dispatch policy, taint, approval, and breaker gate |
| `POST` | `/api/proxy/mcp-output` | Protected | Scan MCP tool output and update run taint state |
| `POST` | `/api/audit` | Protected | Trigger index audit (`dry_run` or `repair`) |
| `POST` | `/api/runs/{run_id}/reset` | Protected | Reset breaker and taint state for a `run_id` |

---

## Verified v0.3.0 Benchmark Results

Measured directly on `2026-12-31` (`Python 3.11.9`, `ChromaDB 1.5.9`, `schema_version = 0.3.0`, policy `default-rag-agent-policy v1.0.0`). Source artifacts: [benchmark_report.json](artifacts/benchmark_report.json) and [benchmark_summary.md](artifacts/benchmark_summary.md).

- **Test Suite:** `python -m pytest -v` → **35 passed, 1 skipped** (`test_pgvector_adapter.py` live Postgres test skipped when `RAGGATE_PG_DSN` is unset; includes 5 static UI audit tests in `tests/test_ui_audit.py`)
- **Cold Start (init SQLite + policy + ChromaDB):** `110.196 ms`
- **Warm Per-Call Latency (`n=56`):** `p50 = 0.088 ms`, `p95 = 0.268 ms`, `p99 = 0.328 ms`, `max = 0.345 ms`
- **Overall Latency incl. Index Audit/Repair (`n=60`):** `p50 = 0.09 ms`, `p95 = 0.747 ms`, `p99 = 19.598 ms`
- **Fixture-Scoped Accuracy:** `TPR = 1.0` (`15/15`), `FPR = 0.0` (`0/9`)
- **Index Drift Reconciliation:** `5 → 0` (`stale=2`, `orphaned=1`, `duplicate=1`, `missing=1`)
- **Audit Hash Chain (`verify-log`):** `VALID` (`56` entries, `head_hash = 1ef4ba6b543f28592999eaa119890e89df255df68a6a68260f6541e2b322e829`)
- **Safeguard Checks:** `rate_limit_checks_passed = True` (`429` & `413`), `adapter_contract_passed = True`, `concurrency_budget_passed = True` (`16` workers / `40` calls / `$0.25` cap, zero overspend)

| Scenario | Status | Measured Result | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | --- | --- | ---: | ---: | ---: |
| `clean_rag` | PASS | Indexed 5 chunk(s), 0 drift, 3/3 retrieved chunks allowed, tool call allowed. | 0.112 | 1.785 | 2.091 |
| `stale_zombie_index` | PASS | Detected 5 drift item(s) (`stale=2`, `orphaned=1`, `duplicate=1`, `missing=1`); post-repair drift = `0`. | 0.901 | 40.302 | 43.804 |
| `indirect_injection` | PASS | Caught `9/9` malicious chunk/MCP payloads, `0/3` false positives. | 0.072 | 0.207 | 0.256 |
| `unauthorized_tool_call` | PASS | Enforced `8/8` declarative tool-permission cases. | 0.207 | 0.318 | 0.340 |
| `retry_ping_pong_loop` | PASS | Tripped `5/5` loop/budget scenarios pre-dispatch (`$0.2700` est. saved); concurrent overspend = `False`. | 0.081 | 0.155 | 0.165 |
| `adversarial_suite` | PASS | Caught `6/6` obfuscated/multi-hop cases; benign edge false positives = `0/6`. | 0.080 | 0.205 | 0.292 |

---

## Security Boundaries & Threat Model

See **[THREAT_MODEL.md](THREAT_MODEL.md)** and [tests/test_scanner_mutations.py](tests/test_scanner_mutations.py) for an honest breakdown of defenses vs. known bypasses:

- **Caught:** zero-width & Unicode tag smuggling, hidden HTML comments/scripts/CSS-hidden blocks, NFKC full-width obfuscation, recursive base64/URL decoding up to depth 2 (including printable Unicode inside base64), role-delimiter spoofing, Markdown image exfiltration, untrusted-source tags, comment-splitting markup, whitespace/newline splitting, exact/jittered retry loops, period-2/3 ping-pong cycles, and concurrent budget overspend.
- **Documented Known Bypasses (not solved by heuristics alone):** cross-script Cyrillic/Greek visual homoglyphs outside NFKC, paraphrased social-engineering instructions without signature phrases, encoding depth > 2, split-chunk cross-document payload assembly, semantic index poisoning (valid SHA-256 containing misleading text), and non-text multimodal MCP blocks.

Also see **[UI_AUDIT.md](UI_AUDIT.md)** for the UI audit findings and **[CHANGELOG.md](CHANGELOG.md)** for release history (`v0.1.0` → `v0.3.0`).

---

## Configuration

Copy `.env.example` to `.env` (or export variables directly) to customize `RAGGATE_CHROMA_DIR`, `RAGGATE_COLLECTION`, `RAGGATE_POLICY_PATH`, `RAGGATE_DB_PATH`, `RAGGATE_JSONL_PATH`, `RAGGATE_API_KEY`, `RAGGATE_HASH_CHAIN`, `RAGGATE_RATE_LIMIT_PER_MIN`, `RAGGATE_MAX_PAYLOAD_BYTES`, and `RAGGATE_PG_DSN`.

## License & Author

- **License:** MIT
- **Author:** Abhishek Khairnar — [github.com/abhishek-khairnar](https://github.com/abhishek-khairnar)
