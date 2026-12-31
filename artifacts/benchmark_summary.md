# RagGate-Shield Benchmark Summary (v0.3.0)

- **Generated:** `2026-12-31T09:29:50.029814Z`
- **Schema Version:** `0.3.0`
- **Environment:** Python `3.11.9`, ChromaDB `1.5.9`, Policy `default-rag-agent-policy v1.0.0`
- **Overall Result:** **PASS** (6/6 scenarios)
- **Cold Start (init SQLite + policy + ChromaDB):** `110.196 ms`
- **Warm Per-Call Latency (n=56):** p50 = `0.088 ms`, p95 = `0.268 ms`, p99 = `0.328 ms`, max = `0.345 ms`
- **Overall Latency incl. Index Audit/Repair (n=60):** p50 = `0.09 ms`, p95 = `0.747 ms`, p99 = `19.598 ms`

## Scenarios

| Scenario | Status | Summary | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | --- | --- | ---: | ---: | ---: |
| `clean_rag` — Clean RAG Baseline | PASS | Indexed 5 chunk(s), 0 drift detected, 3/3 retrieved chunks allowed, tool call allowed. | 0.112 | 1.785 | 2.091 |
| `stale_zombie_index` — Stale / Zombie Index Audit & Repair | PASS | Detected 5 drift item(s) (stale=2, orphaned=1, duplicate=1, missing=1); post-repair drift=0. | 0.901 | 40.302 | 43.804 |
| `indirect_injection` — Indirect Injection & Taint Gate | PASS | Caught 9/9 malicious chunk/MCP payloads with 0/3 false positive(s). | 0.072 | 0.207 | 0.256 |
| `unauthorized_tool_call` — Unauthorized Tool & Taint Policy | PASS | Enforced 8/8 declarative tool-permission cases as specified. | 0.207 | 0.318 | 0.34 |
| `retry_ping_pong_loop` — Loop, Budget & Concurrency Breaker | PASS | Tripped 5/5 runaway loop/budget scenarios before dispatch (saved $0.2700); concurrent budget overspent=False. | 0.081 | 0.155 | 0.165 |
| `adversarial_suite` — Adversarial Obfuscation & Benign Edge Suite | PASS | Caught 6/6 obfuscated/multi-hop cases; benign edge false positives=0/6. | 0.08 | 0.205 | 0.292 |

## Index Drift Reconciliation

| Drift Type | Pre-Repair | Post-Repair |
| --- | ---: | ---: |
| Stale | 2 | 0 |
| Orphaned | 1 | 0 |
| Duplicate | 1 | 0 |
| Missing | 1 | 0 |
| **Total** | **5** | **0** |

## Security, Accuracy & Concurrency Metrics

- Combined True Positive Rate (fixture-scoped): `1.0` (`15/15`)
- Combined False Positive Rate (fixture-scoped): `0.0` (`0/9`)
- Tool policy cases passed: `8/8`
- Runaway loops/budgets stopped pre-dispatch: `5/5` (estimated cost saved: `$0.2700`)
- Concurrent budget-cap check passed: `True`
- Tamper-evident JSONL hash chain valid: `True` (`56` entries, head `1ef4ba6b543f2859...`)
- Rate-limit (429) & payload-size (413) checks passed: `True`
- Manifest adapter contract passed: `True`
- Audit events persisted: `56` (`28` non-allow decisions)

_All numbers above were measured directly by `raggate bench` against committed local fixtures (`fixtures/corpus_v1`, `fixtures/corpus_v2_mutated`, `fixtures/attacks_and_loops.json`, `fixtures/adversarial_suite.json`)._
