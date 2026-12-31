# Incident Response Playbook (2026)

Step 1: Contain affected agent runs by tripping the gateway circuit breaker for the impacted `run_id`.

Step 2: Export structured SQLite and JSONL decision traces covering the 24 hours preceding the alert.

Step 3: Run `raggate audit --repair` to remove stale or orphaned chunks before re-enabling automated retrieval.
