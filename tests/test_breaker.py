"""Tests for canonical args hashing, loop detection, and step/budget circuit breaker."""

from __future__ import annotations

from raggate_shield.breaker import CircuitBreaker, canonical_args_hash
from raggate_shield.models import BreakerConfig


def test_canonical_args_hash_order_and_whitespace_invariant() -> None:
    h1 = canonical_args_hash("search_docs", {"b": 2, "a": " hello   world "})
    h2 = canonical_args_hash("search_docs", {"a": "hello world", "b": 2})
    assert h1 == h2


def test_exact_repeat_loop_trips_before_dispatch() -> None:
    breaker = CircuitBreaker(BreakerConfig(max_exact_repeats=2, repeat_window_size=6))
    s1 = breaker.check_before_dispatch("r1", "search_docs", {"q": "policy"}, 0.01)
    s2 = breaker.check_before_dispatch("r1", "search_docs", {"q": "policy"}, 0.01)
    s3 = breaker.check_before_dispatch("r1", "search_docs", {"q": "policy"}, 0.01)
    assert not s1.tripped
    assert not s2.tripped
    assert s3.tripped
    assert "BREAKER_EXACT_REPEAT_LOOP" in s3.reason_codes
    # Cost of the tripped call must not be charged as dispatched.
    assert s3.total_cost_usd == 0.02


def test_jitter_repeat_loop_ignores_volatile_fields() -> None:
    breaker = CircuitBreaker(BreakerConfig(max_exact_repeats=2, max_jitter_repeats=2))
    assert not breaker.check_before_dispatch("r2", "search_docs", {"q": "quota", "nonce": "1"}).tripped
    assert not breaker.check_before_dispatch("r2", "search_docs", {"q": "  QUOTA ", "nonce": "2"}).tripped
    s3 = breaker.check_before_dispatch("r2", "search_docs", {"q": "quota", "nonce": "3"})
    assert s3.tripped
    assert "BREAKER_JITTER_REPEAT_LOOP" in s3.reason_codes


def test_ping_pong_cycle_detected() -> None:
    breaker = CircuitBreaker(BreakerConfig(max_exact_repeats=4, max_jitter_repeats=4, max_ping_pong_cycles=2))
    assert not breaker.check_before_dispatch("r3", "search_docs", {"q": "alpha"}).tripped
    assert not breaker.check_before_dispatch("r3", "get_doc", {"id": "a.md"}).tripped
    assert not breaker.check_before_dispatch("r3", "search_docs", {"q": "alpha"}).tripped
    s4 = breaker.check_before_dispatch("r3", "get_doc", {"id": "a.md"})
    assert s4.tripped
    assert s4.ping_pong_detected is True
    assert "BREAKER_PING_PONG_LOOP" in s4.reason_codes


def test_step_and_budget_caps_and_reset() -> None:
    breaker = CircuitBreaker(BreakerConfig(max_steps_per_run=2, max_cost_usd_per_run=0.10))
    assert not breaker.check_before_dispatch("r4", "t1", {"i": 1}, 0.06).tripped
    s2 = breaker.check_before_dispatch("r4", "t2", {"i": 2}, 0.06)
    assert s2.tripped
    assert "BREAKER_BUDGET_CAP_EXCEEDED" in s2.reason_codes

    s3 = breaker.check_before_dispatch("r4", "t3", {"i": 3}, 0.01)
    assert s3.tripped
    assert "BREAKER_STEP_CAP_EXCEEDED" in s3.reason_codes

    breaker.reset("r4")
    assert breaker.snapshot("r4").step_count == 0
    assert not breaker.check_before_dispatch("r4", "t1", {"i": 1}, 0.01).tripped


def test_concurrent_budget_exhaustion_is_atomic() -> None:
    from concurrent.futures import ThreadPoolExecutor

    breaker = CircuitBreaker(
        BreakerConfig(
            max_steps_per_run=100,
            max_cost_usd_per_run=0.25,
            max_exact_repeats=100,
            max_jitter_repeats=100,
            max_ping_pong_cycles=100,
        )
    )

    def invoke(idx: int) -> bool:
        return not breaker.check_before_dispatch(
            "shared-concurrent-run",
            "search_docs",
            {"query": f"distinct-item-{idx}"},
            estimated_cost_usd=0.05,
        ).tripped

    with ThreadPoolExecutor(max_workers=16) as pool:
        outcomes = list(pool.map(invoke, range(40)))

    snap = breaker.snapshot("shared-concurrent-run")
    assert sum(outcomes) == 5
    assert snap.total_cost_usd == 0.25
    assert snap.tripped is True
