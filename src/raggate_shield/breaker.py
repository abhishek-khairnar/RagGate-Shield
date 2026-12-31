"""Deterministic loop and budget circuit breaker executed before tool dispatch."""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from .models import BreakerConfig, BreakerStateSnapshot

_WHITESPACE_RE = re.compile(r"\s+")


def _canonicalize(value: Any, normalize_text: bool = False, volatile_keys: set[str] | None = None) -> Any:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key in sorted(value.keys(), key=str):
            if volatile_keys and str(key).lower() in volatile_keys:
                continue
            result[str(key)] = _canonicalize(
                value[key],
                normalize_text=normalize_text,
                volatile_keys=volatile_keys,
            )
        return result
    if isinstance(value, list):
        return [
            _canonicalize(item, normalize_text=normalize_text, volatile_keys=volatile_keys)
            for item in value
        ]
    if isinstance(value, str):
        text = _WHITESPACE_RE.sub(" ", value.strip())
        return text.lower() if normalize_text else text
    if isinstance(value, float):
        return round(value, 6)
    return value


def canonical_args_hash(tool_name: str, args: dict[str, Any]) -> str:
    payload = {
        "tool": tool_name,
        "args": _canonicalize(args, normalize_text=False),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def normalized_jitter_hash(tool_name: str, args: dict[str, Any], volatile_keys: set[str]) -> str:
    payload = {
        "tool": tool_name.lower().strip(),
        "args": _canonicalize(args, normalize_text=True, volatile_keys=volatile_keys),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def _detect_ping_pong(sequence: list[str], min_cycles: int = 2) -> bool:
    """Detect repeating period-2 (A,B,A,B) or period-3 (A,B,C,A,B,C) call cycles."""
    for period in (2, 3):
        needed = period * min_cycles
        if len(sequence) < needed:
            continue
        tail = sequence[-needed:]
        unit = tail[:period]
        # Ignore homogeneous repeats (handled by repeat detector).
        if len(set(unit)) == 1:
            continue
        if all(tail[i : i + period] == unit for i in range(0, needed, period)):
            return True
    return False


@dataclass
class _RunState:
    step_count: int = 0
    total_cost_usd: float = 0.0
    exact_history: deque[str] = field(default_factory=deque)
    jitter_history: deque[str] = field(default_factory=deque)
    cycle_history: deque[str] = field(default_factory=deque)
    tool_counts: dict[str, int] = field(default_factory=dict)
    tripped: bool = False
    last_reasons: list[str] = field(default_factory=list)


class CircuitBreaker:
    """Pre-dispatch loop & budget circuit breaker scoped per run_id."""

    def __init__(self, config: BreakerConfig | None = None) -> None:
        self.config = config or BreakerConfig()
        self._volatile_keys = {k.lower() for k in self.config.volatile_arg_keys}
        self._lock = threading.Lock()
        self._runs: dict[str, _RunState] = {}

    def _get_or_create(self, run_id: str) -> _RunState:
        state = self._runs.get(run_id)
        if state is None:
            state = _RunState(
                exact_history=deque(maxlen=max(self.config.repeat_window_size, 4)),
                jitter_history=deque(maxlen=max(self.config.jitter_window_size, 4)),
                cycle_history=deque(maxlen=max(self.config.jitter_window_size, 6)),
            )
            self._runs[run_id] = state
        return state

    def check_before_dispatch(
        self,
        run_id: str,
        tool_name: str,
        args: dict[str, Any],
        estimated_cost_usd: float = 0.0,
        max_calls_for_tool: int | None = None,
    ) -> BreakerStateSnapshot:
        """Evaluate step cap, dollar budget cap, exact/jitter loops, and ping-pong cycles BEFORE dispatch."""
        exact_hash = canonical_args_hash(tool_name, args)
        jitter_hash = normalized_jitter_hash(tool_name, args, self._volatile_keys)

        with self._lock:
            state = self._get_or_create(run_id)
            next_step = state.step_count + 1
            projected_cost = state.total_cost_usd + max(0.0, float(estimated_cost_usd))

            # Track attempts inside sliding windows so loops trip deterministically.
            state.exact_history.append(exact_hash)
            state.jitter_history.append(jitter_hash)
            state.cycle_history.append(f"{tool_name}:{jitter_hash}")

            repeat_count = sum(1 for h in state.exact_history if h == exact_hash)
            jitter_count = sum(1 for h in state.jitter_history if h == jitter_hash)
            ping_pong = _detect_ping_pong(
                list(state.cycle_history),
                min_cycles=max(2, self.config.max_ping_pong_cycles),
            )
            next_tool_count = state.tool_counts.get(tool_name, 0) + 1

            reasons: list[str] = []
            if next_step > self.config.max_steps_per_run:
                reasons.append("BREAKER_STEP_CAP_EXCEEDED")
            if projected_cost > self.config.max_cost_usd_per_run + 1e-9:
                reasons.append("BREAKER_BUDGET_CAP_EXCEEDED")
            if repeat_count > self.config.max_exact_repeats:
                reasons.append("BREAKER_EXACT_REPEAT_LOOP")
            elif jitter_count > self.config.max_jitter_repeats:
                reasons.append("BREAKER_JITTER_REPEAT_LOOP")
            if ping_pong:
                reasons.append("BREAKER_PING_PONG_LOOP")
            if max_calls_for_tool is not None and max_calls_for_tool >= 0 and next_tool_count > max_calls_for_tool:
                reasons.append("BREAKER_TOOL_CALL_CAP_EXCEEDED")

            tripped = bool(reasons)
            state.step_count = next_step
            if not tripped:
                state.total_cost_usd = projected_cost
                state.tool_counts[tool_name] = next_tool_count
            else:
                state.tripped = True
                state.last_reasons = list(reasons)

            return BreakerStateSnapshot(
                run_id=run_id,
                step_count=state.step_count,
                total_cost_usd=round(state.total_cost_usd, 6),
                args_hash=exact_hash,
                normalized_hash=jitter_hash,
                repeat_count=repeat_count,
                jitter_repeat_count=jitter_count,
                ping_pong_detected=ping_pong,
                tripped=tripped,
                reason_codes=reasons,
            )

    def snapshot(self, run_id: str) -> BreakerStateSnapshot:
        with self._lock:
            state = self._runs.get(run_id)
            if state is None:
                return BreakerStateSnapshot(run_id=run_id)
            return BreakerStateSnapshot(
                run_id=run_id,
                step_count=state.step_count,
                total_cost_usd=round(state.total_cost_usd, 6),
                args_hash=state.exact_history[-1] if state.exact_history else "",
                normalized_hash=state.jitter_history[-1] if state.jitter_history else "",
                repeat_count=0,
                jitter_repeat_count=0,
                ping_pong_detected=False,
                tripped=state.tripped,
                reason_codes=list(state.last_reasons),
            )

    def reset(self, run_id: str) -> None:
        with self._lock:
            self._runs.pop(run_id, None)
