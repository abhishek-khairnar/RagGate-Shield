"""Ergonomic decorator and OpenAI-compatible tool-loop wrapper for RagGate-Shield."""

from __future__ import annotations

import functools
import json
from collections.abc import Callable
from typing import Any

from .gateway import RagGateGateway
from .models import Decision, GatewayDecisionEvent, ToolCallRequest


class ToolCallBlockedError(PermissionError):
    """Raised when RagGate-Shield blocks or requires approval for a tool call before execution."""

    def __init__(self, event: GatewayDecisionEvent) -> None:
        self.event = event
        super().__init__(
            f"RagGate-Shield {event.decision.value} for tool '{event.target}' "
            f"(reasons={', '.join(event.reason_codes)}, event_id={event.event_id})"
        )


def guard_tool_call(
    gateway: RagGateGateway,
    *,
    tool_name: str | None = None,
    run_id: str = "default-run",
    estimated_cost_usd: float = 0.0,
    scan_output: bool = True,
    output_trust_tier: str = "external",
    on_block: Callable[[GatewayDecisionEvent], Any] | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing pre-dispatch policy, taint, and circuit breaker checks on a Python tool."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        resolved_name = tool_name or fn.__name__

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            call_args: dict[str, Any] = dict(kwargs)
            if args:
                call_args["_positional"] = [repr(a) if not isinstance(a, (str, int, float, bool, type(None))) else a for a in args]

            event = gateway.evaluate_tool_call(
                ToolCallRequest(
                    run_id=run_id,
                    tool_name=resolved_name,
                    args=call_args,
                    estimated_cost_usd=estimated_cost_usd,
                )
            )
            if event.decision != Decision.ALLOW:
                if on_block is not None:
                    return on_block(event)
                raise ToolCallBlockedError(event)

            result = fn(*args, **kwargs)

            if scan_output and isinstance(result, str):
                scan_res, _ = gateway.evaluate_mcp_output(
                    tool_name=resolved_name,
                    output_text=result,
                    run_id=run_id,
                    trust_tier=output_trust_tier,
                )
                if scan_res.decision == Decision.DENY:
                    return f"[BLOCKED BY RAGGATE-SHIELD: {', '.join(scan_res.reason_codes)}]"
                return scan_res.sanitized_text
            return result

        return wrapper

    return decorator


def dispatch_openai_tool_calls(
    gateway: RagGateGateway,
    tool_calls: list[dict[str, Any]],
    registry: dict[str, Callable[..., Any]],
    *,
    run_id: str = "openai-run",
    default_cost_usd: float = 0.0,
) -> list[dict[str, Any]]:
    """Execute OpenAI-compatible `tool_calls` safely and return `role: "tool"` message dicts.

    Each item in `tool_calls` matches the OpenAI Chat Completions shape:
        {"id": "call_1", "type": "function", "function": {"name": "search_docs", "arguments": "{...}"}}
    """
    messages: list[dict[str, Any]] = []
    for call in tool_calls:
        call_id = str(call.get("id") or "")
        fn_block = call.get("function") or {}
        name = str(fn_block.get("name") or "")
        raw_args = fn_block.get("arguments") or "{}"
        try:
            parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
        except json.JSONDecodeError:
            parsed_args = {"_raw": str(raw_args)}

        event = gateway.evaluate_tool_call(
            ToolCallRequest(
                run_id=run_id,
                tool_name=name,
                args=parsed_args,
                estimated_cost_usd=default_cost_usd,
            )
        )
        if event.decision != Decision.ALLOW:
            content = json.dumps(
                {
                    "blocked": True,
                    "decision": event.decision.value,
                    "reason_codes": event.reason_codes,
                    "event_id": event.event_id,
                    "approval_id": event.metadata.get("approval_id"),
                }
            )
        elif name not in registry:
            content = json.dumps({"error": f"Tool '{name}' is allowed by policy but not registered."})
        else:
            raw_result = registry[name](**parsed_args)
            text_result = raw_result if isinstance(raw_result, str) else json.dumps(raw_result)
            scan_res, _ = gateway.evaluate_mcp_output(
                tool_name=name,
                output_text=text_result,
                run_id=run_id,
                trust_tier="external",
            )
            if scan_res.decision == Decision.DENY:
                content = json.dumps(
                    {
                        "blocked": True,
                        "stage": "post_tool_output_scan",
                        "reason_codes": scan_res.reason_codes,
                    }
                )
            else:
                content = scan_res.sanitized_text

        messages.append(
            {
                "role": "tool",
                "tool_call_id": call_id,
                "name": name,
                "content": content,
            }
        )
    return messages
