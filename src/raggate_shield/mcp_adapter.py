"""MCP JSON-RPC 2.0 adapter wrapping tool requests and responses through RagGateGateway."""

from __future__ import annotations

from typing import Any

from .gateway import RagGateGateway
from .models import Decision, ToolCallRequest

MCP_ERROR_POLICY_DENIED = -32001
MCP_ERROR_APPROVAL_REQUIRED = -32002
MCP_ERROR_BREAKER_TRIPPED = -32003


class MCPGatewayAdapter:
    """Intercepts MCP `tools/call` JSON-RPC requests and tool output responses."""

    def __init__(self, gateway: RagGateGateway) -> None:
        self.gateway = gateway

    def intercept_request(
        self,
        rpc_request: dict[str, Any],
        run_id: str = "mcp-run",
        estimated_cost_usd: float = 0.0,
        tainted_sources: list[str] | None = None,
    ) -> dict[str, Any]:
        """Validate an MCP `tools/call` request before dispatch to the MCP server."""
        req_id = rpc_request.get("id")
        method = rpc_request.get("method", "")
        params = rpc_request.get("params") or {}

        if method != "tools/call":
            return {"allowed": True, "request": rpc_request, "event": None, "rpc_error": None}

        tool_name = str(params.get("name") or "")
        arguments = dict(params.get("arguments") or {})

        event = self.gateway.evaluate_tool_call(
            ToolCallRequest(
                run_id=run_id,
                tool_name=tool_name,
                args=arguments,
                estimated_cost_usd=estimated_cost_usd,
                tainted_sources=list(tainted_sources or []),
            )
        )

        if event.decision == Decision.ALLOW:
            return {"allowed": True, "request": rpc_request, "event": event, "rpc_error": None}

        if any(code.startswith("BREAKER_") for code in event.reason_codes):
            error_code = MCP_ERROR_BREAKER_TRIPPED
            message = f"RagGate-Shield circuit breaker tripped for tool '{tool_name}'."
        elif event.decision == Decision.REQUIRE_APPROVAL:
            error_code = MCP_ERROR_APPROVAL_REQUIRED
            message = f"RagGate-Shield requires human approval for tool '{tool_name}'."
        else:
            error_code = MCP_ERROR_POLICY_DENIED
            message = f"RagGate-Shield denied tool '{tool_name}'."

        rpc_error = {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": error_code,
                "message": message,
                "data": {
                    "decision": event.decision.value,
                    "reason_codes": event.reason_codes,
                    "event_id": event.event_id,
                    "args_hash": event.args_hash,
                },
            },
        }
        return {"allowed": False, "request": None, "event": event, "rpc_error": rpc_error}

    def intercept_response(
        self,
        tool_name: str,
        rpc_response: dict[str, Any],
        run_id: str = "mcp-run",
        trust_tier: str = "external",
    ) -> dict[str, Any]:
        """Scan MCP tool output blocks and quarantine/strip malicious payloads."""
        result = rpc_response.get("result") or {}
        content_blocks = result.get("content") or []
        sanitized_blocks: list[dict[str, Any]] = []
        events = []
        overall_tainted = False
        blocked = False

        for block in content_blocks:
            if isinstance(block, dict) and block.get("type") == "text":
                text = str(block.get("text") or "")
                scan_res, event = self.gateway.evaluate_mcp_output(
                    tool_name=tool_name,
                    output_text=text,
                    run_id=run_id,
                    trust_tier=trust_tier,
                )
                events.append(event)
                if scan_res.tainted:
                    overall_tainted = True
                if scan_res.decision == Decision.DENY:
                    blocked = True
                    sanitized_blocks.append(
                        {
                            "type": "text",
                            "text": f"[BLOCKED BY RAGGATE-SHIELD: {', '.join(scan_res.reason_codes)}]",
                        }
                    )
                else:
                    sanitized_blocks.append({**block, "text": scan_res.sanitized_text})
            else:
                sanitized_blocks.append(block)

        updated = {
            **rpc_response,
            "result": {
                **result,
                "content": sanitized_blocks,
                "_raggate": {
                    "tainted": overall_tainted,
                    "blocked": blocked,
                    "event_ids": [e.event_id for e in events],
                },
            },
        }
        return {"response": updated, "tainted": overall_tainted, "blocked": blocked, "events": events}
