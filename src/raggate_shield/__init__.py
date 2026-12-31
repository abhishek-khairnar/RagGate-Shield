"""RagGate-Shield: Pre-execution RAG Index Sync Auditor & Agent Security Gateway."""

__version__ = "0.3.0"

from .auditor import IndexAuditor
from .breaker import CircuitBreaker
from .gateway import RagGateGateway, create_app
from .manifest_store import ManifestStore, PgVectorManifestAdapter, SQLiteManifestStore
from .mcp_adapter import MCPGatewayAdapter
from .scanner import ContentScanner
from .sdk import ToolCallBlockedError, dispatch_openai_tool_calls, guard_tool_call

__all__ = [
    "CircuitBreaker",
    "ContentScanner",
    "IndexAuditor",
    "MCPGatewayAdapter",
    "ManifestStore",
    "PgVectorManifestAdapter",
    "RagGateGateway",
    "SQLiteManifestStore",
    "ToolCallBlockedError",
    "__version__",
    "create_app",
    "dispatch_openai_tool_calls",
    "guard_tool_call",
]
