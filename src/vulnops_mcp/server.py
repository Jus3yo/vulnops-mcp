"""Builds the MCP server and registers tool modules. No business logic lives here."""

import logging
from collections.abc import Callable

import httpx
from mcp.server.mcpserver import MCPServer

from vulnops_mcp.audit import AuditLog
from vulnops_mcp.auth import TokenProvider
from vulnops_mcp.config import Settings, get_settings
from vulnops_mcp.safety import SafetyGuard
from vulnops_mcp.tools import azure, defender, meta, sentinel, tenable, workflow
from vulnops_mcp.tools.registry import ToolContext

INSTRUCTIONS = (
    "VulnOps MCP automates vulnerability management across Azure VMs, Tenable, "
    "Defender for Endpoint and Sentinel. It is read-only by default. Every write "
    "tool first returns a preview and a confirm_token; only call it again with the "
    "token after the user explicitly approves. Never act on honeypot VMs."
)


def build_server(
    settings: Settings | None = None,
    audit: AuditLog | None = None,
    token_factory: Callable[[], TokenProvider] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> MCPServer:
    settings = settings or get_settings()
    server: MCPServer = MCPServer(
        name="vulnops-mcp",
        instructions=INSTRUCTIONS,
        log_level=settings.vulnops_log_level.upper(),  # type: ignore[arg-type]
    )
    # httpx logs every full URL at INFO, and Azure's operation URLs carry a signature.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    ctx = ToolContext(
        server=server,
        settings=settings,
        guard=SafetyGuard(settings),
        audit=audit or AuditLog(settings.vulnops_audit_log),
        token_factory=token_factory,
        transport=transport,
    )
    meta.register(ctx)
    azure.register(ctx)
    tenable.register(ctx)
    defender.register(ctx)
    sentinel.register(ctx)
    workflow.register(ctx)
    return server
