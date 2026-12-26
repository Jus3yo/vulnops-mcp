"""How tool modules register tools, so audit and write gating can't be forgotten."""

import functools
import inspect
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, TypeVar, cast

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import ValidationError

from vulnops_mcp.audit import AuditLog
from vulnops_mcp.auth import AzureCliTokenProvider, TokenProvider
from vulnops_mcp.config import Settings
from vulnops_mcp.errors import UNEXPECTED_HINT, VulnOpsError
from vulnops_mcp.redaction import redact_text
from vulnops_mcp.safety import SafetyGuard

F = TypeVar("F", bound=Callable[..., Any])

ARGUMENT_HINT = "Correct the input and call the tool again; unchanged it will fail the same way."
MAX_UNEXPECTED_CHARS = 500


def format_error(exc: Exception) -> str:
    """One readable line for the model: type, upstream status/code, verbatim message, hint."""
    if isinstance(exc, VulnOpsError):
        parts = [type(exc).__name__]
        if exc.service:
            parts.append(f"[{exc.service}]")
        if exc.status_code:
            parts.append(f"HTTP {exc.status_code}")
        if exc.code:
            parts.append(exc.code)
        text = " ".join(parts) + f": {exc.message}"
        return f"{text} Hint: {exc.hint}" if exc.hint else text
    text = redact_text(f"{type(exc).__name__}: {exc}")
    # A ValidationError here is an upstream answer we could not parse, not a bad argument.
    if isinstance(exc, ValueError) and not isinstance(exc, ValidationError):
        return f"{text} Hint: {ARGUMENT_HINT}"
    return f"{text[:MAX_UNEXPECTED_CHARS]} Hint: {UNEXPECTED_HINT}"


def as_tool_errors[G: Callable[..., Any]](fn: G) -> G:
    """Turn failures into ``ToolError`` so the model sees the real message.

    Without this the MCP SDK hides any other exception behind a generic
    "Error executing tool" text, which would swallow refusals and upstream errors.
    """
    if inspect.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return await fn(*args, **kwargs)
            except Exception as exc:
                raise ToolError(format_error(exc)) from exc

        return cast(G, async_wrapper)

    @functools.wraps(fn)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            raise ToolError(format_error(exc)) from exc

    return cast(G, sync_wrapper)


@dataclass
class ToolContext:
    server: MCPServer
    settings: Settings
    guard: SafetyGuard
    audit: AuditLog
    # Overridable in tests: where Azure tokens come from and which HTTP transport to use.
    token_factory: Callable[[], TokenProvider] | None = None
    transport: httpx.AsyncBaseTransport | None = field(default=None)

    def tokens(self) -> TokenProvider:
        if self.token_factory is not None:
            return self.token_factory()
        return AzureCliTokenProvider(self.settings.azure_tenant_id)

    def read_tool(self, name: str) -> Callable[[F], F]:
        """Register a read-only tool (always available, always audited)."""

        def decorator(fn: F) -> F:
            self.server.tool(name=name, annotations=ToolAnnotations(read_only_hint=True))(
                as_tool_errors(self.audit.wrap(name, fn))
            )
            return fn

        return decorator

    def write_tool(self, name: str) -> Callable[[F], F]:
        """Register a write tool, only when writes are enabled. The tool body must call
        ``ctx.guard.require_write(...)`` and return the ``PendingApproval`` if one is given."""

        def decorator(fn: F) -> F:
            if self.settings.vulnops_allow_writes:
                self.server.tool(
                    name=name,
                    annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True),
                )(as_tool_errors(self.audit.wrap(name, fn)))
            return fn

        return decorator
