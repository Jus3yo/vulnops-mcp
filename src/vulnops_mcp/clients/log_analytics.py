"""Log Analytics query API (the workspace behind Sentinel), operator's ``az login`` token.

No MCP imports here: this module only knows HTTP and data models.
"""

import re
from typing import Any

from vulnops_mcp import auth
from vulnops_mcp.clients.base import ApiClient, HeaderFactory

LOG_ANALYTICS_BASE = "https://api.loganalytics.io"
_GUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")


def validate_workspace_id(value: str) -> str:
    if not _GUID_RE.match(value):
        raise ValueError(
            f"Invalid LOG_ANALYTICS_WORKSPACE_ID {value!r}: use the workspace's customer id (GUID)."
        )
    return value


class LogAnalyticsClient:
    def __init__(self, api: ApiClient) -> None:
        self._api = api

    @classmethod
    def from_tokens(cls, tokens: auth.TokenProvider, **kwargs: Any) -> "LogAnalyticsClient":
        async def headers() -> dict[str, str]:
            return {"Authorization": f"Bearer {await tokens.get_token(auth.LOG_ANALYTICS_SCOPE)}"}

        factory: HeaderFactory = headers
        return cls(ApiClient("log_analytics", LOG_ANALYTICS_BASE, factory, **kwargs))

    async def aclose(self) -> None:
        await self._api.aclose()

    async def query(self, workspace_id: str, query: str, timespan: str) -> dict[str, Any]:
        """Run KQL over ``timespan`` (ISO 8601 duration). Returns the first table as
        ``columns`` + ``rows`` (each row a dict). KQL only reads, so retrying is safe."""
        body = await self._api.post(
            f"/v1/workspaces/{validate_workspace_id(workspace_id)}/query",
            json={"query": query, "timespan": timespan},
            retry=True,
        )
        tables = body.get("tables") or [{}]
        table = tables[0]
        columns = [c.get("name") for c in table.get("columns") or []]
        rows = [dict(zip(columns, r, strict=False)) for r in table.get("rows") or []]
        return {"columns": columns, "rows": rows, "tables": len(body.get("tables") or [])}
