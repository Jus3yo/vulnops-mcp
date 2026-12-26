"""Microsoft Sentinel incidents (ARM ``Microsoft.SecurityInsights``), operator's token.

No MCP imports here: this module only knows HTTP and data models.
"""

import re
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from vulnops_mcp import auth
from vulnops_mcp.clients.azure_compute import (
    ARM_BASE,
    ARM_HOST,
    validate_name,
    validate_subscription,
)
from vulnops_mcp.clients.base import ApiClient, HeaderFactory
from vulnops_mcp.errors import NEXT_LINK_HINT, UpstreamError

SENTINEL_API = "2023-02-01"
STATUSES = ("New", "Active", "Closed")
SEVERITIES = ("Informational", "Low", "Medium", "High")
CLASSIFICATIONS = ("BenignPositive", "FalsePositive", "TruePositive", "Undetermined")
_GUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")
MAX_PAGES = 10


def validate_incident_id(value: str) -> str:
    if not _GUID_RE.match(value):
        raise ValueError(f"Invalid incident id {value!r} (the incident's GUID name).")
    return value


class Incident(BaseModel):
    incident_id: str
    number: int | None = None
    title: str | None = None
    severity: str | None = None
    status: str | None = None
    owner: str | None = None
    classification: str | None = None
    created: str | None = None
    last_modified: str | None = None
    alerts_count: int | None = None
    tactics: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    labels: list[str] = Field(default_factory=list)
    url: str | None = None
    etag: str | None = None


def incident_from_arm(raw: dict[str, Any]) -> Incident:
    p = raw.get("properties") or {}
    owner = p.get("owner") or {}
    extra = p.get("additionalData") or {}
    return Incident(
        incident_id=raw["name"],
        number=p.get("incidentNumber"),
        title=p.get("title"),
        severity=p.get("severity"),
        status=p.get("status"),
        owner=owner.get("userPrincipalName") or owner.get("email") or owner.get("assignedTo"),
        classification=p.get("classification"),
        created=p.get("createdTimeUtc"),
        last_modified=p.get("lastModifiedTimeUtc"),
        alerts_count=extra.get("alertsCount"),
        tactics=[str(t) for t in extra.get("tactics") or []],
        products=[str(x) for x in extra.get("alertProductNames") or []],
        labels=[str(lb.get("labelName")) for lb in p.get("labels") or [] if lb.get("labelName")],
        url=p.get("incidentUrl"),
        etag=raw.get("etag"),
    )


class SentinelClient:
    def __init__(self, api: ApiClient, subscription_id: str, resource_group: str, workspace: str):
        self._api = api
        self._base = (
            f"/subscriptions/{validate_subscription(subscription_id)}"
            f"/resourceGroups/{validate_name(resource_group, 'Sentinel resource group')}"
            "/providers/Microsoft.OperationalInsights/workspaces/"
            f"{validate_name(workspace, 'Sentinel workspace name')}"
            "/providers/Microsoft.SecurityInsights"
        )

    @classmethod
    def from_tokens(
        cls,
        tokens: auth.TokenProvider,
        subscription_id: str,
        resource_group: str,
        workspace: str,
        **kwargs: Any,
    ) -> "SentinelClient":
        async def headers() -> dict[str, str]:
            return {"Authorization": f"Bearer {await tokens.get_token(auth.ARM_SCOPE)}"}

        factory: HeaderFactory = headers
        api = ApiClient("sentinel", ARM_BASE, factory, **kwargs)
        return cls(api, subscription_id, resource_group, workspace)

    async def aclose(self) -> None:
        await self._api.aclose()

    def _incident_path(self, incident_id: str) -> str:
        return f"{self._base}/incidents/{validate_incident_id(incident_id)}"

    # ---- reads --------------------------------------------------------------------

    async def list_incidents(self, odata_filter: str | None, top: int) -> list[Incident]:
        params: dict[str, Any] = {
            "api-version": SENTINEL_API,
            "$orderby": "properties/createdTimeUtc desc",
            "$top": top,
        }
        if odata_filter:
            params["$filter"] = odata_filter
        body = await self._api.get(f"{self._base}/incidents", params=params)
        items: list[dict[str, Any]] = []
        for _ in range(MAX_PAGES):
            items.extend(body.get("value") or [])
            next_link = body.get("nextLink")
            if not next_link or len(items) >= top:
                break
            if urlparse(next_link).hostname != ARM_HOST:
                raise UpstreamError(
                    f"Refusing to follow nextLink to {next_link}",
                    service="sentinel",
                    hint=NEXT_LINK_HINT,
                )
            body = await self._api.get(next_link)
        return [incident_from_arm(i) for i in items[:top] if i.get("name")]

    async def get_incident(self, incident_id: str) -> Incident:
        raw = await self._api.get(
            self._incident_path(incident_id), params={"api-version": SENTINEL_API}
        )
        return incident_from_arm(raw)

    async def get_incident_raw(self, incident_id: str) -> dict[str, Any]:
        body: dict[str, Any] = await self._api.get(
            self._incident_path(incident_id), params={"api-version": SENTINEL_API}
        )
        return body

    async def incident_alerts(self, incident_id: str) -> list[dict[str, Any]]:
        body = await self._api.post(
            f"{self._incident_path(incident_id)}/alerts",
            params={"api-version": SENTINEL_API},
            retry=True,  # a read exposed as POST
        )
        out = []
        for a in body.get("value") or []:
            p = a.get("properties") or {}
            out.append(
                {
                    "name": p.get("alertDisplayName"),
                    "severity": p.get("severity"),
                    "status": p.get("status"),
                    "product": p.get("productName"),
                    "time": p.get("timeGenerated"),
                    "tactics": p.get("tactics") or [],
                    "description": p.get("description"),
                }
            )
        return out

    async def incident_entities(self, incident_id: str) -> list[dict[str, Any]]:
        body = await self._api.post(
            f"{self._incident_path(incident_id)}/entities",
            params={"api-version": SENTINEL_API},
            retry=True,  # a read exposed as POST
        )
        out = []
        for e in body.get("entities") or []:
            p = e.get("properties") or {}
            out.append({"kind": e.get("kind"), "name": p.get("friendlyName")})
        return out

    # ---- writes (callers must have passed the approval gate; never retried) ---------

    async def add_comment(self, incident_id: str, comment_id: str, message: str) -> dict[str, Any]:
        body = await self._api.put(
            f"{self._incident_path(incident_id)}/comments/{validate_incident_id(comment_id)}",
            params={"api-version": SENTINEL_API},
            json={"properties": {"message": message}},
        )
        p = (body or {}).get("properties") or {}
        return {"comment_id": comment_id, "created": p.get("createdTimeUtc")}

    async def put_incident(self, incident_id: str, raw: dict[str, Any]) -> Incident:
        """Replace the incident with ``raw`` (must carry the current etag)."""
        body = await self._api.put(
            self._incident_path(incident_id), params={"api-version": SENTINEL_API}, json=raw
        )
        return incident_from_arm(body)
