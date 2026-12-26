"""Sentinel / Log Analytics tools (Phase 6). Queries and incident reads are always
available; commenting on and updating incidents need ``VULNOPS_ALLOW_WRITES=true`` and the
user's approval (preview + confirm_token)."""

import re
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

from vulnops_mcp.clients.log_analytics import LogAnalyticsClient
from vulnops_mcp.clients.sentinel import (
    CLASSIFICATIONS,
    SEVERITIES,
    STATUSES,
    SentinelClient,
    validate_incident_id,
)
from vulnops_mcp.errors import STALE_PREVIEW_HINT, SafetyRefusalError
from vulnops_mcp.safety import PendingApproval
from vulnops_mcp.tools.registry import ToolContext

MAX_ROWS = 1000
MAX_HOURS = 24 * 30
MAX_QUERY_CHARS = 10_000
MAX_COMMENT_CHARS = 30_000
_GUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")
# Fields sent back when updating an incident (read-only fields are left out).
UPDATABLE = (
    "title",
    "description",
    "severity",
    "status",
    "owner",
    "labels",
    "classification",
    "classificationComment",
    "classificationReason",
    "firstActivityTimeUtc",
    "lastActivityTimeUtc",
)


def _canonical(value: str, allowed: tuple[str, ...], what: str) -> str:
    for a in allowed:
        if a.lower() == value.strip().lower():
            return a
    raise ValueError(f"Invalid {what} {value!r}. Allowed: {', '.join(allowed)}")


def incident_filter(
    statuses: list[str] | None, severities: list[str] | None, days: int, now: datetime
) -> str:
    """OData filter for the incidents list, from validated values only."""
    if not 1 <= days <= 365:
        raise ValueError("days must be between 1 and 365.")
    since = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    parts = [f"properties/createdTimeUtc ge {since}"]
    for field, values, allowed in (
        ("status", statuses, STATUSES),
        ("severity", severities, SEVERITIES),
    ):
        if values:
            clean = [_canonical(v, allowed, field) for v in values]
            parts.append("(" + " or ".join(f"properties/{field} eq '{v}'" for v in clean) + ")")
    return " and ".join(parts)


def register(ctx: ToolContext) -> None:
    settings = ctx.settings
    guard = ctx.guard

    @asynccontextmanager
    async def log_analytics() -> AsyncIterator[LogAnalyticsClient]:
        tokens = ctx.tokens()
        client = LogAnalyticsClient.from_tokens(tokens, transport=ctx.transport)
        try:
            yield client
        finally:
            await client.aclose()
            await tokens.close()

    @asynccontextmanager
    async def sentinel() -> AsyncIterator[SentinelClient]:
        sub = settings.sentinel_subscription_id or next(iter(settings.subscription_ids), None)
        if not (sub and settings.sentinel_resource_group and settings.sentinel_workspace_name):
            raise SafetyRefusalError(
                "Sentinel incidents need SENTINEL_RESOURCE_GROUP, SENTINEL_WORKSPACE_NAME and a "
                "subscription (SENTINEL_SUBSCRIPTION_ID or AZURE_SUBSCRIPTION_IDS) in .env.",
                service="config",
            )
        tokens = ctx.tokens()
        client = SentinelClient.from_tokens(
            tokens,
            sub,
            settings.sentinel_resource_group,
            settings.sentinel_workspace_name,
            transport=ctx.transport,
        )
        try:
            yield client
        finally:
            await client.aclose()
            await tokens.close()

    # ---- reads --------------------------------------------------------------------

    @ctx.read_tool("sentinel_query_logs")
    async def sentinel_query_logs(
        query: str, hours: int = 24, row_limit: int = 100
    ) -> dict[str, Any]:
        """Run a KQL query over the Sentinel / Log Analytics workspace for the last `hours`
        (default 24, max 720). Useful tables: Heartbeat, Update, AzureActivity (VM writes
        and Run Command), SecurityEvent, Event. The workspace is shared, so filter on your
        VM name (Computer / Resource). At most row_limit rows (default 100, max 1000) are
        returned. KQL only reads data. Read-only; no approval needed."""
        workspace = settings.log_analytics_workspace_id
        if not workspace:
            raise SafetyRefusalError(
                "Set LOG_ANALYTICS_WORKSPACE_ID (the workspace's customer id) in .env.",
                service="config",
            )
        text = query.strip()
        if not text or len(text) > MAX_QUERY_CHARS:
            raise ValueError(f"query must be 1-{MAX_QUERY_CHARS} characters.")
        if not 1 <= hours <= MAX_HOURS:
            raise ValueError(f"hours must be between 1 and {MAX_HOURS}.")
        if not 1 <= row_limit <= MAX_ROWS:
            raise ValueError(f"row_limit must be between 1 and {MAX_ROWS}.")
        async with log_analytics() as client:
            result = await client.query(workspace, text, f"PT{hours}H")
        rows = result["rows"]
        return {
            "columns": result["columns"],
            "timespan_hours": hours,
            "total_rows": len(rows),
            "returned": min(len(rows), row_limit),
            "truncated": len(rows) > row_limit,
            "rows": rows[:row_limit],
        }

    @ctx.read_tool("sentinel_list_incidents")
    async def sentinel_list_incidents(
        status: list[str] | None = None,
        severity: list[str] | None = None,
        days: int = 30,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Sentinel incidents created in the last `days` (default 30), newest first,
        optionally filtered by status (New, Active, Closed) and severity (Informational,
        Low, Medium, High). Each has incident_id (for the other sentinel_ tools), number,
        title, severity, status, owner, alert count, tactics and portal URL. Paged.
        Read-only; no approval needed."""
        odata = incident_filter(status, severity, days, datetime.now(UTC))
        async with sentinel() as client:
            incidents = await client.list_incidents(odata, min(offset + limit, 1000))
        page = incidents[offset : offset + limit]
        return {
            "filter": odata,
            "offset": offset,
            "returned": len(page),
            "more": len(incidents) == min(offset + limit, 1000),
            "incidents": [i.model_dump(exclude={"etag"}) for i in page],
        }

    @ctx.read_tool("sentinel_get_incident")
    async def sentinel_get_incident(
        incident_id: str, include_alerts: bool = True, include_entities: bool = True
    ) -> dict[str, Any]:
        """One Sentinel incident by incident_id (GUID from sentinel_list_incidents), with
        its alerts (name, severity, product, tactics) and entities (hosts, accounts, IPs,
        files). Read-only; no approval needed."""
        async with sentinel() as client:
            incident = await client.get_incident(incident_id)
            out: dict[str, Any] = incident.model_dump(exclude={"etag"})
            if include_alerts:
                out["alerts"] = await client.incident_alerts(incident_id)
            if include_entities:
                out["entities"] = await client.incident_entities(incident_id)
        return out

    # ---- writes -------------------------------------------------------------------

    @ctx.write_tool("sentinel_add_incident_comment")
    async def sentinel_add_incident_comment(
        incident_id: str, message: str, confirm_token: str | None = None
    ) -> dict[str, Any]:
        """Add a comment to a Sentinel incident, for example remediation evidence (what
        was patched, scan before/after). Comments cannot be edited from vulnops.
        NEEDS APPROVAL: the first call only returns a preview (incident and the exact
        comment) and a confirm_token. Call again with the same arguments plus
        confirm_token only if the user explicitly approves."""
        validate_incident_id(incident_id)
        text = message.strip()
        if not text or len(text) > MAX_COMMENT_CHARS:
            raise ValueError(f"message must be 1-{MAX_COMMENT_CHARS} characters.")
        async with sentinel() as client:
            incident = await client.get_incident(incident_id)
            preview = {
                "action": "Add a comment to a Sentinel incident",
                "incident": incident.model_dump(
                    include={"incident_id", "number", "title", "status"}
                ),
                "comment_id": str(uuid.uuid4()),
                "message": text,
            }
            args = {"incident_id": incident_id, "message": message, "confirm_token": confirm_token}
            gate = guard.require_write("sentinel_add_incident_comment", args, preview)
            if isinstance(gate, PendingApproval):
                return gate.model_dump()
            approved = gate.preview
            result = await client.add_comment(
                incident_id, approved["comment_id"], approved["message"]
            )
        return {"status": "added", "executed": approved, **result}

    @ctx.write_tool("sentinel_update_incident")
    async def sentinel_update_incident(
        incident_id: str,
        status: str | None = None,
        severity: str | None = None,
        owner: str | None = None,
        classification: str | None = None,
        classification_comment: str | None = None,
        confirm_token: str | None = None,
    ) -> dict[str, Any]:
        """Change a Sentinel incident's status (New, Active, Closed), severity
        (Informational, Low, Medium, High) or owner (UPN or Entra object id). Closing
        needs a classification: BenignPositive, FalsePositive, TruePositive or
        Undetermined (plus an optional classification_comment).
        NEEDS APPROVAL: the first call only returns a before/after preview and a
        confirm_token. Call again with the same arguments plus confirm_token only if the
        user explicitly approves. Refused if the incident changed after the preview."""
        validate_incident_id(incident_id)
        changes: dict[str, Any] = {}
        if status:
            changes["status"] = _canonical(status, STATUSES, "status")
        if severity:
            changes["severity"] = _canonical(severity, SEVERITIES, "severity")
        if owner:
            who = owner.strip()
            changes["owner"] = (
                {"objectId": who} if _GUID_RE.match(who) else {"userPrincipalName": who}
            )
        if classification:
            changes["classification"] = _canonical(
                classification, CLASSIFICATIONS, "classification"
            )
        if classification_comment:
            changes["classificationComment"] = classification_comment.strip()[:1000]
        if not changes:
            raise ValueError("Nothing to change: give status, severity, owner or classification.")
        if changes.get("status") == "Closed" and "classification" not in changes:
            raise ValueError("Closing an incident needs a classification.")
        async with sentinel() as client:
            raw = await client.get_incident_raw(incident_id)
            props = raw.get("properties") or {}
            preview = {
                "action": "Update a Sentinel incident",
                "incident": {
                    "incident_id": incident_id,
                    "number": props.get("incidentNumber"),
                    "title": props.get("title"),
                },
                "before": {k: props.get(k) for k in changes},
                "after": changes,
                "etag": raw.get("etag"),
            }
            args = {
                "incident_id": incident_id,
                "status": status,
                "severity": severity,
                "owner": owner,
                "classification": classification,
                "classification_comment": classification_comment,
                "confirm_token": confirm_token,
            }
            gate = guard.require_write("sentinel_update_incident", args, preview)
            if isinstance(gate, PendingApproval):
                return gate.model_dump()
            approved = gate.preview
            if raw.get("etag") != approved["etag"]:
                raise SafetyRefusalError(
                    "The incident changed after the preview, so nothing was updated. Call "
                    "again without a token for a fresh preview.",
                    service="safety",
                    hint=STALE_PREVIEW_HINT,
                )
            body = {
                "etag": approved["etag"],
                "properties": {
                    **{k: props[k] for k in UPDATABLE if k in props},
                    **approved["after"],
                },
            }
            updated = await client.put_incident(incident_id, body)
        return {
            "status": "updated",
            "executed": approved,
            "incident": updated.model_dump(exclude={"etag"}),
        }
