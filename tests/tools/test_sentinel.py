"""Sentinel tools (Phase 6): KQL limits, incident reads, approved comment and update."""

import json
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
import respx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from tests.fakes import FAKE_SUB_A, FAKE_WORKSPACE, FakeTokens
from tests.sentinel_mocks import INC, INC_ID, load, mock_sentinel
from vulnops_mcp.config import Settings
from vulnops_mcp.server import build_server
from vulnops_mcp.tools.sentinel import incident_filter

READS = {"sentinel_query_logs", "sentinel_list_incidents", "sentinel_get_incident"}
WRITES = {"sentinel_add_incident_comment", "sentinel_update_incident"}


@pytest.fixture
def lab(settings: Settings) -> Settings:
    return settings.model_copy(
        update={
            "azure_subscription_ids": [FAKE_SUB_A],
            "azure_subscription_id": None,
            "log_analytics_workspace_id": FAKE_WORKSPACE,
            "sentinel_resource_group": "rg-sec",
            "sentinel_workspace_name": "ws-lab",
        }
    )


@pytest.fixture
def writable(lab: Settings) -> Settings:
    return lab.model_copy(update={"vulnops_allow_writes": True})


def server(settings: Settings) -> MCPServer:
    return build_server(settings, token_factory=FakeTokens)


async def call(srv: MCPServer, tool: str, args: dict[str, Any]) -> Any:
    result = await srv.call_tool(tool, args)
    return result.structured_content  # type: ignore[union-attr]


async def test_registration(lab: Settings, writable: Settings) -> None:
    ro = {t.name: t for t in await build_server(lab).list_tools()}
    assert ro.keys() >= READS and not ro.keys() & WRITES
    for name in READS:
        assert ro[name].annotations.read_only_hint is True  # type: ignore[union-attr]
    rw = {t.name: t for t in await build_server(writable).list_tools()}
    for name in WRITES:
        assert "NEEDS APPROVAL" in (rw[name].description or "")


@respx.mock
async def test_query_logs(lab: Settings) -> None:
    mock_sentinel(respx.mock)
    out = await call(
        server(lab), "sentinel_query_logs", {"query": "AzureActivity", "hours": 48, "row_limit": 2}
    )
    assert json.loads(respx.calls.last.request.content)["timespan"] == "PT48H"
    assert out["total_rows"] == 3 and out["returned"] == 2 and out["truncated"] is True
    assert out["rows"][0]["OperationNameValue"].endswith("RUNCOMMAND/ACTION")


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({"query": " "}, "query must be"),
        ({"query": "x", "hours": 0}, "hours must be"),
        ({"query": "x", "hours": 721}, "hours must be"),
        ({"query": "x", "row_limit": 1001}, "row_limit must be"),
    ],
)
async def test_query_validation(lab: Settings, args: dict[str, Any], message: str) -> None:
    with pytest.raises(ToolError, match=message):
        await call(server(lab), "sentinel_query_logs", args)


async def test_missing_configuration(settings: Settings) -> None:
    with pytest.raises(ToolError, match="LOG_ANALYTICS_WORKSPACE_ID"):
        await call(server(settings), "sentinel_query_logs", {"query": "x"})
    with pytest.raises(ToolError, match="SENTINEL_RESOURCE_GROUP"):
        await call(server(settings), "sentinel_list_incidents", {})


@respx.mock
async def test_list_and_get_incident(lab: Settings) -> None:
    mock_sentinel(respx.mock)
    srv = server(lab)
    out = await call(
        srv, "sentinel_list_incidents", {"status": ["new", "Active"], "severity": ["medium"]}
    )
    assert "(properties/status eq 'New' or properties/status eq 'Active')" in out["filter"]
    assert [i["number"] for i in out["incidents"]] == [42, 41]
    assert "etag" not in out["incidents"][0]
    one = await call(srv, "sentinel_get_incident", {"incident_id": INC_ID})
    assert one["alerts"][0]["severity"] == "Medium"
    assert one["entities"][0] == {"kind": "Host", "name": "vm-web-01"}
    bare = await call(
        srv,
        "sentinel_get_incident",
        {"incident_id": INC_ID, "include_alerts": False, "include_entities": False},
    )
    assert "alerts" not in bare and "entities" not in bare


def test_incident_filter() -> None:
    now = datetime(2026, 12, 7, 6, 0, tzinfo=UTC)
    assert (
        incident_filter(None, None, 7, now) == "properties/createdTimeUtc ge 2026-11-30T06:00:00Z"
    )
    with pytest.raises(ValueError, match="Invalid status 'Open'"):
        incident_filter(["Open"], None, 7, now)
    with pytest.raises(ValueError, match="Invalid severity"):
        incident_filter(None, ["Critical"], 7, now)
    with pytest.raises(ValueError, match="days must be"):
        incident_filter(None, None, 0, now)


@respx.mock
async def test_comment_preview_then_execute(writable: Settings) -> None:
    mock_sentinel(respx.mock)
    route = respx.put(url__startswith=f"{INC}/comments/").mock(
        return_value=httpx.Response(200, json={"properties": {"createdTimeUtc": "t"}})
    )
    srv = server(writable)
    args = {"incident_id": INC_ID, "message": " Patched KB5099999, rescan clean. "}
    pending = await call(srv, "sentinel_add_incident_comment", args)
    preview = pending["preview"]
    assert preview["incident"]["number"] == 42
    assert preview["message"] == "Patched KB5099999, rescan clean."
    assert not route.called
    done = await call(
        srv, "sentinel_add_incident_comment", {**args, "confirm_token": pending["confirm_token"]}
    )
    assert route.calls.last.request.url.path.endswith(preview["comment_id"])
    assert done["comment_id"] == preview["comment_id"]


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({"incident_id": "42", "message": "x"}, "Invalid incident id"),
        ({"incident_id": INC_ID, "message": " "}, "message must be"),
    ],
)
async def test_comment_validation(writable: Settings, args: dict[str, Any], message: str) -> None:
    with pytest.raises(ToolError, match=message):
        await call(server(writable), "sentinel_add_incident_comment", args)


@respx.mock
async def test_close_incident_preview_then_execute(writable: Settings) -> None:
    mock_sentinel(respx.mock)
    put = respx.put(INC).mock(return_value=httpx.Response(200, json=load("incident.json")))
    srv = server(writable)
    args = {
        "incident_id": INC_ID,
        "status": "closed",
        "classification": "truepositive",
        "classification_comment": "Remediated by patching",
        "owner": "student@example.com",
    }
    pending = await call(srv, "sentinel_update_incident", args)
    preview = pending["preview"]
    assert preview["before"]["status"] == "New"
    assert preview["after"]["status"] == "Closed"
    assert preview["after"]["owner"] == {"userPrincipalName": "student@example.com"}
    assert not put.called
    await call(srv, "sentinel_update_incident", {**args, "confirm_token": pending["confirm_token"]})
    body = json.loads(put.calls.last.request.content)
    assert body["etag"] == '"etag-1"'
    props = body["properties"]
    assert props["status"] == "Closed" and props["classification"] == "TruePositive"
    assert props["title"].startswith("Suspicious PowerShell")
    assert "incidentNumber" not in props and "additionalData" not in props


@respx.mock
async def test_update_refused_if_incident_changed(writable: Settings) -> None:
    mock_sentinel(respx.mock)
    put = respx.put(INC)
    srv = server(writable)
    args = {
        "incident_id": INC_ID,
        "severity": "High",
        "owner": "88888888-8888-8888-8888-888888888888",
    }
    pending = await call(srv, "sentinel_update_incident", args)
    assert pending["preview"]["after"]["owner"] == {
        "objectId": "88888888-8888-8888-8888-888888888888"
    }
    changed = load("incident.json")
    changed["etag"] = '"etag-2"'
    respx.get(INC).mock(return_value=httpx.Response(200, json=changed))
    with pytest.raises(ToolError, match="incident changed after the preview"):
        await call(
            srv, "sentinel_update_incident", {**args, "confirm_token": pending["confirm_token"]}
        )
    assert not put.called


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({}, "Nothing to change"),
        ({"status": "Closed"}, "needs a classification"),
        ({"classification": "Maybe"}, "Invalid classification"),
    ],
)
async def test_update_validation(writable: Settings, args: dict[str, Any], message: str) -> None:
    with pytest.raises(ToolError, match=message):
        await call(server(writable), "sentinel_update_incident", {"incident_id": INC_ID, **args})
