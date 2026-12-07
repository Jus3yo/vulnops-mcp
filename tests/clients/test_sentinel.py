import json

import httpx
import pytest
import respx

from tests.fakes import FAKE_SUB_A, FakeTokens
from tests.sentinel_mocks import INC, INC_ID, INCIDENTS, load, mock_sentinel
from vulnops_mcp.clients.sentinel import SentinelClient, validate_incident_id
from vulnops_mcp.errors import UpstreamError


def client() -> SentinelClient:
    return SentinelClient.from_tokens(FakeTokens(), FAKE_SUB_A, "rg-sec", "ws-lab")


@respx.mock
async def test_reads() -> None:
    mock_sentinel(respx.mock)
    c = client()
    incidents = await c.list_incidents("properties/status eq 'New'", 50)
    params = respx.calls.last.request.url.params
    assert params["$filter"] == "properties/status eq 'New'"
    assert params["$orderby"] == "properties/createdTimeUtc desc" and params["$top"] == "50"
    assert [i.number for i in incidents] == [42, 41]
    assert incidents[0].alerts_count == 2 and incidents[0].labels == ["lab"]
    assert incidents[1].owner == "student@example.com"
    one = await c.get_incident(INC_ID)
    assert one.etag == '"etag-1"' and one.tactics == ["Execution"]
    alerts = await c.incident_alerts(INC_ID)
    assert alerts[0]["name"] == "Suspicious PowerShell command line"
    entities = await c.incident_entities(INC_ID)
    await c.aclose()
    assert entities == [
        {"kind": "Host", "name": "vm-web-01"},
        {"kind": "Account", "name": "labadmin"},
    ]


@respx.mock
async def test_paging_and_next_link_host() -> None:
    page1 = {"value": [load("incident.json")], "nextLink": f"{INCIDENTS}?$skipToken=2"}
    respx.get(INCIDENTS, params={"$skipToken": "2"}).mock(
        return_value=httpx.Response(200, json={"value": load("incidents.json")["value"][1:2]})
    )
    respx.get(INCIDENTS).mock(return_value=httpx.Response(200, json=page1))
    assert len(await client().list_incidents(None, 5)) == 2
    assert "$filter" not in respx.calls[0].request.url.params
    respx.get(INCIDENTS).mock(
        return_value=httpx.Response(
            200, json={"value": [], "nextLink": "https://evil.example.com/x"}
        )
    )
    with pytest.raises(UpstreamError, match="Refusing to follow nextLink"):
        await client().list_incidents(None, 5)


@respx.mock
async def test_writes() -> None:
    cid = "77777777-7777-7777-7777-777777777777"
    comment = respx.put(f"{INC}/comments/{cid}").mock(
        return_value=httpx.Response(200, json={"properties": {"createdTimeUtc": "t"}})
    )
    put = respx.put(INC).mock(return_value=httpx.Response(200, json=load("incident.json")))
    c = client()
    assert await c.add_comment(INC_ID, cid, "patched") == {"comment_id": cid, "created": "t"}
    assert json.loads(comment.calls.last.request.content) == {"properties": {"message": "patched"}}
    updated = await c.put_incident(INC_ID, {"etag": "e", "properties": {}})
    assert updated.number == 42 and put.call_count == 1


def test_validation() -> None:
    with pytest.raises(ValueError, match="Invalid incident id"):
        validate_incident_id("42")
    with pytest.raises(ValueError, match="Invalid Sentinel workspace name"):
        SentinelClient.from_tokens(FakeTokens(), FAKE_SUB_A, "rg-sec", "ws lab/../x")
