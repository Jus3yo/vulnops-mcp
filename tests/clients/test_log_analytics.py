import json

import httpx
import pytest
import respx

from tests.fakes import FAKE_WORKSPACE, FakeTokens
from tests.sentinel_mocks import LA, load
from vulnops_mcp.clients.log_analytics import LogAnalyticsClient, validate_workspace_id
from vulnops_mcp.errors import UpstreamError


@respx.mock
async def test_query_maps_rows_to_dicts() -> None:
    route = respx.post(LA).mock(return_value=httpx.Response(200, json=load("query.json")))
    c = LogAnalyticsClient.from_tokens(FakeTokens())
    out = await c.query(FAKE_WORKSPACE, "AzureActivity", "PT24H")
    await c.aclose()
    assert json.loads(route.calls.last.request.content) == {
        "query": "AzureActivity",
        "timespan": "PT24H",
    }
    assert out["columns"] == ["TimeGenerated", "OperationNameValue", "Resource"]
    assert out["rows"][0]["Resource"] == "VM-WEB-01" and out["tables"] == 1


@respx.mock
async def test_empty_and_bad_query() -> None:
    respx.post(LA).mock(
        side_effect=[
            httpx.Response(200, json={}),
            httpx.Response(
                400,
                json={"error": {"code": "BadArgumentError", "message": "Syntax error near x"}},
            ),
        ]
    )
    c = LogAnalyticsClient.from_tokens(FakeTokens())
    assert (await c.query(FAKE_WORKSPACE, "x", "PT1H"))["rows"] == []
    with pytest.raises(UpstreamError, match="Syntax error near x"):
        await c.query(FAKE_WORKSPACE, "x", "PT1H")


def test_workspace_id_validation() -> None:
    with pytest.raises(ValueError, match="customer id"):
        validate_workspace_id("ws-lab")
