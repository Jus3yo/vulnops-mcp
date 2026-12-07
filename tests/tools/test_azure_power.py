"""VM power tools (task 3.5): registration, approval round trip, honeypot refusal."""

import json
from typing import Any

import httpx
import pytest
import respx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from tests.azure_mocks import ARM, VMS, load, mock_lab
from tests.fakes import FAKE_SUB_A, FakeTokens
from vulnops_mcp.config import Settings
from vulnops_mcp.server import build_server

POWER = {
    "azure_start_vm": "start",
    "azure_stop_vm": "powerOff",
    "azure_restart_vm": "restart",
    "azure_deallocate_vm": "deallocate",
}
OP_URL = (
    f"{ARM}/subscriptions/{FAKE_SUB_A}/providers/Microsoft.Compute/locations/eastus/operations/op9"
)
WEB = {"vm_name": "vm-web-01", "resource_group": "rg-lab"}


@pytest.fixture
def writable(settings: Settings) -> Settings:
    return settings.model_copy(
        update={
            "azure_subscription_ids": [FAKE_SUB_A],
            "azure_subscription_id": None,
            "vulnops_allow_writes": True,
        }
    )


def server(settings: Settings) -> MCPServer:
    return build_server(settings, token_factory=FakeTokens)


async def call(srv: MCPServer, tool: str, args: dict[str, Any]) -> Any:
    result = await srv.call_tool(tool, args)
    return result.structured_content  # type: ignore[union-attr]


async def test_power_tools_hidden_when_read_only(settings: Settings) -> None:
    names = {t.name for t in await build_server(settings).list_tools()}
    assert not names & POWER.keys()


async def test_power_tools_registered_with_descriptions(writable: Settings) -> None:
    tools = {t.name: t for t in await build_server(writable).list_tools()}
    for name in POWER:
        assert tools[name].annotations.destructive_hint is True  # type: ignore[union-attr]
        assert "NEEDS APPROVAL" in (tools[name].description or "")
    assert "billing" in (tools["azure_deallocate_vm"].description or "")


@pytest.mark.parametrize(("tool", "verb"), list(POWER.items()))
@respx.mock
async def test_power_preview_then_execute(writable: Settings, tool: str, verb: str) -> None:
    mock_lab(respx.mock)
    route = respx.post(f"{VMS}/vm-web-01/{verb}").mock(
        return_value=httpx.Response(202, headers={"Azure-AsyncOperation": OP_URL})
    )
    srv = server(writable)
    pending = await call(srv, tool, WEB)
    assert pending["status"] == "approval_required"
    assert pending["preview"]["target"]["power_state"] == "running"
    assert pending["preview"]["effect"]
    assert not route.called

    done = await call(srv, tool, {**WEB, "confirm_token": pending["confirm_token"]})
    assert route.call_count == 1
    assert route.calls.last.request.url.params["api-version"] == "2024-07-01"
    assert done["operation_url"] == OP_URL
    assert done["executed"] == pending["preview"]


@respx.mock
async def test_power_refuses_honeypot(writable: Settings) -> None:
    mock_lab(respx.mock)
    respx.get(f"{VMS}/vm-honeypot-01").mock(
        return_value=httpx.Response(200, json=load("vm_list.json")["value"][1])
    )
    for tool in POWER:
        with pytest.raises(ToolError, match="honeypot VM"):
            await call(
                server(writable), tool, {"vm_name": "vm-honeypot-01", "resource_group": "rg-lab"}
            )


@respx.mock
async def test_power_error_verbatim_not_retried(writable: Settings) -> None:
    mock_lab(respx.mock)
    route = respx.post(f"{VMS}/vm-web-01/restart").mock(
        return_value=httpx.Response(
            409, json={"error": {"code": "OperationNotAllowed", "message": "VM is deallocated"}}
        )
    )
    srv = server(writable)
    pending = await call(srv, "azure_restart_vm", WEB)
    with pytest.raises(ToolError, match="HTTP 409 OperationNotAllowed: VM is deallocated"):
        await call(srv, "azure_restart_vm", {**WEB, "confirm_token": pending["confirm_token"]})
    assert route.call_count == 1
    assert json.loads(route.calls.last.request.content or b"null") is None
