import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from mcp.server.mcpserver.exceptions import ToolError

from tests.azure_mocks import ARM, VMS, mock_lab
from tests.fakes import FAKE_SUB_A, FAKE_SUB_B, FakeTokens
from vulnops_mcp.config import Settings
from vulnops_mcp.server import build_server

TOOLS = {
    "azure_list_vms",
    "azure_get_vm",
    "azure_get_update_assessment",
    "azure_get_operation_status",
}


@pytest.fixture
def lab(settings: Settings) -> Settings:
    return settings.model_copy(
        update={"azure_subscription_ids": [FAKE_SUB_A], "azure_subscription_id": None}
    )


async def call(settings: Settings, tool: str, args: dict[str, Any]) -> Any:
    server = build_server(settings, token_factory=FakeTokens)
    result = await server.call_tool(tool, args)
    return result.structured_content  # type: ignore[union-attr]


async def test_azure_read_tools_registered_and_read_only(lab: Settings) -> None:
    tools = {t.name: t for t in await build_server(lab).list_tools()}
    assert tools.keys() >= TOOLS
    for name in TOOLS:
        assert tools[name].annotations.read_only_hint is True  # type: ignore[union-attr]


@respx.mock
async def test_list_vms_flags_honeypots(lab: Settings) -> None:
    mock_lab(respx.mock)
    out = await call(lab, "azure_list_vms", {})
    assert out["total"] == 2
    assert out["honeypots"] == ["vm-honeypot-01"]
    by_name = {v["name"]: v for v in out["vms"]}
    assert by_name["vm-honeypot-01"]["honeypot"] is True
    assert by_name["vm-web-01"]["honeypot"] is False
    assert out["errors"] == []


@respx.mock
async def test_list_vms_paging(lab: Settings) -> None:
    mock_lab(respx.mock)
    out = await call(lab, "azure_list_vms", {"limit": 1, "offset": 0})
    assert out["returned"] == 1 and out["more"] is True
    assert out["vms"][0]["name"] == "vm-honeypot-01"  # sorted by name


@respx.mock
async def test_list_vms_reports_per_subscription_errors(lab: Settings) -> None:
    mock_lab(respx.mock)
    two = lab.model_copy(update={"azure_subscription_ids": [FAKE_SUB_A, FAKE_SUB_B]})
    respx.get(
        f"{ARM}/subscriptions/{FAKE_SUB_B}/resourceGroups/rg-lab/providers/Microsoft.Compute/virtualMachines"
    ).mock(
        return_value=httpx.Response(
            403, json={"error": {"code": "AuthorizationFailed", "message": "no access"}}
        )
    )
    out = await call(two, "azure_list_vms", {"include_status": False})
    assert out["total"] == 2
    assert out["errors"][0]["subscription_id"] == FAKE_SUB_B
    assert out["errors"][0]["code"] == "AuthorizationFailed"


async def test_list_vms_refuses_disallowed_group(lab: Settings) -> None:
    with pytest.raises(ToolError, match="rg-prod' is not in VULNOPS_ALLOWED_RESOURCE_GROUPS"):
        await call(lab, "azure_list_vms", {"resource_group": "rg-prod"})


async def test_list_vms_refuses_when_nothing_allowed(lab: Settings) -> None:
    none = lab.model_copy(update={"vulnops_allowed_resource_groups": []})
    with pytest.raises(ToolError, match="No resource groups are allowed"):
        await call(none, "azure_list_vms", {})


async def test_no_subscriptions_configured(lab: Settings) -> None:
    empty = lab.model_copy(update={"azure_subscription_ids": []})
    with pytest.raises(ToolError, match="AZURE_SUBSCRIPTION_IDS"):
        await call(empty, "azure_get_vm", {"vm_name": "vm-web-01", "resource_group": "rg-lab"})


@respx.mock
async def test_get_vm(lab: Settings) -> None:
    mock_lab(respx.mock)
    out = await call(lab, "azure_get_vm", {"vm_name": "vm-web-01", "resource_group": "rg-lab"})
    assert out["name"] == "vm-web-01"
    assert out["private_ips"] == ["10.0.0.4"]
    assert out["honeypot"] is False


@respx.mock
async def test_get_vm_searches_subscriptions_and_reports_not_found(lab: Settings) -> None:
    two = lab.model_copy(update={"azure_subscription_ids": [FAKE_SUB_B, FAKE_SUB_A]})
    mock_lab(respx.mock)
    respx.get(
        f"{ARM}/subscriptions/{FAKE_SUB_B}/resourceGroups/rg-lab/providers/Microsoft.Compute/virtualMachines/vm-web-01"
    ).mock(return_value=httpx.Response(404, json={"error": {"message": "not here"}}))
    out = await call(two, "azure_get_vm", {"vm_name": "vm-web-01", "resource_group": "rg-lab"})
    assert out["subscription_id"] == FAKE_SUB_A

    respx.get(f"{VMS}/vm-missing").mock(return_value=httpx.Response(404, json={}))
    with pytest.raises(ToolError, match=r"NotFoundError.*vm-missing"):
        await call(lab, "azure_get_vm", {"vm_name": "vm-missing", "resource_group": "rg-lab"})


async def test_get_vm_rejects_unconfigured_subscription(lab: Settings) -> None:
    with pytest.raises(ToolError, match="not in AZURE_SUBSCRIPTION_IDS"):
        await call(
            lab,
            "azure_get_vm",
            {"vm_name": "vm-web-01", "resource_group": "rg-lab", "subscription_id": FAKE_SUB_B},
        )


async def test_invalid_name_is_a_clear_error(lab: Settings) -> None:
    with pytest.raises(ToolError, match="ValueError: Invalid VM name"):
        await call(lab, "azure_get_vm", {"vm_name": "bad name", "resource_group": "rg-lab"})


@respx.mock
async def test_update_assessment_most_urgent_first(lab: Settings) -> None:
    mock_lab(respx.mock)
    out = await call(
        lab, "azure_get_update_assessment", {"vm_name": "vm-web-01", "resource_group": "rg-lab"}
    )
    assert [p["kb_id"] for p in out["patches"]] == ["5098888", "5099999", "2267602"]
    assert out["total_patches"] == 3
    assert out["status"] == "Succeeded"
    assert "note" not in out


@respx.mock
async def test_update_assessment_missing_gives_note(lab: Settings) -> None:
    mock_lab(respx.mock)
    respx.post(f"{ARM}/providers/Microsoft.ResourceGraph/resources").mock(
        return_value=httpx.Response(200, json={"data": []})
    )
    out = await call(
        lab, "azure_get_update_assessment", {"vm_name": "vm-web-01", "resource_group": "rg-lab"}
    )
    assert out["status"] is None
    assert "No stored assessment" in out["note"]


@respx.mock
async def test_operation_status_tool(lab: Settings, tmp_path: Any) -> None:
    url = f"{ARM}/subscriptions/{FAKE_SUB_A}/providers/Microsoft.Compute/locations/eastus/operations/op1"
    respx.get(url).mock(return_value=httpx.Response(200, json={"status": "InProgress"}))
    out = await call(lab, "azure_get_operation_status", {"operation_url": url})
    assert out["status"] == "InProgress"
    log = Path(lab.vulnops_audit_log).read_text()
    entries = [json.loads(x) for x in log.splitlines()]
    assert entries[-1]["tool"] == "azure_get_operation_status"


@respx.mock
async def test_list_vms_reports_missing_resource_group(lab: Settings) -> None:
    respx.get(VMS).mock(
        return_value=httpx.Response(
            404,
            json={
                "error": {
                    "code": "ResourceGroupNotFound",
                    "message": "Resource group 'rg-lab' could not be found.",
                }
            },
        )
    )
    out = await call(lab, "azure_list_vms", {})
    assert out["total"] == 0
    assert out["errors"][0]["code"] == "ResourceGroupNotFound"
    assert out["errors"][0]["resource_group"] == "rg-lab"
