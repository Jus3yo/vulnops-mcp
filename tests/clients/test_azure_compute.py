import json

import httpx
import pytest
import respx

from tests.azure_mocks import ARM, VMS, load, mock_lab
from tests.fakes import FAKE_SUB_A, FakeTokens
from vulnops_mcp.clients.azure_compute import (
    AzureComputeClient,
    parse_resource_id,
    validate_name,
    validate_subscription,
    vm_from_arm,
)
from vulnops_mcp.errors import NotFoundError, UpstreamError


def client() -> AzureComputeClient:
    return AzureComputeClient.from_tokens(FakeTokens())


@respx.mock
async def test_list_vms_with_status_and_ips() -> None:
    mock_lab(respx.mock)
    c = client()
    vms = await c.list_vms(FAKE_SUB_A, "rg-lab")
    await c.aclose()
    web = next(v for v in vms if v.name == "vm-web-01")
    assert web.power_state == "running"
    assert web.private_ips == ["10.0.0.4"]
    assert web.has_public_ip is True
    assert web.os_name == "Windows Server 2022 Datacenter"
    assert web.image == "MicrosoftWindowsServer:WindowsServer:2022-datacenter"
    assert web.resource_group == "rg-lab"
    assert web.subscription_id == FAKE_SUB_A
    hp = next(v for v in vms if v.name == "vm-honeypot-01")
    assert hp.private_ips == ["10.0.0.9"]
    assert hp.has_public_ip is False
    sent = respx.mock.calls[0].request
    assert sent.headers["Authorization"].startswith("Bearer ")
    assert sent.url.params["api-version"] == "2024-07-01"


@respx.mock
async def test_list_vms_without_status_makes_one_call() -> None:
    route = respx.get(VMS).mock(return_value=httpx.Response(200, json=load("vm_list.json")))
    vms = await client().list_vms(FAKE_SUB_A, "rg-lab", with_status=False)
    assert len(vms) == 2
    assert vms[0].power_state is None
    assert route.call_count == 1
    assert len(respx.mock.calls) == 1


@respx.mock
async def test_list_vms_missing_resource_group_raises() -> None:
    respx.get(VMS).mock(
        return_value=httpx.Response(
            404, json={"error": {"code": "ResourceGroupNotFound", "message": "nope"}}
        )
    )
    with pytest.raises(NotFoundError) as info:
        await client().list_vms(FAKE_SUB_A, "rg-lab")
    assert info.value.code == "ResourceGroupNotFound"


@respx.mock
async def test_paging_follows_arm_next_link_only() -> None:
    page1 = load("vm_list.json")
    page1["nextLink"] = f"{VMS}?page=2"
    page2 = {"value": [], "nextLink": None}
    respx.get(VMS, params={"page": "2"}).mock(return_value=httpx.Response(200, json=page2))
    respx.get(VMS).mock(return_value=httpx.Response(200, json=page1))
    assert len(await client().list_vms(FAKE_SUB_A, "rg-lab", with_status=False)) == 2

    page1["nextLink"] = "https://evil.example.com/steal"
    respx.get(VMS).mock(return_value=httpx.Response(200, json=page1))
    with pytest.raises(UpstreamError, match="Refusing to follow nextLink"):
        await client().list_vms(FAKE_SUB_A, "rg-lab", with_status=False)


@respx.mock
async def test_get_vm_uses_expand_instance_view() -> None:
    mock_lab(respx.mock)
    vm = await client().get_vm(FAKE_SUB_A, "rg-lab", "vm-web-01")
    assert vm.extensions == ["MDE.Windows", "AzureMonitorWindowsAgent"]
    assert vm.power_state == "running"
    assert respx.mock.calls[0].request.url.params["$expand"] == "instanceView"


@respx.mock
async def test_update_assessment_parses_summary_and_patches() -> None:
    mock_lab(respx.mock)
    c = client()
    vm = await c.get_vm(FAKE_SUB_A, "rg-lab", "vm-web-01")
    result = await c.get_update_assessment(vm)
    assert result.status == "Succeeded"
    assert result.reboot_pending is False
    assert result.counts_by_classification == {"critical": 1, "security": 1, "other": 1}
    assert {p.kb_id for p in result.patches} == {"2267602", "5099999", "5098888"}
    body = json.loads(respx.mock.calls[-1].request.content)
    assert body["subscriptions"] == [FAKE_SUB_A]
    assert f"startswith '{vm.id.lower()}/'" in body["query"]


@respx.mock
async def test_operation_status() -> None:
    url = f"{ARM}/subscriptions/{FAKE_SUB_A}/providers/Microsoft.Compute/locations/eastus/operations/op1"
    respx.get(url).mock(
        return_value=httpx.Response(200, json={"status": "Succeeded", "startTime": "t0"})
    )
    assert (await client().get_operation_status(url))["status"] == "Succeeded"
    for bad in ("http://management.azure.com/x", "https://evil.example.com/x"):
        with pytest.raises(ValueError, match=r"management\.azure\.com"):
            await client().get_operation_status(bad)


@pytest.mark.parametrize("bad", ["rg lab", "rg/../x", "rg';drop", ""])
def test_name_validation_blocks_injection(bad: str) -> None:
    with pytest.raises(ValueError, match="Invalid"):
        validate_name(bad, "resource group")


def test_subscription_validation() -> None:
    assert validate_subscription(FAKE_SUB_A) == FAKE_SUB_A
    with pytest.raises(ValueError, match="Invalid subscription"):
        validate_subscription("not-a-guid")


def test_parse_resource_id_and_minimal_vm() -> None:
    rid = f"/subscriptions/{FAKE_SUB_A}/resourceGroups/RG-Lab/providers/Microsoft.Compute/virtualMachines/v1"
    assert parse_resource_id(rid)["resourcegroups"] == "RG-Lab"
    vm = vm_from_arm({"id": rid, "name": "v1"})
    assert vm.image is None and vm.power_state is None and vm.tags == {}


@respx.mock
async def test_operation_status_empty_body_and_output() -> None:
    url = f"{ARM}/subscriptions/{FAKE_SUB_A}/providers/Microsoft.Compute/locations/eastus/operations/op2"
    respx.get(url).mock(
        side_effect=[
            httpx.Response(202),
            httpx.Response(
                200,
                json={"status": "Succeeded", "properties": {"output": {"installedPatchCount": 3}}},
            ),
        ]
    )
    c = client()
    assert (await c.get_operation_status(url))["status"] == "InProgress"
    done = await c.get_operation_status(url)
    await c.aclose()
    assert done["output"] == {"installedPatchCount": 3}


async def test_snapshot_requires_managed_disk() -> None:
    vm = vm_from_arm(load("vm_list.json")["value"][1])
    assert vm.os_disk_id is None
    with pytest.raises(ValueError, match="no managed OS disk"):
        await client().create_snapshot(vm, "snap-1", {})


@respx.mock
async def test_assess_patches_post_is_not_retried() -> None:
    vm = vm_from_arm(load("vm_get.json"))
    route = respx.post(f"{VMS}/vm-web-01/assessPatches").mock(
        return_value=httpx.Response(503, json={"error": {"message": "busy"}})
    )
    with pytest.raises(UpstreamError, match="busy"):
        await client().assess_patches(vm)
    assert route.call_count == 1


async def test_power_action_rejects_unknown_verb() -> None:
    vm = vm_from_arm(load("vm_get.json"))
    with pytest.raises(ValueError, match="Invalid power action"):
        await client().power_action(vm, "delete")


async def test_run_command_rejects_unknown_command_id() -> None:
    vm = vm_from_arm(load("vm_get.json"))
    with pytest.raises(ValueError, match="Invalid Run Command id"):
        await client().run_command(vm, "RunAnything", ["x"])


@respx.mock
async def test_public_ip_read_and_unreadable_is_skipped() -> None:
    from tests.azure_mocks import PIPS, WEB_PUBLIC_IP

    mock_lab(respx.mock)
    c = client()
    vm = await c.get_vm(FAKE_SUB_A, "rg-lab", "vm-web-01")
    assert vm.public_ips == [WEB_PUBLIC_IP]
    respx.get(f"{PIPS}/pip-web-01").mock(return_value=httpx.Response(403, json={}))
    vm = await c.get_vm(FAKE_SUB_A, "rg-lab", "vm-web-01")
    await c.aclose()
    assert vm.has_public_ip is True and vm.public_ips == []
