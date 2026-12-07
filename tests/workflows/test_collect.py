"""Collecting one VM's findings (task 7.1): VM lookup and the not-found paths."""

import httpx
import pytest
import respx

from tests.defender_mocks import MDE
from tests.tenable_mocks import TIO, mock_tenable
from vulnops_mcp.clients.azure_compute import Vm
from vulnops_mcp.clients.defender import DefenderClient
from vulnops_mcp.clients.tenable import TenableClient
from vulnops_mcp.config import Settings
from vulnops_mcp.errors import NotFoundError
from vulnops_mcp.safety import SafetyGuard
from vulnops_mcp.workflows.collect import defender_for_vm, find_vm, tenable_for_vm, vm_addresses


def vm(name: str, sub: str = "s1", ips: list[str] | None = None) -> Vm:
    return Vm(
        id=f"/subscriptions/{sub}/resourceGroups/rg-lab/providers/Microsoft.Compute/"
        f"virtualMachines/{name}",
        name=name,
        subscription_id=sub,
        resource_group="rg-lab",
        private_ips=ips or [],
    )


def test_find_vm() -> None:
    vms = [vm("vm-a"), vm("vm-b"), vm("vm-b", sub="s2")]
    assert find_vm(vms, " VM-A ").name == "vm-a"
    with pytest.raises(NotFoundError, match="more than one subscription"):
        find_vm(vms, "vm-b")
    with pytest.raises(NotFoundError, match=r"is not a lab VM.*vm-a, vm-b"):
        find_vm(vms, "vm-c")


def test_vm_addresses() -> None:
    assert vm_addresses(vm("VM-A", ips=["10.0.0.9"])) == {"vm-a", "10.0.0.9"}


@respx.mock
async def test_tenable_for_vm_not_in_scan() -> None:
    mock_tenable(respx.mock)
    client = TenableClient.from_headers(TIO, {"X-ApiKeys": "x"})
    found, info = await tenable_for_vm(client, 12, vm("vm-x", ips=["10.9.9.9"]))
    await client.aclose()
    assert found == []
    assert "has no host for vm-x" in info["note"]


@respx.mock
async def test_defender_for_vm_not_onboarded(settings: Settings) -> None:
    respx.get(f"{MDE}/api/machines").mock(return_value=httpx.Response(200, json={"value": []}))

    class Tokens:
        async def get_token(self, scope: str) -> str:
            return "t"

    client = DefenderClient.from_tokens(Tokens(), MDE)  # type: ignore[arg-type]
    target = vm("vm-a")
    found, info = await defender_for_vm(client, target, [target], SafetyGuard(settings))
    await client.aclose()
    assert found == [] and "not onboarded" in info["note"]
