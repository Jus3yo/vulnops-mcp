import httpx
import pytest
import respx

from tests.azure_mocks import ARM, mock_lab
from tests.fakes import FAKE_SUB_A, FAKE_SUB_B, FakeTokens
from vulnops_mcp.clients.azure_compute import AzureComputeClient
from vulnops_mcp.errors import SafetyRefusalError
from vulnops_mcp.workflows.inventory import lab_vms

SUB_B_VMS = f"{ARM}/subscriptions/{FAKE_SUB_B}/resourceGroups/rg-lab/providers/Microsoft.Compute/virtualMachines"


@respx.mock
async def test_missing_group_in_one_subscription_is_skipped() -> None:
    mock_lab(respx.mock)
    respx.get(SUB_B_VMS).mock(
        return_value=httpx.Response(404, json={"error": {"code": "ResourceGroupNotFound"}})
    )
    vms = await lab_vms(
        AzureComputeClient.from_tokens(FakeTokens()), [FAKE_SUB_A, FAKE_SUB_B], ["rg-lab"]
    )
    assert sorted(v.name for v in vms) == ["vm-honeypot-01", "vm-web-01"]


@respx.mock
async def test_other_errors_fail_closed() -> None:
    respx.get(SUB_B_VMS).mock(
        return_value=httpx.Response(
            403, json={"error": {"code": "AuthorizationFailed", "message": "no"}}
        )
    )
    with pytest.raises(SafetyRefusalError, match="Could not read the lab VMs") as err:
        await lab_vms(AzureComputeClient.from_tokens(FakeTokens()), [FAKE_SUB_B], ["rg-lab"])
    assert err.value.status_code == 403


async def test_empty_configuration_refused() -> None:
    with pytest.raises(SafetyRefusalError, match="is empty"):
        await lab_vms(AzureComputeClient.from_tokens(FakeTokens()), [], ["rg-lab"])
