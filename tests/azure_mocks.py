"""respx routes for a fake Azure lab. All IDs, names and IPs are fictional."""

import json
from pathlib import Path
from typing import Any

import httpx
import respx

from tests.fakes import FAKE_SUB_A

FIX = Path(__file__).parent / "fixtures" / "azure"
ARM = "https://management.azure.com"
RG_PATH = f"/subscriptions/{FAKE_SUB_A}/resourceGroups/rg-lab"
VMS = f"{ARM}{RG_PATH}/providers/Microsoft.Compute/virtualMachines"
NICS = f"{ARM}{RG_PATH}/providers/Microsoft.Network/networkInterfaces"
PIPS = f"{ARM}{RG_PATH}/providers/Microsoft.Network/publicIPAddresses"
WEB_PUBLIC_IP = "203.0.113.10"  # TEST-NET-3, documentation range


def load(name: str) -> Any:
    return json.loads((FIX / name).read_text())


def mock_lab(router: respx.MockRouter) -> None:
    router.get(VMS).mock(return_value=httpx.Response(200, json=load("vm_list.json")))
    for vm in ("vm-web-01", "vm-honeypot-01"):
        router.get(f"{VMS}/{vm}/instanceView").mock(
            return_value=httpx.Response(200, json=load("instance_view.json"))
        )
    router.get(f"{VMS}/vm-web-01").mock(return_value=httpx.Response(200, json=load("vm_get.json")))
    router.get(f"{NICS}/nic-web-01").mock(
        return_value=httpx.Response(200, json=load("nic_web.json"))
    )
    router.get(f"{PIPS}/pip-web-01").mock(
        return_value=httpx.Response(200, json={"properties": {"ipAddress": WEB_PUBLIC_IP}})
    )
    router.get(f"{NICS}/nic-hp-01").mock(return_value=httpx.Response(200, json=load("nic_hp.json")))
    router.post(f"{ARM}/providers/Microsoft.ResourceGraph/resources").mock(
        return_value=httpx.Response(200, json=load("patch_assessment.json"))
    )
