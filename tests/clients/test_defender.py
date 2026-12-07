import json

import httpx
import pytest
import respx

from tests.defender_mocks import ACTION_ID, MDE, WEB_ID, load, mock_defender
from tests.fakes import FakeTokens
from vulnops_mcp.clients.defender import (
    DefenderClient,
    machine_from_api,
    validate_action_id,
    validate_machine_id,
)
from vulnops_mcp.errors import PermissionDeniedError, UpstreamError


def client() -> DefenderClient:
    return DefenderClient.from_tokens(FakeTokens(), MDE)


@respx.mock
async def test_reads() -> None:
    mock_defender(respx.mock)
    c = client()
    machines = await c.list_machines()
    assert respx.calls[0].request.headers["Authorization"].startswith("Bearer ")
    assert [m.computer_dns_name for m in machines] == [
        "vm-web-01",
        "someone-else-vm",
        "vm-honeypot-01.internal.example",
    ]
    web = await c.get_machine(WEB_ID)
    assert (web.azure_resource_group, web.azure_vm_name) == ("rg-lab", "vm-web-01")
    vulns = await c.machine_vulnerabilities(WEB_ID)
    assert vulns[3]["cve"] == "CVE-2024-0004" and vulns[2]["public_exploit"] is True
    software = await c.machine_software(WEB_ID)
    assert software[2]["weaknesses"] == 0
    recs = await c.machine_recommendations(WEB_ID)
    assert recs[1]["recommendation"] == "Disable SMBv1"
    hunt = await c.advanced_hunting("DeviceInfo | take 3")
    assert hunt["columns"] == ["DeviceName", "Count"] and len(hunt["rows"]) == 3
    action = await c.get_machine_action(ACTION_ID)
    await c.aclose()
    assert action["status"] == "Pending" and action["type"] == "RunAntiVirusScan"


@respx.mock
async def test_next_link_to_other_host_refused() -> None:
    respx.get(f"{MDE}/api/machines").mock(
        return_value=httpx.Response(
            200, json={"value": [], "@odata.nextLink": "https://evil.example.com/api/machines"}
        )
    )
    with pytest.raises(UpstreamError, match="Refusing to follow nextLink"):
        await client().list_machines()


@respx.mock
async def test_hunting_is_retried_and_error_verbatim() -> None:
    route = respx.post(f"{MDE}/api/advancedqueries/run").mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "0"}),
            httpx.Response(
                403, json={"error": {"code": "Forbidden", "message": "Missing AdvancedQuery.Read"}}
            ),
        ]
    )
    with pytest.raises(PermissionDeniedError, match=r"Missing AdvancedQuery\.Read"):
        await client().advanced_hunting("DeviceInfo")
    assert route.call_count == 2


@respx.mock
async def test_write_bodies_not_retried() -> None:
    scan = respx.post(f"{MDE}/api/machines/{WEB_ID}/runAntiVirusScan").mock(
        return_value=httpx.Response(201, json=load("action.json"))
    )
    iso = respx.post(f"{MDE}/api/machines/{WEB_ID}/isolate").mock(
        return_value=httpx.Response(503, json={"error": {"message": "busy"}})
    )
    uniso = respx.post(f"{MDE}/api/machines/{WEB_ID}/unisolate").mock(
        return_value=httpx.Response(201, json=load("action.json"))
    )
    c = client()
    out = await c.run_av_scan(WEB_ID, "Quick", "c")
    assert out["action_id"] == ACTION_ID
    assert json.loads(scan.calls.last.request.content) == {"Comment": "c", "ScanType": "Quick"}
    with pytest.raises(UpstreamError, match="busy"):
        await c.isolate(WEB_ID, "Full", "c")
    assert iso.call_count == 1
    await c.unisolate(WEB_ID, "c")
    assert json.loads(uniso.calls.last.request.content) == {"Comment": "c"}
    with pytest.raises(ValueError, match="scan_type"):
        await c.run_av_scan(WEB_ID, "Deep", "c")
    with pytest.raises(ValueError, match="isolation_type"):
        await c.isolate(WEB_ID, "Partial", "c")


def test_validation_and_minimal_machine() -> None:
    with pytest.raises(ValueError, match="machine id"):
        validate_machine_id("../x")
    with pytest.raises(ValueError, match="action id"):
        validate_action_id("nope")
    m = machine_from_api({"id": "d" * 40})
    assert m.azure_vm_name is None and m.short_name == ""


@respx.mock
async def test_fixing_kbs_maps_cve_to_kb_numbers() -> None:
    mock_defender(respx.mock)
    c = client()
    kbs = await c.fixing_kbs(WEB_ID)
    await c.aclose()
    assert kbs == {"CVE-2024-0002": ["5099999"], "CVE-2024-0004": ["5011111"]}
    params = respx.calls.last.request.url.params
    assert params["$filter"] == f"machineId eq '{WEB_ID}'"


def test_normalize_kb() -> None:
    from vulnops_mcp.clients.defender import normalize_kb

    assert normalize_kb("KB5034122") == "5034122"
    assert normalize_kb(" kb12 ") == "12"
    assert normalize_kb(5034122) == "5034122"
    assert normalize_kb(None) is None
    assert normalize_kb("KB12;rm") is None
