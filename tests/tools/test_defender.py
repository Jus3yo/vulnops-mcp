"""Defender tools (Phase 5): scoped reads, hunting limits, approved machine actions."""

import json
from typing import Any

import httpx
import pytest
import respx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from tests.azure_mocks import mock_lab
from tests.defender_mocks import ACTION_ID, HONEYPOT_ID, MDE, WEB_ID, load, mock_defender
from tests.fakes import FAKE_SUB_A, FakeTokens
from vulnops_mcp.config import Settings
from vulnops_mcp.server import build_server

READS = {
    "defender_list_machines",
    "defender_get_machine",
    "defender_get_machine_vulnerabilities",
    "defender_get_software_inventory",
    "defender_get_recommendations",
    "defender_advanced_hunting",
    "defender_get_machine_action",
}
WRITES = {"defender_run_av_scan", "defender_isolate_machine", "defender_unisolate_machine"}


@pytest.fixture
def lab(settings: Settings) -> Settings:
    return settings.model_copy(
        update={"azure_subscription_ids": [FAKE_SUB_A], "azure_subscription_id": None}
    )


@pytest.fixture
def writable(lab: Settings) -> Settings:
    return lab.model_copy(update={"vulnops_allow_writes": True})


def server(settings: Settings) -> MCPServer:
    return build_server(settings, token_factory=FakeTokens)


async def call(srv: MCPServer, tool: str, args: dict[str, Any]) -> Any:
    result = await srv.call_tool(tool, args)
    return result.structured_content  # type: ignore[union-attr]


def mocks() -> None:
    mock_lab(respx.mock)
    mock_defender(respx.mock)


async def test_registration(lab: Settings, writable: Settings) -> None:
    ro = {t.name: t for t in await build_server(lab).list_tools()}
    assert ro.keys() >= READS and not ro.keys() & WRITES
    for name in READS:
        assert ro[name].annotations.read_only_hint is True  # type: ignore[union-attr]
    rw = {t.name: t for t in await build_server(writable).list_tools()}
    for name in WRITES:
        assert rw[name].annotations.destructive_hint is True  # type: ignore[union-attr]
        assert "NEEDS APPROVAL" in (rw[name].description or "")


@respx.mock
async def test_list_machines_only_lab_vms(lab: Settings) -> None:
    mocks()
    out = await call(server(lab), "defender_list_machines", {})
    assert [(m["azure_vm"], m["honeypot"]) for m in out["machines"]] == [
        ("vm-honeypot-01", True),
        ("vm-web-01", False),
    ]
    assert out["out_of_scope"] == 1


@respx.mock
async def test_machine_reads(lab: Settings) -> None:
    mocks()
    srv = server(lab)
    machine = await call(srv, "defender_get_machine", {"machine": "vm-web-01"})
    assert machine["id"] == WEB_ID and machine["azure_vm"] == "vm-web-01"
    vulns = await call(srv, "defender_get_machine_vulnerabilities", {"machine": "vm-web-01"})
    assert [v["cve"] for v in vulns["vulnerabilities"]] == [
        "CVE-2024-0004",
        "CVE-2024-0003",  # High with exploit before High without
        "CVE-2024-0002",
        "CVE-2024-0001",
    ]
    assert vulns["counts_by_severity"] == {"Critical": 1, "High": 2, "Medium": 1}
    software = await call(srv, "defender_get_software_inventory", {"machine": WEB_ID, "limit": 2})
    assert [s["name"] for s in software["software"]] == ["openssl", "edge"]
    assert software["more"] is True
    recs = await call(srv, "defender_get_recommendations", {"machine": "vm-web-01"})
    assert recs["recommendations"][0]["recommendation"] == "Disable SMBv1"
    action = await call(srv, "defender_get_machine_action", {"action_id": ACTION_ID})
    assert action["status"] == "Pending"


@respx.mock
async def test_other_tenant_machine_is_invisible(lab: Settings) -> None:
    mocks()
    with pytest.raises(ToolError, match="not one of your lab machines"):
        await call(server(lab), "defender_get_machine", {"machine": "someone-else-vm"})


@respx.mock
async def test_advanced_hunting_row_limit(lab: Settings) -> None:
    mocks()
    out = await call(
        server(lab), "defender_advanced_hunting", {"query": "DeviceInfo", "row_limit": 2}
    )
    assert out["total_rows"] == 3 and out["returned"] == 2 and out["truncated"] is True
    assert out["columns"] == ["DeviceName", "Count"]
    body = json.loads(respx.calls.last.request.content)
    assert body == {"Query": "DeviceInfo"}


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({"query": "  "}, "query must be"),
        ({"query": "x" * 10_001}, "query must be"),
        ({"query": "DeviceInfo", "row_limit": 0}, "row_limit must be"),
        ({"query": "DeviceInfo", "row_limit": 1001}, "row_limit must be"),
    ],
)
async def test_advanced_hunting_validation(
    lab: Settings, args: dict[str, Any], message: str
) -> None:
    with pytest.raises(ToolError, match=message):
        await call(server(lab), "defender_advanced_hunting", args)


@respx.mock
async def test_av_scan_preview_then_execute(writable: Settings) -> None:
    mocks()
    route = respx.post(f"{MDE}/api/machines/{WEB_ID}/runAntiVirusScan").mock(
        return_value=httpx.Response(201, json=load("action.json"))
    )
    srv = server(writable)
    args = {"machine": "vm-web-01", "scan_type": "full"}
    pending = await call(srv, "defender_run_av_scan", args)
    assert pending["preview"]["scan_type"] == "Full"
    assert pending["preview"]["machine"]["machine_id"] == WEB_ID
    assert not route.called
    done = await call(
        srv, "defender_run_av_scan", {**args, "confirm_token": pending["confirm_token"]}
    )
    assert done["action_id"] == ACTION_ID
    assert json.loads(route.calls.last.request.content) == {
        "Comment": "vulnops-mcp: Full antivirus scan, approved by the operator",
        "ScanType": "Full",
    }


@respx.mock
async def test_isolate_and_unisolate(writable: Settings) -> None:
    mocks()
    iso = respx.post(f"{MDE}/api/machines/{WEB_ID}/isolate").mock(
        return_value=httpx.Response(201, json=load("action.json"))
    )
    uniso = respx.post(f"{MDE}/api/machines/{WEB_ID}/unisolate").mock(
        return_value=httpx.Response(201, json=load("action.json"))
    )
    srv = server(writable)
    args = {"machine": "vm-web-01", "comment": "contain test"}
    pending = await call(srv, "defender_isolate_machine", args)
    assert "loses network access" in pending["preview"]["warning"]
    await call(srv, "defender_isolate_machine", {**args, "confirm_token": pending["confirm_token"]})
    assert json.loads(iso.calls.last.request.content) == {
        "Comment": "contain test",
        "IsolationType": "Full",
    }
    pending = await call(srv, "defender_unisolate_machine", {"machine": "vm-web-01"})
    await call(
        srv,
        "defender_unisolate_machine",
        {"machine": "vm-web-01", "confirm_token": pending["confirm_token"]},
    )
    assert uniso.call_count == 1


@respx.mock
@pytest.mark.parametrize("tool", sorted(WRITES))
async def test_writes_refuse_honeypot(writable: Settings, tool: str) -> None:
    mocks()
    with pytest.raises(ToolError, match="honeypot VM"):
        await call(server(writable), tool, {"machine": HONEYPOT_ID})


@pytest.mark.parametrize(
    ("tool", "args", "message"),
    [
        ("defender_run_av_scan", {"scan_type": "Deep"}, "scan_type must be"),
        ("defender_isolate_machine", {"isolation_type": "Half"}, "isolation_type must be"),
        ("defender_unisolate_machine", {"comment": "x" * 501}, "at most 500"),
    ],
)
async def test_write_validation(
    writable: Settings, tool: str, args: dict[str, Any], message: str
) -> None:
    with pytest.raises(ToolError, match=message):
        await call(server(writable), tool, {"machine": "vm-web-01", **args})


@respx.mock
async def test_machine_changed_after_preview_refused(writable: Settings) -> None:
    mocks()
    route = respx.post(f"{MDE}/api/machines/{WEB_ID}/runAntiVirusScan")
    srv = server(writable)
    pending = await call(srv, "defender_run_av_scan", {"machine": "vm-web-01"})
    page1 = load("machines_page1.json")
    page1["value"][0]["id"] = "e" * 40
    respx.get(f"{MDE}/api/machines").mock(return_value=httpx.Response(200, json=page1))
    with pytest.raises(ToolError, match="changed after the preview"):
        await call(
            srv,
            "defender_run_av_scan",
            {"machine": "vm-web-01", "confirm_token": pending["confirm_token"]},
        )
    assert not route.called
