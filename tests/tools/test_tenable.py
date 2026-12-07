"""Tenable tools (Phase 4): reads, export two-step, approved create/launch with target checks."""

import copy
import json
from typing import Any

import httpx
import pytest
import respx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from tests.azure_mocks import NICS, VMS, WEB_PUBLIC_IP, mock_lab
from tests.azure_mocks import load as load_azure
from tests.fakes import FAKE_SUB_A, FakeTokens
from tests.tenable_mocks import BASIC_UUID, EXPORT_UUID, TIO, load, mock_tenable
from vulnops_mcp.config import Settings
from vulnops_mcp.server import build_server

READS = {
    "tenable_list_scanners",
    "tenable_list_templates",
    "tenable_list_scans",
    "tenable_get_scan_status",
    "tenable_get_scan_results",
    "tenable_get_host_findings",
    "tenable_export_vulns",
}
WRITES = {"tenable_create_scan", "tenable_launch_scan"}


@pytest.fixture
def lab(settings: Settings) -> Settings:
    return settings.model_copy(
        update={
            "azure_subscription_ids": [FAKE_SUB_A],
            "azure_subscription_id": None,
            "tenable_access_key": "fake-access",
            "tenable_secret_key": "fake-secret",
        }
    )


@pytest.fixture
def writable(lab: Settings) -> Settings:
    return lab.model_copy(update={"vulnops_allow_writes": True})


def server(settings: Settings) -> MCPServer:
    return build_server(settings, token_factory=FakeTokens)


async def call(srv: MCPServer, tool: str, args: dict[str, Any]) -> Any:
    result = await srv.call_tool(tool, args)
    return result.structured_content  # type: ignore[union-attr]


# ---- registration and reads ---------------------------------------------------------


async def test_registration(lab: Settings, writable: Settings) -> None:
    ro = {t.name: t for t in await build_server(lab).list_tools()}
    assert ro.keys() >= READS and not ro.keys() & WRITES
    for name in READS:
        assert ro[name].annotations.read_only_hint is True  # type: ignore[union-attr]
    rw = {t.name: t for t in await build_server(writable).list_tools()}
    for name in WRITES:
        assert rw[name].annotations.destructive_hint is True  # type: ignore[union-attr]
        assert "NEEDS APPROVAL" in (rw[name].description or "")


async def test_missing_keys_is_clear(settings: Settings) -> None:
    with pytest.raises(ToolError, match=r"AuthError.*TENABLE_ACCESS_KEY"):
        await call(server(settings), "tenable_list_scanners", {})


@respx.mock
async def test_list_tools(lab: Settings) -> None:
    mock_tenable(respx.mock)
    srv = server(lab)
    scanners = await call(srv, "tenable_list_scanners", {"limit": 1})
    assert scanners["total"] == 2 and scanners["more"] is True
    assert scanners["scanners"][0]["name"] == "US Cloud Scanner"
    templates = await call(srv, "tenable_list_templates", {})
    assert templates["templates"][0]["uuid"] == BASIC_UUID
    scans = await call(srv, "tenable_list_scans", {})
    assert [s["id"] for s in scans["scans"]] == [12, 11]  # newest first
    assert await call(srv, "tenable_get_scan_status", {"scan_id": 12}) == {
        "scan_id": 12,
        "status": "running",
    }


@respx.mock
async def test_results_and_host_findings(lab: Settings) -> None:
    mock_tenable(respx.mock)
    srv = server(lab)
    results = await call(srv, "tenable_get_scan_results", {"scan_id": 12})
    assert results["counts_by_severity"]["critical"] == 1
    assert results["findings"][0]["plugin_id"] == 97833
    assert results["hosts"][0]["host_id"] == 1
    host = await call(srv, "tenable_get_host_findings", {"scan_id": 12, "host_id": 1})
    assert [v["plugin_id"] for v in host["vulnerabilities"]] == [97833, 104743, 19506]
    one = await call(
        srv, "tenable_get_host_findings", {"scan_id": 12, "host_id": 1, "plugin_id": 97833}
    )
    assert one["cves"] == ["CVE-2017-0143", "CVE-2017-0144"]


@respx.mock
async def test_results_for_an_earlier_run(lab: Settings) -> None:
    mock_tenable(respx.mock)
    srv = server(lab)
    await call(srv, "tenable_get_scan_results", {"scan_id": 12, "history_id": 5})
    assert respx.calls.last.request.url.params["history_id"] == "5"
    await call(srv, "tenable_get_host_findings", {"scan_id": 12, "host_id": 1, "history_id": 5})
    assert respx.calls.last.request.url.params["history_id"] == "5"
    args = {"scan_id": 12, "host_id": 1, "plugin_id": 97833, "history_id": 5}
    await call(srv, "tenable_get_host_findings", args)
    assert respx.calls.last.request.url.params["history_id"] == "5"


@respx.mock
async def test_export_two_steps(lab: Settings) -> None:
    start = respx.post(f"{TIO}/vulns/export").mock(
        return_value=httpx.Response(200, json={"export_uuid": EXPORT_UUID})
    )
    status = respx.get(f"{TIO}/vulns/export/{EXPORT_UUID}/status").mock(
        side_effect=[
            httpx.Response(200, json={"status": "PROCESSING", "chunks_available": []}),
            httpx.Response(
                200, json={"status": "FINISHED", "chunks_available": [1, 2, 3, 4, 5, 6]}
            ),
        ]
    )
    for n in range(1, 6):
        respx.get(f"{TIO}/vulns/export/{EXPORT_UUID}/chunks/{n}").mock(
            return_value=httpx.Response(200, json=load("export_chunk.json") if n == 1 else [])
        )
    srv = server(lab)
    started = await call(srv, "tenable_export_vulns", {"ip": "10.0.0.4", "severities": ["High"]})
    assert started["export_uuid"] == EXPORT_UUID
    assert json.loads(start.calls.last.request.content)["filters"] == {
        "severity": ["high"],
        "state": ["OPEN", "REOPENED"],
        "cidr_range": "10.0.0.4/32",
    }
    waiting = await call(srv, "tenable_export_vulns", {"export_uuid": EXPORT_UUID})
    assert waiting["status"] == "PROCESSING"
    done = await call(srv, "tenable_export_vulns", {"export_uuid": EXPORT_UUID, "limit": 2})
    assert status.call_count == 2
    assert [v["plugin_id"] for v in done["vulnerabilities"]] == [97833, 104743]
    assert done["total"] == 3 and done["more"] is True
    assert "first 5 of 6 chunks" in done["note"]


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({"severities": ["urgent"]}, "Invalid severities"),
        ({"ip": "not-an-ip"}, "does not appear to be an IPv4 or IPv6 address"),
        ({"export_uuid": "../../x"}, "Invalid export_uuid"),
    ],
)
async def test_export_validation(lab: Settings, args: dict[str, Any], message: str) -> None:
    with respx.mock, pytest.raises(ToolError, match=message):
        await call(server(lab), "tenable_export_vulns", args)


# ---- create scan ----------------------------------------------------------------------


@respx.mock
async def test_create_scan_preview_then_execute(writable: Settings) -> None:
    mock_lab(respx.mock)
    mock_tenable(respx.mock)
    create = respx.post(f"{TIO}/scans").mock(
        return_value=httpx.Response(200, json={"scan": {"id": 99, "uuid": "u-99", "name": "lab"}})
    )
    srv = server(writable)
    args = {"name": "lab", "targets": ["vm-web-01"], "scanner_id": 7}
    pending = await call(srv, "tenable_create_scan", args)
    preview = pending["preview"]
    assert preview["targets"] == [
        {"address": "10.0.0.4", "vm_name": "vm-web-01", "kind": "private"}
    ]
    assert preview["template"]["name"] == "basic"
    assert not create.called

    done = await call(
        srv, "tenable_create_scan", {**args, "confirm_token": pending["confirm_token"]}
    )
    assert done["scan_id"] == 99 and done["status"] == "created"
    assert json.loads(create.calls.last.request.content) == {
        "uuid": BASIC_UUID,
        "settings": {"name": "lab", "text_targets": "10.0.0.4", "enabled": False, "scanner_id": 7},
    }


@respx.mock
async def test_create_scan_public_ip_and_template_by_title(writable: Settings) -> None:
    mock_lab(respx.mock)
    mock_tenable(respx.mock)
    pending = await call(
        server(writable),
        "tenable_create_scan",
        {
            "name": "ext",
            "targets": ["vm-web-01"],
            "use_public_ip": True,
            "template": "Advanced Scan",
        },
    )
    assert pending["preview"]["targets"][0]["address"] == WEB_PUBLIC_IP
    assert pending["preview"]["template"]["name"] == "advanced"


@respx.mock
@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({"targets": ["vm-honeypot-01"]}, "honeypot addresses"),
        ({"targets": ["10.0.0.9"]}, "honeypot addresses"),
        ({"targets": ["8.8.8.8"]}, "Not addresses of VMs"),
        ({"targets": ["vm-web-01"], "template": "nope"}, "Unknown template 'nope'"),
        ({"targets": ["vm-web-01"], "name": " "}, "name must be 1-100 characters"),
    ],
)
async def test_create_scan_refusals(writable: Settings, args: dict[str, Any], message: str) -> None:
    mock_lab(respx.mock)
    mock_tenable(respx.mock)
    create = respx.post(f"{TIO}/scans")
    with pytest.raises(ToolError, match=message):
        await call(server(writable), "tenable_create_scan", {"name": "x", **args})
    assert not create.called


@respx.mock
async def test_create_scan_refused_if_vm_address_changed(writable: Settings) -> None:
    mock_lab(respx.mock)
    mock_tenable(respx.mock)
    create = respx.post(f"{TIO}/scans")
    srv = server(writable)
    args = {"name": "lab", "targets": ["10.0.0.4", "vm-web-01"]}
    pending = await call(srv, "tenable_create_scan", args)
    nic = copy.deepcopy(load_azure("nic_web.json"))
    nic["properties"]["ipConfigurations"][0]["properties"]["privateIPAddress"] = "10.0.0.44"
    respx.get(f"{NICS}/nic-web-01").mock(return_value=httpx.Response(200, json=nic))
    with pytest.raises(ToolError, match="Not addresses of VMs"):
        await call(srv, "tenable_create_scan", {**args, "confirm_token": pending["confirm_token"]})
    args2 = {"name": "lab", "targets": ["vm-web-01"]}
    respx.get(f"{NICS}/nic-web-01").mock(
        return_value=httpx.Response(200, json=load_azure("nic_web.json"))
    )
    pending = await call(srv, "tenable_create_scan", args2)
    respx.get(f"{NICS}/nic-web-01").mock(return_value=httpx.Response(200, json=nic))
    with pytest.raises(ToolError, match="changed after the preview"):
        await call(srv, "tenable_create_scan", {**args2, "confirm_token": pending["confirm_token"]})
    assert not create.called


@respx.mock
async def test_scan_targets_fail_closed_when_azure_unreadable(writable: Settings) -> None:
    mock_tenable(respx.mock)
    respx.get(VMS).mock(
        return_value=httpx.Response(401, json={"error": {"code": "ExpiredAuthenticationToken"}})
    )
    with pytest.raises(ToolError, match="Could not read the lab VMs"):
        await call(server(writable), "tenable_create_scan", {"name": "x", "targets": ["vm-web-01"]})


# ---- launch scan ----------------------------------------------------------------------


@respx.mock
async def test_launch_preview_then_execute(writable: Settings) -> None:
    mock_lab(respx.mock)
    mock_tenable(respx.mock)
    launch = respx.post(f"{TIO}/scans/12/launch").mock(
        return_value=httpx.Response(200, json={"scan_uuid": "inst-1"})
    )
    srv = server(writable)
    pending = await call(srv, "tenable_launch_scan", {"scan_id": 12})
    assert pending["preview"]["scan_name"] == "lab scan"
    assert pending["preview"]["targets"][0]["vm_name"] == "vm-web-01"
    assert not launch.called
    done = await call(
        srv, "tenable_launch_scan", {"scan_id": 12, "confirm_token": pending["confirm_token"]}
    )
    assert done["scan_instance_uuid"] == "inst-1" and launch.call_count == 1


@respx.mock
async def test_launch_refuses_foreign_or_changed_targets(writable: Settings) -> None:
    mock_lab(respx.mock)
    mock_tenable(respx.mock)
    launch = respx.post(f"{TIO}/scans/12/launch")
    foreign = load("scan_details.json")
    foreign["info"]["targets"] = "10.0.0.4, 192.0.2.50"
    respx.get(f"{TIO}/scans/13").mock(return_value=httpx.Response(200, json=foreign))
    respx.get(f"{TIO}/editor/scan/13").mock(return_value=httpx.Response(200, json={}))
    srv = server(writable)
    with pytest.raises(ToolError, match=r"Not addresses of VMs.*192\.0\.2\.50"):
        await call(srv, "tenable_launch_scan", {"scan_id": 13})

    pending = await call(srv, "tenable_launch_scan", {"scan_id": 12})
    grown = load("scan_details.json")
    grown["info"]["targets"] = "10.0.0.4,203.0.113.10"
    respx.get(f"{TIO}/scans/12").mock(return_value=httpx.Response(200, json=grown))
    with pytest.raises(ToolError, match="scan targets changed after the preview"):
        await call(
            srv, "tenable_launch_scan", {"scan_id": 12, "confirm_token": pending["confirm_token"]}
        )
    assert not launch.called


@respx.mock
async def test_launch_new_scan_reads_targets_from_configuration(writable: Settings) -> None:
    """Regression: a scan that never ran has no info.targets; use the scan editor's."""
    mock_lab(respx.mock)
    mock_tenable(respx.mock)
    never_ran = load("scan_details.json")
    never_ran["info"]["targets"] = None
    never_ran["info"]["status"] = "empty"
    respx.get(f"{TIO}/scans/12").mock(return_value=httpx.Response(200, json=never_ran))
    launch = respx.post(f"{TIO}/scans/12/launch").mock(
        return_value=httpx.Response(200, json={"scan_uuid": "inst-2"})
    )
    srv = server(writable)
    pending = await call(srv, "tenable_launch_scan", {"scan_id": 12})
    assert [t["address"] for t in pending["preview"]["targets"]] == ["10.0.0.4"]
    await call(
        srv, "tenable_launch_scan", {"scan_id": 12, "confirm_token": pending["confirm_token"]}
    )
    assert launch.call_count == 1


@respx.mock
async def test_launch_refused_when_targets_unreadable(writable: Settings) -> None:
    mock_lab(respx.mock)
    mock_tenable(respx.mock)
    empty = load("scan_details.json")
    empty["info"]["targets"] = ""
    respx.get(f"{TIO}/scans/12").mock(return_value=httpx.Response(200, json=empty))
    respx.get(f"{TIO}/editor/scan/12").mock(return_value=httpx.Response(200, json={"settings": {}}))
    with pytest.raises(ToolError, match="Could not read the targets of scan 12"):
        await call(server(writable), "tenable_launch_scan", {"scan_id": 12})
