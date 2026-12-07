"""Azure write tools (task 3.4): approval round trip, honeypot refusal, approved-preview use."""

import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from tests.azure_mocks import ARM, RG_PATH, VMS, load, mock_lab
from tests.fakes import FAKE_SUB_A, FakeTokens
from vulnops_mcp.config import Settings
from vulnops_mcp.server import build_server
from vulnops_mcp.tools.azure import build_install_settings, snapshot_name_for

WRITE_TOOLS = {"azure_run_update_assessment", "azure_snapshot_os_disk", "azure_install_updates"}
OP_URL = (
    f"{ARM}/subscriptions/{FAKE_SUB_A}/providers/Microsoft.Compute/locations/eastus/operations/op1"
)
WEB = {"vm_name": "vm-web-01", "resource_group": "rg-lab"}
SNAPSHOTS = f"{ARM}{RG_PATH}/providers/Microsoft.Compute/snapshots"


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


def accepted(header: str = "Azure-AsyncOperation", status: int = 202) -> httpx.Response:
    return httpx.Response(status, headers={header: OP_URL})


# ---- registration ---------------------------------------------------------------------


async def test_write_tools_hidden_when_read_only(settings: Settings) -> None:
    names = {t.name for t in await build_server(settings).list_tools()}
    assert not names & WRITE_TOOLS


async def test_write_tools_registered_as_destructive(writable: Settings) -> None:
    tools = {t.name: t for t in await build_server(writable).list_tools()}
    for name in WRITE_TOOLS:
        assert tools[name].annotations.destructive_hint is True  # type: ignore[union-attr]
        assert "NEEDS APPROVAL" in (tools[name].description or "")


# ---- approval round trip --------------------------------------------------------------


@respx.mock
async def test_assessment_preview_then_execute(writable: Settings) -> None:
    mock_lab(respx.mock)
    route = respx.post(f"{VMS}/vm-web-01/assessPatches").mock(return_value=accepted())
    srv = server(writable)

    pending = await call(srv, "azure_run_update_assessment", WEB)
    assert pending["status"] == "approval_required"
    assert pending["preview"]["target"]["vm_name"] == "vm-web-01"
    assert not route.called  # nothing happened yet

    done = await call(
        srv, "azure_run_update_assessment", {**WEB, "confirm_token": pending["confirm_token"]}
    )
    assert route.call_count == 1
    assert done["status"] == "started"
    assert done["operation_url"] == OP_URL
    assert done["http_status"] == 202

    with pytest.raises(ToolError, match="unknown, already used or expired"):
        await call(
            srv, "azure_run_update_assessment", {**WEB, "confirm_token": pending["confirm_token"]}
        )
    assert route.call_count == 1

    log = [json.loads(x) for x in Path(writable.vulnops_audit_log).read_text().splitlines()]
    assert [e["outcome"] for e in log[-3:]] == ["approval_required", "ok", "refused"]


@respx.mock
async def test_token_for_other_arguments_is_refused(writable: Settings) -> None:
    mock_lab(respx.mock)
    route = respx.post(f"{VMS}/vm-web-01/installPatches").mock(return_value=accepted())
    srv = server(writable)
    pending = await call(srv, "azure_install_updates", WEB)
    with pytest.raises(ToolError, match="different action or different arguments"):
        await call(
            srv,
            "azure_install_updates",
            {**WEB, "reboot_setting": "Always", "confirm_token": pending["confirm_token"]},
        )
    assert not route.called


async def test_writes_refuse_disallowed_resource_group(writable: Settings) -> None:
    with pytest.raises(ToolError, match="not in VULNOPS_ALLOWED_RESOURCE_GROUPS"):
        await call(
            server(writable),
            "azure_snapshot_os_disk",
            {"vm_name": "vm-web-01", "resource_group": "rg-prod"},
        )


# ---- honeypots ------------------------------------------------------------------------


@respx.mock
async def test_honeypot_by_name_refused_before_preview(writable: Settings) -> None:
    mock_lab(respx.mock)
    respx.get(f"{VMS}/vm-honeypot-01").mock(
        return_value=httpx.Response(200, json=load("vm_list.json")["value"][1])
    )
    for tool in WRITE_TOOLS:
        with pytest.raises(ToolError, match="honeypot VM"):
            await call(
                server(writable), tool, {"vm_name": "vm-honeypot-01", "resource_group": "rg-lab"}
            )


@respx.mock
async def test_honeypot_tag_added_after_preview_is_refused(writable: Settings) -> None:
    mock_lab(respx.mock)
    route = respx.post(f"{VMS}/vm-web-01/assessPatches").mock(return_value=accepted())
    srv = server(writable)
    pending = await call(srv, "azure_run_update_assessment", WEB)

    tagged = copy.deepcopy(load("vm_get.json"))
    tagged["tags"]["vulnops:skip"] = "true"
    respx.get(f"{VMS}/vm-web-01").mock(return_value=httpx.Response(200, json=tagged))
    with pytest.raises(ToolError, match="honeypot VM"):
        await call(
            srv, "azure_run_update_assessment", {**WEB, "confirm_token": pending["confirm_token"]}
        )
    assert not route.called


# ---- snapshot -------------------------------------------------------------------------


@respx.mock
async def test_snapshot_uses_name_from_approved_preview(writable: Settings) -> None:
    mock_lab(respx.mock)
    srv = server(writable)
    pending = await call(srv, "azure_snapshot_os_disk", WEB)
    preview = pending["preview"]
    name = preview["snapshot_name"]
    assert name.startswith("vm-web-01-osdisk-")
    assert preview["source_disk_id"].endswith("/disks/vm-web-01_OsDisk_1")
    assert preview["tags"] == {"created-by": "vulnops-mcp", "source-vm": "vm-web-01"}

    route = respx.put(f"{SNAPSHOTS}/{name}").mock(
        return_value=httpx.Response(
            202,
            headers={"Azure-AsyncOperation": OP_URL},
            json={"name": name, "properties": {"provisioningState": "Updating"}},
        )
    )
    done = await call(
        srv, "azure_snapshot_os_disk", {**WEB, "confirm_token": pending["confirm_token"]}
    )
    assert done["snapshot_name"] == name
    assert done["resource"]["name"] == name
    body = json.loads(route.calls.last.request.content)
    assert body["location"] == "eastus"
    assert body["tags"] == preview["tags"]
    assert body["properties"]["creationData"] == {
        "createOption": "Copy",
        "sourceResourceId": preview["source_disk_id"],
    }
    assert body["properties"]["incremental"] is True
    assert route.calls.last.request.url.params["api-version"] == "2024-03-02"


@respx.mock
async def test_snapshot_refused_without_managed_disk(writable: Settings) -> None:
    mock_lab(respx.mock)
    no_disk = copy.deepcopy(load("vm_get.json"))
    del no_disk["properties"]["storageProfile"]["osDisk"]["managedDisk"]
    respx.get(f"{VMS}/vm-web-01").mock(return_value=httpx.Response(200, json=no_disk))
    with pytest.raises(ToolError, match="no managed OS disk"):
        await call(server(writable), "azure_snapshot_os_disk", WEB)


def test_snapshot_name_fits_azure_limit() -> None:
    now = datetime(2026, 12, 7, 9, 30, 5, tzinfo=UTC)
    assert snapshot_name_for("vm-web-01", now) == "vm-web-01-osdisk-20261207-093005"
    assert len(snapshot_name_for("x" * 64, now)) <= 80


# ---- install --------------------------------------------------------------------------


@respx.mock
async def test_install_executes_previewed_settings(writable: Settings) -> None:
    mock_lab(respx.mock)
    route = respx.post(f"{VMS}/vm-web-01/installPatches").mock(
        return_value=accepted(header="Location")
    )
    srv = server(writable)
    args = {**WEB, "classifications": ["security", "Critical"], "kb_numbers": ["KB5099999"]}
    pending = await call(srv, "azure_install_updates", args)
    settings_body = pending["preview"]["install_settings"]
    assert settings_body == {
        "maximumDuration": "PT2H",
        "rebootSetting": "IfRequired",
        "windowsParameters": {
            "classificationsToInclude": ["Security", "Critical"],
            "kbNumbersToInclude": ["5099999"],
        },
    }
    assert "restart" in pending["preview"]["warning"]

    done = await call(
        srv, "azure_install_updates", {**args, "confirm_token": pending["confirm_token"]}
    )
    assert json.loads(route.calls.last.request.content) == settings_body
    assert done["operation_url"] == OP_URL  # from the Location header
    assert done["resource"] is None


@respx.mock
async def test_install_upstream_error_is_verbatim_and_not_retried(writable: Settings) -> None:
    mock_lab(respx.mock)
    route = respx.post(f"{VMS}/vm-web-01/installPatches").mock(
        return_value=httpx.Response(
            409,
            json={"error": {"code": "OperationNotAllowed", "message": "VM is deallocated"}},
        )
    )
    srv = server(writable)
    pending = await call(srv, "azure_install_updates", {**WEB, "reboot_setting": "Never"})
    assert "warning" not in pending["preview"]
    with pytest.raises(ToolError, match=r"HTTP 409 OperationNotAllowed: VM is deallocated"):
        await call(
            srv,
            "azure_install_updates",
            {**WEB, "reboot_setting": "Never", "confirm_token": pending["confirm_token"]},
        )
    assert route.call_count == 1


def test_install_settings_linux() -> None:
    body = build_install_settings("Linux", ["other", "Security"], None, "never", 4)
    assert body == {
        "maximumDuration": "PT4H",
        "rebootSetting": "Never",
        "linuxParameters": {"classificationsToInclude": ["Other", "Security"]},
    }


def test_install_settings_defaults_and_dedupe() -> None:
    body = build_install_settings("Windows", ["critical", "Critical"], None, "IfRequired", 1)
    assert body["windowsParameters"] == {"classificationsToInclude": ["Critical"]}
    default = build_install_settings("windows", None, None, "IfRequired", 1)
    assert default["windowsParameters"]["classificationsToInclude"] == ["Critical", "Security"]


@pytest.mark.parametrize(
    ("os_type", "classes", "kbs", "reboot", "hours", "message"),
    [
        ("Windows", None, None, "IfRequired", 0, "between 1 and 4"),
        ("Windows", None, None, "IfRequired", 5, "between 1 and 4"),
        ("Windows", None, None, "Sometimes", 2, "Invalid reboot_setting"),
        ("Windows", ["Other"], None, "IfRequired", 2, "Invalid Windows classification"),
        ("Linux", ["Updates"], None, "IfRequired", 2, "Invalid Linux classification"),
        ("Linux", None, ["5099999"], "IfRequired", 2, "only apply to Windows"),
        ("Windows", None, ["KB12;rm"], "IfRequired", 2, "Invalid KB number"),
        (None, None, None, "IfRequired", 2, "Unknown OS type"),
    ],
)
def test_install_settings_validation(
    os_type: str | None,
    classes: list[str] | None,
    kbs: list[str] | None,
    reboot: str,
    hours: int,
    message: str,
) -> None:
    with pytest.raises(ValueError, match=message):
        build_install_settings(os_type, classes, kbs, reboot, hours)
