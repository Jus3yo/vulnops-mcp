"""Remediation script tools (task 3.6)."""

import json
from pathlib import Path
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

OP_URL = (
    f"{ARM}/subscriptions/{FAKE_SUB_A}/providers/Microsoft.Compute/locations/eastus/operations/rc1"
)
HEADER = "# description: Fix it\n# reboot: no\n# rollback: unfix it\n"
WEB = {"vm_name": "vm-web-01", "resource_group": "rg-lab"}


@pytest.fixture
def scripts(tmp_path: Path) -> Path:
    folder = tmp_path / "remediation"
    folder.mkdir()
    (folder / "fix-win.ps1").write_text(HEADER + "Write-Output 'fixed'\n")
    (folder / "fix-linux.sh").write_text(HEADER + "echo fixed\n")
    (folder / "broken.ps1").write_text("no header\n")
    return folder


@pytest.fixture
def writable(settings: Settings, scripts: Path) -> Settings:
    return settings.model_copy(
        update={
            "azure_subscription_ids": [FAKE_SUB_A],
            "azure_subscription_id": None,
            "vulnops_allow_writes": True,
            "vulnops_remediation_dir": str(scripts),
        }
    )


def server(settings: Settings) -> MCPServer:
    return build_server(settings, token_factory=FakeTokens)


async def call(srv: MCPServer, tool: str, args: dict[str, Any]) -> Any:
    result = await srv.call_tool(tool, args)
    return result.structured_content  # type: ignore[union-attr]


async def test_list_tool_is_read_only_and_run_tool_needs_writes(
    settings: Settings, scripts: Path
) -> None:
    ro = settings.model_copy(update={"vulnops_remediation_dir": str(scripts)})
    tools = {t.name: t for t in await build_server(ro).list_tools()}
    assert "azure_run_remediation_script" not in tools
    assert tools["azure_list_remediation_scripts"].annotations.read_only_hint is True  # type: ignore[union-attr]
    out = await call(server(ro), "azure_list_remediation_scripts", {})
    assert [s["name"] for s in out["scripts"]] == ["fix-linux.sh", "fix-win.ps1"]
    assert "lines" not in out["scripts"][0]
    assert out["problems"] == ["broken.ps1: header is missing description, reboot, rollback"]


@respx.mock
async def test_preview_shows_script_then_runs_it(writable: Settings) -> None:
    mock_lab(respx.mock)
    route = respx.post(f"{VMS}/vm-web-01/runCommand").mock(
        return_value=httpx.Response(202, headers={"Azure-AsyncOperation": OP_URL})
    )
    srv = server(writable)
    args = {**WEB, "script_name": "fix-win.ps1"}
    pending = await call(srv, "azure_run_remediation_script", args)
    script = pending["preview"]["script"]
    assert script["lines"][-1] == "Write-Output 'fixed'"
    assert (script["reboot"], script["rollback"]) == ("no", "unfix it")
    assert not route.called

    done = await call(
        srv, "azure_run_remediation_script", {**args, "confirm_token": pending["confirm_token"]}
    )
    assert json.loads(route.calls.last.request.content) == {
        "commandId": "RunPowerShellScript",
        "script": script["lines"],
    }
    assert done["operation_url"] == OP_URL
    assert done["script_name"] == "fix-win.ps1"


@respx.mock
async def test_script_changed_after_preview_is_refused(writable: Settings, scripts: Path) -> None:
    mock_lab(respx.mock)
    route = respx.post(f"{VMS}/vm-web-01/runCommand").mock(return_value=httpx.Response(202))
    srv = server(writable)
    args = {**WEB, "script_name": "fix-win.ps1"}
    pending = await call(srv, "azure_run_remediation_script", args)
    (scripts / "fix-win.ps1").write_text(HEADER + "Remove-Item C:\\ -Recurse\n")
    with pytest.raises(ToolError, match="changed on disk after the preview"):
        await call(
            srv,
            "azure_run_remediation_script",
            {**args, "confirm_token": pending["confirm_token"]},
        )
    assert not route.called


@respx.mock
async def test_os_mismatch_refused(writable: Settings) -> None:
    mock_lab(respx.mock)
    with pytest.raises(ToolError, match="is a Linux script but 'vm-web-01' runs Windows"):
        await call(
            server(writable), "azure_run_remediation_script", {**WEB, "script_name": "fix-linux.sh"}
        )


@pytest.mark.parametrize("name", ["broken.ps1", "../../etc/passwd", "rm -rf /"])
async def test_unlisted_script_refused(writable: Settings, name: str) -> None:
    with pytest.raises(ToolError, match="not an allow-listed remediation script"):
        await call(server(writable), "azure_run_remediation_script", {**WEB, "script_name": name})


@respx.mock
async def test_honeypot_refused(writable: Settings) -> None:
    mock_lab(respx.mock)
    respx.get(f"{VMS}/vm-honeypot-01").mock(
        return_value=httpx.Response(200, json=load("vm_list.json")["value"][1])
    )
    with pytest.raises(ToolError, match="honeypot VM"):
        await call(
            server(writable),
            "azure_run_remediation_script",
            {
                "vm_name": "vm-honeypot-01",
                "resource_group": "rg-lab",
                "script_name": "fix-linux.sh",
            },
        )
