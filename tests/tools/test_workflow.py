"""Workflow tools (Phase 7): cross-check, prioritize, plan, verify, report and the prompt."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from tests.azure_mocks import ARM, mock_lab
from tests.defender_mocks import MDE, mock_defender
from tests.fakes import FAKE_SUB_A, FakeTokens
from tests.tenable_mocks import TIO, load, mock_tenable
from vulnops_mcp.config import Settings
from vulnops_mcp.server import build_server

TOOLS = {
    "vulnops_cross_check",
    "vulnops_prioritize",
    "vulnops_plan_remediation",
    "vulnops_verify_remediation",
    "vulnops_generate_report",
}
WEB = {"vm_name": "vm-web-01", "scan_id": 12}


@pytest.fixture
def lab(settings: Settings, tmp_path: Path) -> Settings:
    return settings.model_copy(
        update={
            "azure_subscription_ids": [FAKE_SUB_A],
            "azure_subscription_id": None,
            "tenable_access_key": "fake-access",
            "tenable_secret_key": "fake-secret",
            "vulnops_report_dir": str(tmp_path / "reports"),
        }
    )


def server(settings: Settings) -> MCPServer:
    return build_server(settings, token_factory=FakeTokens)


async def call(srv: MCPServer, tool: str, args: dict[str, Any]) -> Any:
    result = await srv.call_tool(tool, args)
    return result.structured_content  # type: ignore[union-attr]


def mock_all(router: respx.MockRouter) -> None:
    mock_lab(router)
    mock_tenable(router)
    mock_defender(router)
    # No details for the TLS plugin: the finding still counts, without CVEs.
    router.get(f"{TIO}/scans/12/hosts/1/plugins/104743").mock(
        return_value=httpx.Response(404, json={"error": "not found"})
    )


# ---- registration ---------------------------------------------------------------------


async def test_workflow_tools_are_read_only(settings: Settings) -> None:
    tools = {t.name: t for t in await build_server(settings).list_tools()}
    assert set(tools) >= TOOLS
    for name in TOOLS:
        assert tools[name].annotations.read_only_hint is True  # type: ignore[union-attr]
        assert "NEEDS APPROVAL" not in (tools[name].description or "")


async def test_vuln_cycle_prompt(settings: Settings) -> None:
    srv = build_server(settings)
    prompts = {p.name: p for p in await srv.list_prompts()}
    assert [a.name for a in prompts["vuln_cycle"].arguments or []] == ["vm_name"]
    result = await srv.get_prompt("vuln_cycle", {"vm_name": "vm-web-01"})
    text = json.dumps(result.model_dump())
    assert "vm-web-01" in text
    assert "never reuse" in text and "earlier yes" in text


# ---- cross-check and prioritize -------------------------------------------------------


@respx.mock
async def test_cross_check(lab: Settings) -> None:
    mock_all(respx.mock)
    out = await call(server(lab), "vulnops_cross_check", WEB)
    assert out["vm"] == "vm-web-01"
    assert out["sources"]["tenable"]["host_id"] == 1
    assert out["sources"]["defender"]["machine_id"] == "a" * 40
    assert out["counts"] == {
        "both": 0,
        "tenable_only": 2,
        "defender_only": 4,
        "tenable_without_cve": 1,
    }
    assert out["tenable_without_cve"][0]["key"] == "tenable:104743"


@respx.mock
async def test_prioritize_ranks_exposed_exploitable_first(lab: Settings) -> None:
    mock_all(respx.mock)
    out = await call(server(lab), "vulnops_prioritize", {**WEB, "limit": 3})
    assert out["internet_exposed"] is True
    assert out["summary"]["total"] == 7
    assert len(out["items"]) == 3
    top = out["items"][0]
    # MS17-010: critical 40 + CVSS 8.1x2 + internet-facing 10
    assert top["key"].startswith("CVE-2017-014") and top["score"] == 66.2
    assert top["solution"].startswith("Apply the updates")


@respx.mock
async def test_defender_failure_degrades_to_tenable_only(lab: Settings) -> None:
    mock_all(respx.mock)
    respx.get(f"{MDE}/api/machines").mock(
        return_value=httpx.Response(403, json={"error": {"code": "Forbidden", "message": "no"}})
    )
    out = await call(server(lab), "vulnops_cross_check", WEB)
    assert "error" in out["sources"]["defender"]
    assert out["counts"]["defender_only"] == 0
    assert out["counts"]["tenable_only"] == 2


@respx.mock
async def test_unknown_vm_is_refused(lab: Settings) -> None:
    mock_all(respx.mock)
    with pytest.raises(ToolError, match="is not a lab VM"):
        await call(server(lab), "vulnops_cross_check", {"vm_name": "vm-nope", "scan_id": 12})


# ---- plan -----------------------------------------------------------------------------


@respx.mock
async def test_plan_remediation(lab: Settings) -> None:
    mock_all(respx.mock)
    out = await call(server(lab), "vulnops_plan_remediation", WEB)
    tools = [s["tool"] for s in out["steps"]]
    assert tools[0] == "azure_snapshot_os_disk"
    assert "azure_run_remediation_script" in tools
    assert "azure_install_updates" in tools
    assert tools[-2:] == ["azure_restart_vm", "tenable_launch_scan"]
    assert out["sources"]["azure_updates"]["missing"] == 3
    smb = next(s for s in out["steps"] if s["args"].get("script_name") == "win-disable-smbv1.ps1")
    assert smb["addresses"] == ["CVE-2017-0143", "CVE-2017-0144"]
    # Only the CVE whose Defender fixing KB is among the missing updates is linked.
    assert out["kb_links"] == {"CVE-2024-0002": ["5099999"]}
    install = next(s for s in out["steps"] if s["tool"] == "azure_install_updates")
    assert install["addresses"] == ["CVE-2024-0002"]
    assert "CVE-2024-0004" in out["manual_findings"]
    assert all(s["needs_approval"] for s in out["steps"] if s["tool"])


@respx.mock
async def test_plan_survives_missing_update_assessment(lab: Settings) -> None:
    mock_all(respx.mock)
    respx.post(f"{ARM}/providers/Microsoft.ResourceGraph/resources").mock(
        return_value=httpx.Response(403, json={"error": {"code": "Denied", "message": "no"}})
    )
    out = await call(server(lab), "vulnops_plan_remediation", WEB)
    assert "error" in out["sources"]["azure_updates"]
    assert "azure_install_updates" not in [s["tool"] for s in out["steps"]]


@respx.mock
async def test_plan_without_fixing_kb_data(lab: Settings) -> None:
    mock_all(respx.mock)
    respx.get(f"{MDE}/api/vulnerabilities/machinesVulnerabilities").mock(
        return_value=httpx.Response(403, json={"error": {"code": "Forbidden", "message": "no"}})
    )
    out = await call(server(lab), "vulnops_plan_remediation", WEB)
    assert "fixing_kbs_error" in out["sources"]["defender"]
    assert out["kb_links"] == {}
    install = next(s for s in out["steps"] if s["tool"] == "azure_install_updates")
    assert install["addresses"] == [] and "routine patching" in install["note"]


@respx.mock
async def test_plan_refuses_honeypot(lab: Settings) -> None:
    mock_all(respx.mock)
    with pytest.raises(ToolError, match="honeypot"):
        await call(
            server(lab), "vulnops_plan_remediation", {"vm_name": "vm-honeypot-01", "scan_id": 12}
        )


# ---- verify and report ----------------------------------------------------------------


def history_hosts(request: httpx.Request) -> httpx.Response:
    """History run 5 (before) still has MS17-010 and TLS; the latest run only has TLS."""
    body = load("host_details.json")
    if request.url.params.get("history_id") != "5":
        body["vulnerabilities"] = [v for v in body["vulnerabilities"] if v["plugin_id"] != 97833]
    return httpx.Response(200, json=body)


@respx.mock
async def test_verify_remediation(lab: Settings) -> None:
    mock_all(respx.mock)
    route = respx.get(f"{TIO}/scans/12/hosts/1").mock(side_effect=history_hosts)
    out = await call(
        server(lab),
        "vulnops_verify_remediation",
        {
            "vm_name": "vm-web-01",
            "before_scan_id": 12,
            "before_history_id": 5,
            "defender_before_cves": ["CVE-2024-0001", "cve-2023-9999"],
        },
    )
    assert out["before"]["history_id"] == 5 and out["after"]["history_id"] is None
    assert out["tenable"]["counts"] == {"fixed": 2, "still_open": 1, "new": 0}
    assert {f["key"] for f in out["tenable"]["fixed"]} == {"CVE-2017-0143", "CVE-2017-0144"}
    assert out["defender"]["fixed"] == ["CVE-2023-9999"]
    assert out["defender"]["still_open"] == ["CVE-2024-0001"]
    assert out["defender"]["source"]["machine_id"] == "a" * 40
    assert route.calls[0].request.url.params["history_id"] == "5"


@respx.mock
async def test_verify_without_defender_list_skips_defender(lab: Settings) -> None:
    mock_all(respx.mock)
    out = await call(
        server(lab), "vulnops_verify_remediation", {"vm_name": "vm-web-01", "before_scan_id": 12}
    )
    assert "defender" not in out
    assert out["tenable"]["counts"]["fixed"] == 0


@respx.mock
async def test_generate_report_writes_file(lab: Settings) -> None:
    mock_all(respx.mock)
    respx.get(f"{TIO}/scans/12/hosts/1").mock(side_effect=history_hosts)
    approved = {
        "ts": datetime.now(UTC).isoformat(),
        "tool": "azure_run_remediation_script",
        "outcome": "ok",
        "args": {
            "vm_name": "vm-web-01",
            "script_name": "win-disable-smbv1.ps1",
            "confirm_token": "[REDACTED]",
        },
    }
    Path(lab.vulnops_audit_log).write_text(json.dumps(approved) + "\n")
    out = await call(
        server(lab),
        "vulnops_generate_report",
        {**WEB, "before_history_id": 5, "defender_before_cves": ["CVE-2023-9999"]},
    )
    path = Path(out["path"])
    assert path.parent == Path(lab.vulnops_report_dir) and path.name.endswith("-vm-web-01.md")
    md = path.read_text()
    assert md == out["markdown"]
    assert out["actions"] == 1 and "win-disable-smbv1.ps1" in md
    assert "Fixed:" in md and "CVE-2017-0144" in md
    assert "lab scan (12)" in md
    assert "Fixed: CVE-2023-9999" in md


@respx.mock
async def test_generate_report_without_verification(lab: Settings) -> None:
    mock_all(respx.mock)
    out = await call(server(lab), "vulnops_generate_report", WEB)
    assert out["actions"] == 0
    assert "_Not compared" in out["markdown"]


async def test_generate_report_hours_bounds(lab: Settings) -> None:
    with pytest.raises(ToolError, match="between 1 and 720"):
        await call(server(lab), "vulnops_generate_report", {**WEB, "hours": 0})
