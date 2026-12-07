"""Remediation plan builder (task 7.3)."""

from typing import Any

from vulnops_mcp.clients.azure_compute import Patch, Vm
from vulnops_mcp.remediation import RemediationScript
from vulnops_mcp.workflows.plan import build_plan
from vulnops_mcp.workflows.prioritize import PriorityItem

VM = Vm(
    id="/subscriptions/x/resourceGroups/rg-lab/providers/Microsoft.Compute/virtualMachines/vm-web-01",
    name="vm-web-01",
    subscription_id="x",
    resource_group="rg-lab",
    os_type="Windows",
)


def script(name: str, reboot: str = "Not required", os_type: str = "Windows") -> RemediationScript:
    return RemediationScript(
        name=name,
        os_type=os_type,
        command_id="RunPowerShellScript",
        description=f"Run {name}",
        reboot=reboot,
        rollback="undo it",
        sha256="0" * 64,
        lines=[],
    )


SCRIPTS = {
    "win-disable-smbv1.ps1": script("win-disable-smbv1.ps1", reboot="Required"),
    "win-disable-tls10-tls11.ps1": script("win-disable-tls10-tls11.ps1"),
}


def item(
    key: str, title: str, sources: list[str], severity: str = "high", kbs: list[str] | None = None
) -> PriorityItem:
    return PriorityItem(
        key=key, title=title, severity=severity, sources=sources, fixing_kbs=kbs or []
    )


def tools(plan: dict[str, Any]) -> list[str | None]:
    return [s["tool"] for s in plan["steps"]]


def test_full_plan_order_and_coverage() -> None:
    items = [
        item("CVE-2017-0144", "MS17-010: SMB server", ["tenable"], "critical"),
        item("tenable:104743", "TLS Version 1.0 Protocol Detection", ["tenable"], "medium"),
        item("CVE-2024-0002", "Windows bug", ["defender"], kbs=["5099999"]),
        item("tenable:51192", "Untrusted SSL certificate", ["tenable"], "medium"),
        item("tenable:19506", "Scan info", ["tenable"], "info"),
    ]
    patches = [
        Patch(kb_id="5099999", classifications=["Security"], reboot_behavior="CanRequestReboot"),
        Patch(kb_id="5098888", classifications=["Critical", "Definitions"]),
    ]
    plan = build_plan(VM, items, patches, SCRIPTS, scan_id=12)
    assert tools(plan) == [
        "azure_snapshot_os_disk",
        "azure_run_remediation_script",
        "azure_run_remediation_script",
        "azure_install_updates",
        None,
        "azure_restart_vm",
        "tenable_launch_scan",
    ]
    steps = plan["steps"]
    assert [s["order"] for s in steps] == list(range(1, 8))
    assert steps[1]["addresses"] == ["CVE-2017-0144"] and steps[1]["reboot"] is True
    assert steps[1]["args"]["script_name"] == "win-disable-smbv1.ps1"
    assert steps[2]["addresses"] == ["tenable:104743"]
    install = steps[3]
    assert install["args"]["classifications"] == ["Critical", "Security"]
    assert install["addresses"] == ["CVE-2024-0002"]
    assert "5098888, 5099999" in install["note"]
    assert "CVE-2024-0002 fixed by KB5099999" in install["note"]
    assert plan["kb_links"] == {"CVE-2024-0002": ["5099999"]}
    assert steps[4]["needs_approval"] is False and steps[4]["addresses"] == ["tenable:51192"]
    assert steps[6]["args"] == {"scan_id": 12}
    assert plan["manual_findings"] == ["tenable:51192"]
    assert "tenable:19506" not in plan["automated_findings"]


def test_minimal_plan_without_scan_or_patches() -> None:
    linux = VM.model_copy(update={"os_type": "Linux"})
    items = [item("tenable:104743", "TLS 1.0 enabled", ["tenable"], "medium")]
    plan = build_plan(linux, items, [], SCRIPTS, scan_id=None)
    # Windows scripts don't apply to Linux, so TLS becomes a manual item; no reboot step.
    assert tools(plan) == ["azure_snapshot_os_disk", None, "tenable_create_scan"]
    assert plan["steps"][-1]["args"] == {"targets": ["vm-web-01"]}
    assert "No automated fix" in plan["steps"][1]["note"]


def test_patches_with_unknown_classes_default() -> None:
    plan = build_plan(VM, [], [Patch(classifications=["Mystery"])], {}, scan_id=1)
    install = plan["steps"][1]
    assert install["args"]["classifications"] == ["Critical", "Security"]
    assert "none listed" in install["note"]
    assert install["reboot"] is False


def test_updates_not_assumed_to_fix_unlinked_cves() -> None:
    """Defender CVEs close with the updates only when Defender names a missing KB."""
    items = [
        item("CVE-1", "PowerShell", ["defender"], kbs=["5011111"]),  # fix KB not missing
        item("CVE-2", "Wireless", ["defender"]),  # no fixing KB known
    ]
    patches = [Patch(kb_id="KB5099999", classifications=["Security"])]
    plan = build_plan(VM, items, patches, {}, scan_id=1)
    install = next(s for s in plan["steps"] if s["tool"] == "azure_install_updates")
    assert install["addresses"] == []
    assert "routine patching" in install["note"]
    assert plan["kb_links"] == {}
    assert plan["manual_findings"] == ["CVE-1", "CVE-2"]
    notes = {s["addresses"][0]: s["note"] for s in plan["steps"] if s["tool"] is None}
    assert "KB5011111 fixes this, but Azure Update Manager does not list it" in notes["CVE-1"]
    assert "defender_get_recommendations" in notes["CVE-2"]
