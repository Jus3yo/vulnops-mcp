"""Gather one VM's findings from Tenable and Defender (used by the workflow tools)."""

from typing import Any

from vulnops_mcp.clients.azure_compute import Vm
from vulnops_mcp.clients.defender import DefenderClient
from vulnops_mcp.clients.tenable import TenableClient
from vulnops_mcp.errors import NotFoundError, VulnOpsError
from vulnops_mcp.safety import SafetyGuard
from vulnops_mcp.workflows.defender_scope import scope_machines
from vulnops_mcp.workflows.findings import (
    Finding,
    defender_findings,
    norm_severity,
    severity_rank,
    tenable_findings,
)

MAX_PLUGIN_DETAILS = 50


def find_vm(vms: list[Vm], vm_name: str) -> Vm:
    matches = [v for v in vms if v.name.lower() == vm_name.strip().lower()]
    if len(matches) != 1:
        available = ", ".join(sorted(v.name for v in vms)) or "none"
        problem = "is in more than one subscription" if matches else "is not a lab VM"
        raise NotFoundError(
            f"'{vm_name}' {problem} (allowed resource groups only). Lab VMs: {available}.",
            service="arm",
        )
    return matches[0]


def vm_addresses(vm: Vm) -> set[str]:
    return {vm.name.lower(), *vm.private_ips, *vm.public_ips}


async def tenable_for_vm(
    client: TenableClient, scan_id: int, vm: Vm, history_id: int | None = None
) -> tuple[list[Finding], dict[str, Any]]:
    """Findings for the VM's host in a scan (one run: latest, or ``history_id``)."""
    details = await client.scan_details(scan_id, history_id)
    addresses = vm_addresses(vm)
    host = next(
        (
            h
            for h in details.hosts
            if (h.hostname or "").lower() in addresses
            or (h.hostname or "").split(".")[0].lower() == vm.name.lower()
        ),
        None,
    )
    info: dict[str, Any] = {
        "scan_id": scan_id,
        "history_id": history_id,
        "scan_name": details.name,
        "scan_status": details.status,
        "scan_end": details.scan_end,
    }
    if host is None:
        info["note"] = (
            f"The scan has no host for {vm.name} ({', '.join(sorted(addresses))}); has it "
            "completed and does it target this VM?"
        )
        return [], info
    info["host_id"] = host.host_id
    hd = await client.host_details(scan_id, host.host_id, history_id)
    vulns = [
        v
        for v in hd["vulnerabilities"]
        if norm_severity(v.get("severity")) not in ("info", "unknown")
    ]
    vulns.sort(key=lambda v: severity_rank(norm_severity(v.get("severity"))))
    plugin_details: dict[int, dict[str, Any]] = {}
    for v in vulns[:MAX_PLUGIN_DETAILS]:
        try:
            plugin_details[v["plugin_id"]] = await client.plugin_output(
                scan_id, host.host_id, v["plugin_id"], history_id
            )
        except VulnOpsError:
            continue  # the finding still counts, just without CVE / solution details
    return tenable_findings(vulns, plugin_details), info


async def defender_for_vm(
    client: DefenderClient, vm: Vm, vms: list[Vm], guard: SafetyGuard
) -> tuple[list[Finding], dict[str, Any]]:
    lab, _ = scope_machines(await client.list_machines(), vms, guard)
    lm = next((m for m in lab if m.vm.id.lower() == vm.id.lower()), None)
    if lm is None:
        return [], {"note": f"{vm.name} is not onboarded to Defender (or not matched)."}
    vulns = await client.machine_vulnerabilities(lm.machine.id)
    info: dict[str, Any] = {"machine_id": lm.machine.id}
    try:
        kbs = await client.fixing_kbs(lm.machine.id)
    except VulnOpsError as exc:  # findings still count; the plan just can't link KBs
        kbs = {}
        info["fixing_kbs_error"] = exc.to_dict()
    return defender_findings(vulns, kbs), info
