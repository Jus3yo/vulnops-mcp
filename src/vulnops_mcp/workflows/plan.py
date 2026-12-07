"""Turn ranked findings into an ordered remediation plan. Nothing here executes anything:
every step names the write tool to call, and each of those needs the user's approval."""

import re
from typing import Any

from pydantic import BaseModel, Field

from vulnops_mcp.clients.azure_compute import Patch, Vm
from vulnops_mcp.clients.defender import normalize_kb
from vulnops_mcp.remediation import RemediationScript
from vulnops_mcp.workflows.prioritize import PriorityItem

# Findings a remediation script fixes: (pattern over title + solution, script name).
SCRIPT_RULES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"smb\s*v?1|ms17-010|smb server.*version 1", re.IGNORECASE),
        "win-disable-smbv1.ps1",
    ),
    (re.compile(r"tls\s*(version\s*)?1\.[01]\b", re.IGNORECASE), "win-disable-tls10-tls11.ps1"),
]
# Assessment classification spelling -> installPatches spelling.
PATCH_CLASSES = {
    "critical": "Critical",
    "security": "Security",
    "updaterollup": "UpdateRollUp",
    "featurepack": "FeaturePack",
    "servicepack": "ServicePack",
    "definition": "Definition",
    "tools": "Tools",
    "updates": "Updates",
    "other": "Other",
}
REBOOT_BEHAVIOURS = {"canrequestreboot", "alwaysrequiresreboot"}


class PlanStep(BaseModel):
    order: int = 0
    title: str
    tool: str | None = None
    args: dict[str, Any] = Field(default_factory=dict)
    addresses: list[str] = Field(default_factory=list)
    reboot: bool = False
    risk: str = "low"
    needs_approval: bool = True
    note: str | None = None


def _manual_note(item: PriorityItem, missing_kbs: set[str]) -> str:
    if item.fixing_kbs:
        kbs = ", ".join(f"KB{k}" for k in item.fixing_kbs)
        return (
            f"Defender says {kbs} fixes this, but Azure Update Manager does not list it as "
            "missing. Run a new update assessment; the update may not be offered to this VM "
            "yet, or it may need a manual install."
        )
    if item.solution:
        return item.solution
    if "defender" in item.sources:
        return (
            "Defender names no fixing update for this; see defender_get_recommendations "
            "for this machine."
        )
    return "No automated fix; see the finding's solution."


def build_plan(
    vm: Vm,
    items: list[PriorityItem],
    missing_patches: list[Patch],
    scripts: dict[str, RemediationScript],
    scan_id: int | None,
) -> dict[str, Any]:
    target = {"vm_name": vm.name, "resource_group": vm.resource_group}
    actionable = [i for i in items if i.severity not in ("info", "unknown")]
    steps: list[PlanStep] = [
        PlanStep(
            title="Snapshot the OS disk (restore point)",
            tool="azure_snapshot_os_disk",
            args=target,
            note="If your Azure role can't create snapshots this is refused; decide whether "
            "to continue without a restore point.",
        )
    ]
    covered: set[str] = set()
    missing_kbs = {kb for p in missing_patches if (kb := normalize_kb(p.kb_id))}
    # A finding counts as fixed by the updates only when Defender names one of the
    # missing KBs as its fix. Nothing is assumed.
    kb_links = {
        i.key: sorted(set(i.fixing_kbs) & missing_kbs)
        for i in actionable
        if set(i.fixing_kbs) & missing_kbs
    }

    # Scripts for known configuration findings.
    for pattern, script_name in SCRIPT_RULES:
        script = scripts.get(script_name)
        if script is None or (vm.os_type or "").lower() != script.os_type.lower():
            continue
        hits = [i.key for i in actionable if pattern.search(f"{i.title} {i.solution or ''}")]
        if hits:
            covered.update(hits)
            steps.append(
                PlanStep(
                    title=script.description,
                    tool="azure_run_remediation_script",
                    args={**target, "script_name": script.name},
                    addresses=hits,
                    reboot=script.reboot.lower().startswith("required"),
                    risk="medium",
                    note=f"Rollback: {script.rollback}",
                )
            )

    # OS updates: what Azure Update Manager says is missing.
    if missing_patches:
        classes = sorted(
            {
                PATCH_CLASSES[c.lower()]
                for p in missing_patches
                for c in p.classifications
                if c.lower() in PATCH_CLASSES
            }
        )
        os_items = [i.key for i in actionable if i.key not in covered and i.key in kb_links]
        covered.update(os_items)
        reboot = any(
            (p.reboot_behavior or "").lower() in REBOOT_BEHAVIOURS for p in missing_patches
        )
        kbs = sorted({p.kb_id for p in missing_patches if p.kb_id})
        if os_items:
            linked = "; ".join(f"{k} fixed by KB{', KB'.join(kb_links[k])}" for k in os_items)
            fixes = f"Defender links these findings to the updates: {linked}."
        else:
            fixes = (
                "None of these updates is linked to a current finding (Defender names no "
                "missing KB as a fix), so this is routine patching, not a fix for the "
                "findings above."
            )
        steps.append(
            PlanStep(
                title=f"Install {len(missing_patches)} missing OS update(s)",
                tool="azure_install_updates",
                args={
                    **target,
                    "classifications": classes or ["Critical", "Security"],
                    "reboot_setting": "IfRequired",
                },
                addresses=os_items,
                reboot=reboot,
                risk="medium",
                note=f"KBs: {', '.join(kbs) or 'none listed'}. {fixes} Verify after the rescan.",
            )
        )

    # Anything left needs a person.
    for item in actionable:
        if item.key in covered:
            continue
        steps.append(
            PlanStep(
                title=f"Manual: {item.title}",
                addresses=[item.key],
                needs_approval=False,
                risk="unknown",
                note=_manual_note(item, missing_kbs),
            )
        )

    if any(s.reboot for s in steps):
        steps.append(
            PlanStep(title="Restart the VM", tool="azure_restart_vm", args=target, risk="low")
        )
    steps.append(
        PlanStep(
            title="Rescan and compare",
            tool="tenable_launch_scan" if scan_id is not None else "tenable_create_scan",
            args={"scan_id": scan_id} if scan_id is not None else {"targets": [vm.name]},
            note="When it completes, run vulnops_verify_remediation with the scan's before "
            "and after history_id.",
        )
    )
    for n, step in enumerate(steps, start=1):
        step.order = n
    return {
        "vm": vm.name,
        "steps": [s.model_dump() for s in steps],
        "automated_findings": sorted(covered),
        "kb_links": kb_links,
        "manual_findings": [i.key for i in actionable if i.key not in covered],
        "note": "This is a plan only. Every step with needs_approval=true previews first "
        "and runs only after the user approves it.",
    }
