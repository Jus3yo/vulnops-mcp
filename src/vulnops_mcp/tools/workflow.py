"""Workflow tools (Phase 7): combine Azure, Tenable and Defender for one lab VM.

All of these only read (and the report writes a local Markdown file); the changes they
suggest are made with the approval-gated write tools."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from vulnops_mcp import auth
from vulnops_mcp.clients.azure_compute import AzureComputeClient, Vm
from vulnops_mcp.clients.defender import DefenderClient
from vulnops_mcp.clients.tenable import TenableClient
from vulnops_mcp.errors import VulnOpsError
from vulnops_mcp.remediation import load_catalog, remediation_dir
from vulnops_mcp.tools.registry import ToolContext
from vulnops_mcp.workflows.collect import defender_for_vm, find_vm, tenable_for_vm
from vulnops_mcp.workflows.cross_check import cross_check
from vulnops_mcp.workflows.findings import Finding
from vulnops_mcp.workflows.inventory import lab_vms
from vulnops_mcp.workflows.plan import build_plan
from vulnops_mcp.workflows.prioritize import PriorityItem, prioritize, summary
from vulnops_mcp.workflows.report import actions_from_audit, build_markdown, write_report
from vulnops_mcp.workflows.verify import diff_findings, diff_keys

VULN_CYCLE_PROMPT = """You are running one vulnerability-management cycle on the lab VM \
{vm_name} with the vulnops tools. Work step by step and stop at every approval point: \
show the preview, wait for the user's explicit yes to THAT preview, and never reuse an \
earlier yes.

1. Scope: azure_get_vm for {vm_name}. Stop if it is a honeypot.
2. Scan: find a scan for it with tenable_list_scans, or tenable_create_scan (approval), \
then tenable_launch_scan (approval). Poll tenable_get_scan_status until completed.
3. Triage: vulnops_cross_check and vulnops_prioritize with the scan_id. Note the scan's \
history_id (tenable_get_scan_results lists them) as the "before" run, and write down the \
Defender CVEs as the Defender "before" list.
4. Plan: vulnops_plan_remediation. Show the plan and ask which steps to run.
5. Remediate: run the approved steps one by one (each write tool previews first).
6. Verify: relaunch the scan (approval), wait for completion, then \
vulnops_verify_remediation with the before history_id and the Defender before list.
7. Evidence and report: optionally sentinel_query_logs for the VM's update / run-command \
events and sentinel_add_incident_comment (approval); then vulnops_generate_report with the \
before history_id and the Defender before list.
"""


def _items(items: list[PriorityItem], limit: int) -> list[dict[str, Any]]:
    return [i.model_dump() for i in items[:limit]]


def register(ctx: ToolContext) -> None:
    settings = ctx.settings
    guard = ctx.guard

    async def inventory() -> list[Vm]:
        tokens = ctx.tokens()
        client = AzureComputeClient.from_tokens(tokens, transport=ctx.transport)
        try:
            return await lab_vms(
                client, settings.subscription_ids, list(settings.vulnops_allowed_resource_groups)
            )
        finally:
            await client.aclose()
            await tokens.close()

    def tenable() -> TenableClient:
        return TenableClient.from_headers(
            settings.tenable_base_url, auth.tenable_headers(settings), transport=ctx.transport
        )

    async def tenable_side(
        vm: Vm, scan_id: int, history_id: int | None
    ) -> tuple[list[Finding], dict[str, Any]]:
        client = tenable()
        try:
            return await tenable_for_vm(client, scan_id, vm, history_id)
        finally:
            await client.aclose()

    async def defender_side(vm: Vm, vms: list[Vm]) -> tuple[list[Finding], dict[str, Any]]:
        tokens = ctx.tokens()
        client = DefenderClient.from_tokens(
            tokens, settings.defender_base_url, transport=ctx.transport
        )
        try:
            return await defender_for_vm(client, vm, vms, guard)
        except VulnOpsError as exc:  # Tenable-only results are still useful
            return [], {"error": exc.to_dict()}
        finally:
            await client.aclose()
            await tokens.close()

    async def gather(
        vm_name: str, scan_id: int, history_id: int | None, refuse_honeypot: bool = False
    ) -> tuple[Vm, list[Finding], list[Finding], dict[str, Any]]:
        vms = await inventory()
        vm = find_vm(vms, vm_name)
        if refuse_honeypot:  # before reading anything about it
            guard.check_not_honeypot(vm.name, vm.tags)
        t, t_info = await tenable_side(vm, scan_id, history_id)
        d, d_info = await defender_side(vm, vms)
        sources = {"tenable": t_info, "defender": d_info}
        return vm, t, d, sources

    def exposed(vm: Vm) -> bool:
        return vm.has_public_ip

    @ctx.read_tool("vulnops_cross_check")
    async def vulnops_cross_check(
        vm_name: str, scan_id: int, history_id: int | None = None
    ) -> dict[str, Any]:
        """Compare Tenable (scan_id, latest run or history_id) and Defender for one lab VM
        by CVE: found by both, Tenable only, Defender only, and Tenable checks without a
        CVE. Shows each tool's blind spots. Read-only; no approval needed."""
        vm, t, d, sources = await gather(vm_name, scan_id, history_id)
        return {"vm": vm.name, "sources": sources, **cross_check(t, d)}

    @ctx.read_tool("vulnops_prioritize")
    async def vulnops_prioritize(
        vm_name: str, scan_id: int, history_id: int | None = None, limit: int = 50
    ) -> dict[str, Any]:
        """Merge Tenable and Defender findings for one lab VM, de-duplicate by CVE and rank
        them with a transparent score (severity, CVSS, exploit, internet exposure, found
        by both). Each item lists its reasons and a fix. Read-only; no approval needed."""
        vm, t, d, sources = await gather(vm_name, scan_id, history_id)
        items = prioritize(t, d, exposed(vm))
        return {
            "vm": vm.name,
            "internet_exposed": exposed(vm),
            "sources": sources,
            "summary": summary(items),
            "items": _items(items, limit),
        }

    @ctx.read_tool("vulnops_plan_remediation")
    async def vulnops_plan_remediation(
        vm_name: str, scan_id: int, history_id: int | None = None
    ) -> dict[str, Any]:
        """An ordered remediation plan for one lab VM from its prioritized findings and the
        missing OS updates: snapshot, allow-listed scripts for known issues, OS updates,
        manual items, restart if needed, rescan. Each step names the write tool and its
        arguments; nothing is executed (each step needs its own approval). Honeypots are
        refused. Read-only; no approval needed."""
        vm, t, d, sources = await gather(vm_name, scan_id, history_id, refuse_honeypot=True)
        items = prioritize(t, d, exposed(vm))
        tokens = ctx.tokens()
        arm = AzureComputeClient.from_tokens(tokens, transport=ctx.transport)
        try:
            assessment = await arm.get_update_assessment(vm)
            patches = assessment.patches
            sources["azure_updates"] = {
                "last_assessed": assessment.last_assessed,
                "missing": len(patches),
            }
        except VulnOpsError as exc:
            patches = []
            sources["azure_updates"] = {"error": exc.to_dict()}
        finally:
            await arm.aclose()
            await tokens.close()
        scripts, _ = load_catalog(remediation_dir(settings.vulnops_remediation_dir))
        plan = build_plan(vm, items, patches, scripts, scan_id)
        return {"sources": sources, "summary": summary(items), **plan}

    @ctx.read_tool("vulnops_verify_remediation")
    async def vulnops_verify_remediation(
        vm_name: str,
        before_scan_id: int,
        before_history_id: int | None = None,
        after_scan_id: int | None = None,
        after_history_id: int | None = None,
        defender_before_cves: list[str] | None = None,
    ) -> dict[str, Any]:
        """Compare a VM's findings before and after remediation: fixed, still open, new.
        Tenable: before = before_scan_id at before_history_id (an earlier run, from
        tenable_get_scan_results' history); after = after_scan_id (default the same scan)
        at after_history_id (default its latest run). Defender keeps no history, so pass
        the CVEs it showed before as defender_before_cves to compare with today.
        Read-only; no approval needed."""
        vms = await inventory()
        vm = find_vm(vms, vm_name)
        before, b_info = await tenable_side(vm, before_scan_id, before_history_id)
        after, a_info = await tenable_side(vm, after_scan_id or before_scan_id, after_history_id)
        out: dict[str, Any] = {
            "vm": vm.name,
            "before": b_info,
            "after": a_info,
            "tenable": diff_findings(before, after),
        }
        if defender_before_cves is not None:
            d, d_info = await defender_side(vm, vms)
            out["defender"] = {**diff_keys(defender_before_cves, d), "source": d_info}
        return out

    @ctx.read_tool("vulnops_generate_report")
    async def vulnops_generate_report(
        vm_name: str,
        scan_id: int,
        before_history_id: int | None = None,
        after_history_id: int | None = None,
        hours: int = 24,
        defender_before_cves: list[str] | None = None,
    ) -> dict[str, Any]:
        """Write a Markdown report for one lab VM to the reports folder: scope, prioritized
        findings, Tenable vs Defender, approved actions from the audit log (last `hours`),
        verification and residual risk. Tenable verification needs before_history_id (an
        earlier run; after = latest or after_history_id). Defender verification needs
        defender_before_cves (the CVEs Defender showed before the fix), since Defender keeps
        no history; without it the report can't say whether Defender CVEs were fixed.
        Returns the file path and the Markdown. Changes nothing in Azure, Tenable or
        Defender; no approval needed."""
        if not 1 <= hours <= 24 * 30:
            raise ValueError("hours must be between 1 and 720.")
        vms = await inventory()
        vm = find_vm(vms, vm_name)
        verification = None
        if before_history_id is not None:
            before, _ = await tenable_side(vm, scan_id, before_history_id)
            current, t_info = await tenable_side(vm, scan_id, after_history_id)
            verification = diff_findings(before, current)
        else:
            current, t_info = await tenable_side(vm, scan_id, after_history_id)
        d, _ = await defender_side(vm, vms)
        defender_verification = (
            diff_keys(defender_before_cves, d) if defender_before_cves is not None else None
        )
        items = prioritize(current, d, exposed(vm))
        now = datetime.now(UTC)
        actions = actions_from_audit(
            Path(settings.vulnops_audit_log), vm.name, {scan_id}, now - timedelta(hours=hours)
        )
        scope = {
            "VM": vm.name,
            "Resource group": vm.resource_group,
            "OS": vm.os_name or vm.os_type or "",
            "Internet-facing": "yes" if exposed(vm) else "no",
            "Tenable scan": f"{t_info.get('scan_name')} ({scan_id})",
        }
        markdown = build_markdown(
            vm.name,
            now,
            scope,
            [i.model_dump() for i in items],
            cross_check(current, d),
            actions,
            verification,
            defender_verification,
        )
        path = write_report(Path(settings.vulnops_report_dir), vm.name, now, markdown)
        return {"path": str(path), "actions": len(actions), "markdown": markdown}

    @ctx.server.prompt(
        name="vuln_cycle",
        description="Walk one scan, triage, remediate, verify and report cycle for a lab VM, "
        "stopping for approval at every change.",
    )
    def vuln_cycle(vm_name: str) -> str:
        return VULN_CYCLE_PROMPT.format(vm_name=vm_name)
