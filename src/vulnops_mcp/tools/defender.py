"""Defender for Endpoint tools (Phase 5). Machine tools only see machines that are lab VMs
in the allowed resource groups. AV scan, isolate and unisolate need
``VULNOPS_ALLOW_WRITES=true`` and the user's approval (preview + confirm_token)."""

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from vulnops_mcp.clients.azure_compute import AzureComputeClient
from vulnops_mcp.clients.defender import ISOLATION_TYPES, SCAN_TYPES, DefenderClient
from vulnops_mcp.errors import STALE_PREVIEW_HINT, SafetyRefusalError
from vulnops_mcp.safety import PendingApproval
from vulnops_mcp.tools.registry import ToolContext
from vulnops_mcp.workflows.defender_scope import LabMachine, find_lab_machine, scope_machines
from vulnops_mcp.workflows.inventory import lab_vms

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
MAX_HUNTING_ROWS = 1000
MAX_QUERY_CHARS = 10_000


def _page(items: list[dict[str, Any]], key: str, limit: int, offset: int) -> dict[str, Any]:
    page = items[offset : offset + limit]
    return {
        "total": len(items),
        "offset": offset,
        "returned": len(page),
        "more": offset + len(page) < len(items),
        key: page,
    }


def _shape(lm: LabMachine) -> dict[str, Any]:
    return {**lm.machine.model_dump(), "azure_vm": lm.vm.name, "honeypot": lm.honeypot}


def _vuln_key(v: dict[str, Any]) -> tuple[int, int, float]:
    exploit = bool(v.get("public_exploit") or v.get("exploit_verified") or v.get("exploit_in_kit"))
    return (
        SEVERITY_RANK.get(str(v.get("severity") or "").lower(), 4),
        0 if exploit else 1,
        -float(v.get("cvss_v3") or 0),
    )


def register(ctx: ToolContext) -> None:
    settings = ctx.settings
    guard = ctx.guard

    @asynccontextmanager
    async def defender() -> AsyncIterator[DefenderClient]:
        tokens = ctx.tokens()
        client = DefenderClient.from_tokens(
            tokens, settings.defender_base_url, transport=ctx.transport
        )
        try:
            yield client
        finally:
            await client.aclose()
            await tokens.close()

    async def lab_machines(client: DefenderClient) -> tuple[list[LabMachine], int]:
        tokens = ctx.tokens()
        arm = AzureComputeClient.from_tokens(tokens, transport=ctx.transport)
        try:
            vms = await lab_vms(
                arm, settings.subscription_ids, list(settings.vulnops_allowed_resource_groups)
            )
        finally:
            await arm.aclose()
            await tokens.close()
        return scope_machines(await client.list_machines(), vms, guard)

    async def one_machine(client: DefenderClient, machine: str) -> LabMachine:
        lab, _ = await lab_machines(client)
        return find_lab_machine(machine, lab)

    # ---- reads --------------------------------------------------------------------

    @ctx.read_tool("defender_list_machines")
    async def defender_list_machines(limit: int = 50, offset: int = 0) -> dict[str, Any]:
        """Defender for Endpoint machines that are your lab VMs (VMs in the allowed
        resource groups): Defender machine id, computer name, OS, health, risk score,
        exposure level, last seen, IPs, matching Azure VM and honeypot flag. Machines of
        other tenants' users are not shown (out_of_scope counts them).
        Read-only; no approval needed."""
        async with defender() as client:
            lab, hidden = await lab_machines(client)
        out = _page([_shape(lm) for lm in lab], "machines", limit, offset)
        out["out_of_scope"] = hidden
        return out

    @ctx.read_tool("defender_get_machine")
    async def defender_get_machine(machine: str) -> dict[str, Any]:
        """One lab machine in Defender, by Defender machine id, computer name or Azure VM
        name. Read-only; no approval needed."""
        async with defender() as client:
            lm = await one_machine(client, machine)
            fresh = await client.get_machine(lm.machine.id)
        return _shape(LabMachine(machine=fresh, vm=lm.vm, honeypot=lm.honeypot))

    @ctx.read_tool("defender_get_machine_vulnerabilities")
    async def defender_get_machine_vulnerabilities(
        machine: str, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        """Vulnerabilities (CVEs) Defender Vulnerability Management found on a lab
        machine: severity, CVSS v3, whether a public / verified exploit exists. Sorted
        most urgent first (severity, then exploitable, then CVSS). Paged.
        Read-only; no approval needed."""
        async with defender() as client:
            lm = await one_machine(client, machine)
            vulns = await client.machine_vulnerabilities(lm.machine.id)
        vulns.sort(key=_vuln_key)
        counts: dict[str, int] = {}
        for v in vulns:
            sev = str(v.get("severity") or "Unknown")
            counts[sev] = counts.get(sev, 0) + 1
        out = _page(vulns, "vulnerabilities", limit, offset)
        out.update({"machine": lm.machine.computer_dns_name, "counts_by_severity": counts})
        return out

    @ctx.read_tool("defender_get_software_inventory")
    async def defender_get_software_inventory(
        machine: str, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        """Software Defender sees on a lab machine (name, vendor, number of known
        weaknesses, public exploit, active alert), most weaknesses first. Use it to find
        which installed package a CVE belongs to. Paged. Read-only; no approval needed."""
        async with defender() as client:
            lm = await one_machine(client, machine)
            software = await client.machine_software(lm.machine.id)
        software.sort(key=lambda s: (-int(s.get("weaknesses") or 0), str(s.get("name"))))
        out = _page(software, "software", limit, offset)
        out["machine"] = lm.machine.computer_dns_name
        return out

    @ctx.read_tool("defender_get_recommendations")
    async def defender_get_recommendations(
        machine: str, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        """Defender security recommendations for a lab machine (update a product, change
        a configuration), highest severity score first, with remediation type and
        recommended version. Paged. Read-only; no approval needed."""
        async with defender() as client:
            lm = await one_machine(client, machine)
            recs = await client.machine_recommendations(lm.machine.id)
        recs.sort(key=lambda r: -float(r.get("severity_score") or 0))
        out = _page(recs, "recommendations", limit, offset)
        out["machine"] = lm.machine.computer_dns_name
        return out

    @ctx.read_tool("defender_advanced_hunting")
    async def defender_advanced_hunting(query: str, row_limit: int = 100) -> dict[str, Any]:
        """Run a KQL query in Defender Advanced Hunting (tables such as DeviceInfo,
        DeviceTvmSoftwareVulnerabilities, DeviceProcessEvents). KQL only reads data.
        Note: hunting covers the whole tenant, not just your lab VMs, so filter on your
        DeviceName. At most row_limit rows (default 100, max 1000) are returned; add
        '| take N' or summarize to keep results small. Read-only; no approval needed."""
        text = query.strip()
        if not text or len(text) > MAX_QUERY_CHARS:
            raise ValueError(f"query must be 1-{MAX_QUERY_CHARS} characters.")
        if not 1 <= row_limit <= MAX_HUNTING_ROWS:
            raise ValueError(f"row_limit must be between 1 and {MAX_HUNTING_ROWS}.")
        async with defender() as client:
            result = await client.advanced_hunting(text)
        rows = result["rows"]
        return {
            "columns": result["columns"],
            "total_rows": len(rows),
            "returned": min(len(rows), row_limit),
            "truncated": len(rows) > row_limit,
            "rows": rows[:row_limit],
        }

    @ctx.read_tool("defender_get_machine_action")
    async def defender_get_machine_action(action_id: str) -> dict[str, Any]:
        """Status of a Defender machine action (AV scan, isolate, unisolate) using the
        action_id a write tool returned: Pending, InProgress, Succeeded, Failed,
        TimeOut or Cancelled. Read-only; no approval needed."""
        async with defender() as client:
            return await client.get_machine_action(action_id)

    # ---- writes -------------------------------------------------------------------

    async def machine_write(
        tool: str,
        args: dict[str, Any],
        make_preview: Callable[[LabMachine], dict[str, Any]],
        execute: Callable[[DefenderClient, dict[str, Any]], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        async with defender() as client:
            lm = await one_machine(client, args["machine"])
            guard.check_not_honeypot(lm.vm.name, lm.vm.tags)
            guard.check_not_honeypot(lm.machine.computer_dns_name or lm.vm.name)
            preview = {
                "machine": {
                    "machine_id": lm.machine.id,
                    "computer_name": lm.machine.computer_dns_name,
                    "azure_vm": lm.vm.name,
                    "os": lm.machine.os_platform,
                    "health": lm.machine.health_status,
                },
                **make_preview(lm),
            }
            gate = guard.require_write(tool, args, preview)
            if isinstance(gate, PendingApproval):
                return gate.model_dump()
            approved = gate.preview
            if approved["machine"]["machine_id"] != lm.machine.id:
                raise SafetyRefusalError(
                    "The machine this name points to changed after the preview, so nothing "
                    "was done. Call again without a token for a fresh preview.",
                    service="safety",
                    hint=STALE_PREVIEW_HINT,
                )
            result = await execute(client, approved)
        return {
            "status": "requested",
            "executed": approved,
            **result,
            "next": "Check progress with defender_get_machine_action(action_id).",
        }

    def comment_for(action: str, comment: str | None) -> str:
        text = (comment or f"vulnops-mcp: {action}, approved by the operator").strip()
        if len(text) > 500:
            raise ValueError("comment must be at most 500 characters.")
        return text

    @ctx.write_tool("defender_run_av_scan")
    async def defender_run_av_scan(
        machine: str,
        scan_type: str = "Quick",
        comment: str | None = None,
        confirm_token: str | None = None,
    ) -> dict[str, Any]:
        """Start a Microsoft Defender Antivirus scan on a lab machine: Quick (default,
        minutes) or Full (can take hours and slow the VM). Returns an action_id for
        defender_get_machine_action. Honeypots are refused.
        NEEDS APPROVAL: the first call only returns a preview and a confirm_token. Call
        again with the same arguments plus confirm_token only if the user explicitly
        approves."""
        kind = next((t for t in SCAN_TYPES if t.lower() == scan_type.strip().lower()), None)
        if kind is None:
            raise ValueError(f"scan_type must be one of {', '.join(SCAN_TYPES)}.")
        text = comment_for(f"{kind} antivirus scan", comment)
        return await machine_write(
            "defender_run_av_scan",
            {
                "machine": machine,
                "scan_type": scan_type,
                "comment": comment,
                "confirm_token": confirm_token,
            },
            lambda lm: {
                "action": f"Run a {kind} antivirus scan",
                "scan_type": kind,
                "comment": text,
            },
            lambda client, p: client.run_av_scan(
                p["machine"]["machine_id"], p["scan_type"], p["comment"]
            ),
        )

    @ctx.write_tool("defender_isolate_machine")
    async def defender_isolate_machine(
        machine: str,
        isolation_type: str = "Full",
        comment: str | None = None,
        confirm_token: str | None = None,
    ) -> dict[str, Any]:
        """Isolate a lab machine from the network with Defender (containment). Full cuts
        all network traffic except to Defender, including RDP / SSH; Selective (Windows
        10/11 clients) keeps Outlook and Teams. Undo with defender_unisolate_machine.
        Honeypots are refused.
        NEEDS APPROVAL: the first call only returns a preview and a confirm_token. Call
        again with the same arguments plus confirm_token only if the user explicitly
        approves."""
        kind = next(
            (t for t in ISOLATION_TYPES if t.lower() == isolation_type.strip().lower()), None
        )
        if kind is None:
            raise ValueError(f"isolation_type must be one of {', '.join(ISOLATION_TYPES)}.")
        text = comment_for(f"{kind} isolation", comment)
        return await machine_write(
            "defender_isolate_machine",
            {
                "machine": machine,
                "isolation_type": isolation_type,
                "comment": comment,
                "confirm_token": confirm_token,
            },
            lambda lm: {
                "action": f"{kind} network isolation",
                "isolation_type": kind,
                "comment": text,
                "warning": (
                    "The VM loses network access (including your RDP / SSH sessions) until "
                    "it is released with defender_unisolate_machine."
                ),
            },
            lambda client, p: client.isolate(
                p["machine"]["machine_id"], p["isolation_type"], p["comment"]
            ),
        )

    @ctx.write_tool("defender_unisolate_machine")
    async def defender_unisolate_machine(
        machine: str, comment: str | None = None, confirm_token: str | None = None
    ) -> dict[str, Any]:
        """Release a lab machine from Defender network isolation, restoring its network
        access. Honeypots are refused.
        NEEDS APPROVAL: the first call only returns a preview and a confirm_token. Call
        again with the same arguments plus confirm_token only if the user explicitly
        approves."""
        text = comment_for("release from isolation", comment)
        return await machine_write(
            "defender_unisolate_machine",
            {"machine": machine, "comment": comment, "confirm_token": confirm_token},
            lambda lm: {"action": "Release from network isolation", "comment": text},
            lambda client, p: client.unisolate(p["machine"]["machine_id"], p["comment"]),
        )
