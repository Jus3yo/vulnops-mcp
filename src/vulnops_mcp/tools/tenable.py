"""Tenable tools (Phase 4). Reads are always available; creating and launching scans need
``VULNOPS_ALLOW_WRITES=true`` and the user's approval (preview + confirm_token).

Scan targets are limited to IPs of non-honeypot VMs in the allowed resource groups."""

import ipaddress
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from vulnops_mcp import auth
from vulnops_mcp.clients.azure_compute import AzureComputeClient, Vm
from vulnops_mcp.clients.tenable import EXPORT_SEVERITIES, TenableClient, validate_uuid
from vulnops_mcp.errors import STALE_PREVIEW_HINT, SafetyRefusalError
from vulnops_mcp.safety import PendingApproval
from vulnops_mcp.tools.registry import ToolContext
from vulnops_mcp.workflows.inventory import lab_vms
from vulnops_mcp.workflows.scan_results import (
    shape_export_vuln,
    sort_export_vulns,
    summarize_scan,
)
from vulnops_mcp.workflows.scan_targets import resolve_targets

MAX_EXPORT_CHUNKS = 5


def _page(items: list[dict[str, Any]], limit: int, offset: int) -> dict[str, Any]:
    page = items[offset : offset + limit]
    return {
        "total": len(items),
        "offset": offset,
        "returned": len(page),
        "more": offset + len(page) < len(items),
    } | {"items": page}


def register(ctx: ToolContext) -> None:
    settings = ctx.settings
    guard = ctx.guard

    @asynccontextmanager
    async def tenable() -> AsyncIterator[TenableClient]:
        client = TenableClient.from_headers(
            settings.tenable_base_url, auth.tenable_headers(settings), transport=ctx.transport
        )
        try:
            yield client
        finally:
            await client.aclose()

    async def inventory() -> list[Vm]:
        tokens = ctx.tokens()
        client = AzureComputeClient.from_tokens(tokens, transport=ctx.transport)
        try:
            return await lab_vms(
                client,
                settings.subscription_ids,
                list(settings.vulnops_allowed_resource_groups),
            )
        finally:
            await client.aclose()
            await tokens.close()

    # ---- reads --------------------------------------------------------------------

    @ctx.read_tool("tenable_list_scanners")
    async def tenable_list_scanners(limit: int = 50, offset: int = 0) -> dict[str, Any]:
        """Tenable scanners you can use (cloud scanners and internal scanners in the lab
        network), with id, name, type and status. Pass a scanner id to
        tenable_create_scan; cloud scanners can only reach public IPs.
        Read-only; no approval needed."""
        async with tenable() as client:
            scanners = await client.list_scanners()
        out = _page([s.model_dump() for s in scanners], limit, offset)
        out["scanners"] = out.pop("items")
        return out

    @ctx.read_tool("tenable_list_templates")
    async def tenable_list_templates(limit: int = 50, offset: int = 0) -> dict[str, Any]:
        """Tenable scan templates (for example 'basic' = Basic Network Scan, 'advanced')
        with uuid, name and title. Pass the name or uuid to tenable_create_scan.
        Read-only; no approval needed."""
        async with tenable() as client:
            templates = await client.list_templates()
        out = _page([t.model_dump() for t in templates], limit, offset)
        out["templates"] = out.pop("items")
        return out

    @ctx.read_tool("tenable_list_scans")
    async def tenable_list_scans(limit: int = 50, offset: int = 0) -> dict[str, Any]:
        """Existing Tenable scans, most recently changed first: id, name, status
        (completed, running, ...) and last change time (Unix seconds).
        Read-only; no approval needed."""
        async with tenable() as client:
            scans = await client.list_scans()
        scans.sort(key=lambda s: -(s.last_modified or 0))
        out = _page([s.model_dump() for s in scans], limit, offset)
        out["scans"] = out.pop("items")
        return out

    @ctx.read_tool("tenable_get_scan_status")
    async def tenable_get_scan_status(scan_id: int) -> dict[str, Any]:
        """Current status of a scan (pending, running, completed, canceled, aborted...).
        Poll this after tenable_launch_scan; scans take minutes to hours.
        Read-only; no approval needed."""
        async with tenable() as client:
            status = await client.scan_status(scan_id)
        return {"scan_id": scan_id, "status": status}

    @ctx.read_tool("tenable_get_scan_results")
    async def tenable_get_scan_results(
        scan_id: int, history_id: int | None = None, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        """Results of a scan: counts by severity, hosts (worst first, with host_id for
        tenable_get_host_findings) and findings by plugin, most severe first, paged.
        Latest run by default; `history` lists past runs, and history_id reads one of
        them (for before/after comparisons). Read-only; no approval needed."""
        async with tenable() as client:
            details = await client.scan_details(scan_id, history_id)
        return summarize_scan(details, limit, offset)

    @ctx.read_tool("tenable_get_host_findings")
    async def tenable_get_host_findings(
        scan_id: int, host_id: int, plugin_id: int | None = None, history_id: int | None = None
    ) -> dict[str, Any]:
        """Findings for one host in a scan (host_id from tenable_get_scan_results), most
        severe first. With plugin_id: the full finding instead, with description,
        solution, CVEs, CVSS and the plugin output. history_id reads an earlier run of
        the scan (default: latest). Read-only; no approval needed."""
        async with tenable() as client:
            if plugin_id is not None:
                return await client.plugin_output(scan_id, host_id, plugin_id, history_id)
            host = await client.host_details(scan_id, host_id, history_id)
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        host["vulnerabilities"].sort(key=lambda v: (rank.get(v["severity"], 5), -v["count"]))
        return host

    @ctx.read_tool("tenable_export_vulns")
    async def tenable_export_vulns(
        ip: str | None = None,
        severities: list[str] | None = None,
        export_uuid: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Open vulnerabilities across all scans from Tenable's export API, optionally for
        one IP address. Two steps: call without export_uuid to start an export (returns
        export_uuid), then call again with export_uuid until status is FINISHED to get
        the findings (most severe first, with CVEs, VPR, solution, first/last seen).
        severities: any of info, low, medium, high, critical (default critical, high,
        medium). Read-only; no approval needed."""
        async with tenable() as client:
            if export_uuid is None:
                wanted = [s.lower() for s in (severities or ["critical", "high", "medium"])]
                bad = [s for s in wanted if s not in EXPORT_SEVERITIES]
                if bad:
                    raise ValueError(
                        f"Invalid severities {bad}. Allowed: {', '.join(EXPORT_SEVERITIES)}"
                    )
                filters: dict[str, Any] = {"severity": wanted, "state": ["OPEN", "REOPENED"]}
                if ip:
                    filters["cidr_range"] = f"{ipaddress.ip_address(ip)}/32"
                new_uuid = await client.start_vuln_export(filters)
                return {
                    "export_uuid": new_uuid,
                    "status": "QUEUED",
                    "filters": filters,
                    "next": "Call tenable_export_vulns again with this export_uuid.",
                }
            validate_uuid(export_uuid, "export_uuid")
            status = await client.vuln_export_status(export_uuid)
            if status["status"] != "FINISHED":
                return {"export_uuid": export_uuid, **status}
            raw: list[dict[str, Any]] = []
            chunks = status["chunks_available"]
            for chunk in chunks[:MAX_EXPORT_CHUNKS]:
                raw.extend(await client.vuln_export_chunk(export_uuid, chunk))
        vulns = sort_export_vulns([shape_export_vuln(v) for v in raw])
        out = _page(vulns, limit, offset)
        out["vulnerabilities"] = out.pop("items")
        out.update({"export_uuid": export_uuid, "status": "FINISHED"})
        if len(chunks) > MAX_EXPORT_CHUNKS:
            out["note"] = f"Only the first {MAX_EXPORT_CHUNKS} of {len(chunks)} chunks were read."
        return out

    # ---- writes -------------------------------------------------------------------

    def check_still_allowed(items: list[str], allowed: list[str], what: str) -> None:
        """Refuse when ``items`` has anything ``allowed`` lacks (state changed)."""
        if set(items) - set(allowed):
            raise SafetyRefusalError(
                f"The {what} changed after the preview, so nothing was done. Call again "
                "without a token to preview the current state.",
                service="safety",
                hint=STALE_PREVIEW_HINT,
            )

    @ctx.write_tool("tenable_create_scan")
    async def tenable_create_scan(
        name: str,
        targets: list[str],
        template: str = "basic",
        scanner_id: int | None = None,
        use_public_ip: bool = False,
        confirm_token: str | None = None,
    ) -> dict[str, Any]:
        """Create (but do not launch) a Tenable scan of your lab VMs. targets are VM names
        or their IPs; a VM name becomes its private IP, or its public IP with
        use_public_ip=true (needed for Tenable cloud scanners). Only VMs in the allowed
        resource groups can be targets; honeypots, ranges and other hosts are refused.
        template: name (default 'basic') or uuid from tenable_list_templates. scanner_id
        from tenable_list_scanners (default: Tenable's default scanner). The scan is
        created without a schedule; launch it with tenable_launch_scan.
        NEEDS APPROVAL: the first call only returns a preview with the resolved targets
        and a confirm_token. Call again with the same arguments plus confirm_token only
        if the user explicitly approves."""
        clean_name = name.strip()
        if not clean_name or len(clean_name) > 100:
            raise ValueError("name must be 1-100 characters.")
        resolved = resolve_targets(targets, await inventory(), guard, use_public_ip)
        async with tenable() as client:
            templates = await client.list_templates()
            chosen = next((t for t in templates if template in (t.uuid, t.name, t.title)), None)
            if chosen is None:
                raise ValueError(
                    f"Unknown template {template!r}. See tenable_list_templates "
                    f"(names: {', '.join(sorted(t.name or '' for t in templates))})."
                )
            preview = {
                "action": "Create a Tenable scan (not launched, no schedule)",
                "scan_name": clean_name,
                "template": chosen.model_dump(include={"uuid", "name", "title"}),
                "scanner_id": scanner_id,
                "targets": [t.model_dump() for t in resolved],
            }
            args = {
                "name": name,
                "targets": targets,
                "template": template,
                "scanner_id": scanner_id,
                "use_public_ip": use_public_ip,
                "confirm_token": confirm_token,
            }
            gate = guard.require_write("tenable_create_scan", args, preview)
            if isinstance(gate, PendingApproval):
                return gate.model_dump()
            approved = gate.preview
            addresses = [t["address"] for t in approved["targets"]]
            check_still_allowed(addresses, [t.address for t in resolved], "lab VM addresses")
            result = await client.create_scan(
                approved["scan_name"],
                approved["template"]["uuid"],
                addresses,
                approved["scanner_id"],
            )
        return {
            "status": "created",
            "executed": approved,
            **result,
            "next": "Launch it with tenable_launch_scan (needs approval).",
        }

    @ctx.write_tool("tenable_launch_scan")
    async def tenable_launch_scan(scan_id: int, confirm_token: str | None = None) -> dict[str, Any]:
        """Launch an existing Tenable scan. Its targets are checked first: every target
        must be an IP of a non-honeypot VM in the allowed resource groups, otherwise the
        launch is refused (create a scan with tenable_create_scan instead). Returns at
        once; poll tenable_get_scan_status, then read tenable_get_scan_results.
        NEEDS APPROVAL: the first call only returns a preview (scan name and targets)
        and a confirm_token. Call again with the same arguments plus confirm_token only
        if the user explicitly approves."""
        vms = await inventory()
        async with tenable() as client:
            details = await client.scan_details(scan_id)
            targets = list(
                dict.fromkeys(await client.configured_targets(scan_id) + details.targets)
            )
            if not targets:
                raise SafetyRefusalError(
                    f"Could not read the targets of scan {scan_id}, so it was not launched "
                    "(they can't be checked against your lab VMs).",
                    service="safety",
                )
            resolved = resolve_targets(targets, vms, guard)
            preview = {
                "action": "Launch a Tenable scan",
                "scan_id": scan_id,
                "scan_name": details.name,
                "current_status": details.status,
                "targets": [t.model_dump() for t in resolved],
            }
            args = {"scan_id": scan_id, "confirm_token": confirm_token}
            gate = guard.require_write("tenable_launch_scan", args, preview)
            if isinstance(gate, PendingApproval):
                return gate.model_dump()
            approved = gate.preview
            check_still_allowed(
                [t.address for t in resolved],
                [t["address"] for t in approved["targets"]],
                "scan targets",
            )
            result = await client.launch_scan(scan_id)
        return {
            "status": "launched",
            "executed": approved,
            **result,
            "next": "Poll tenable_get_scan_status; scans take minutes to hours.",
        }
