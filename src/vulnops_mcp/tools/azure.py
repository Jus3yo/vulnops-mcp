"""Azure VM tools (Phase 3).

Read tools are always registered. Write tools are registered only when
``VULNOPS_ALLOW_WRITES=true`` and each one goes through the approval gate: the first call
returns a preview and a ``confirm_token``; the second call (same arguments plus the token)
executes exactly the previewed plan.
"""

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

from vulnops_mcp.clients.azure_compute import AzureComputeClient, Vm
from vulnops_mcp.errors import STALE_PREVIEW_HINT, NotFoundError, SafetyRefusalError, VulnOpsError
from vulnops_mcp.remediation import get_script, load_catalog, remediation_dir
from vulnops_mcp.safety import PendingApproval
from vulnops_mcp.tools.registry import ToolContext

# Patches are listed most urgent first.
CLASSIFICATION_ORDER = ["Critical", "Security", "UpdateRollup", "FeaturePack", "ServicePack"]


# installPatches classifications Azure accepts, per OS (canonical spelling).
WINDOWS_CLASSIFICATIONS = [
    "Critical",
    "Security",
    "UpdateRollUp",
    "FeaturePack",
    "ServicePack",
    "Definition",
    "Tools",
    "Updates",
]
LINUX_CLASSIFICATIONS = ["Critical", "Security", "Other"]
DEFAULT_CLASSIFICATIONS = ["Critical", "Security"]
REBOOT_SETTINGS = ["IfRequired", "Never", "Always"]


def _canonical(values: list[str], allowed: list[str], what: str) -> list[str]:
    lookup = {a.lower(): a for a in allowed}
    out: list[str] = []
    for v in values:
        canon = lookup.get(v.strip().lower())
        if canon is None:
            raise ValueError(f"Invalid {what} {v!r}. Allowed: {', '.join(allowed)}")
        if canon not in out:
            out.append(canon)
    return out


def _kb_numbers(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        digits = v.strip().upper().removeprefix("KB")
        if not digits.isdigit() or len(digits) > 10:
            raise ValueError(f"Invalid KB number {v!r}. Use digits, e.g. 5034441 or KB5034441.")
        out.append(digits)
    return out


def build_install_settings(
    os_type: str | None,
    classifications: list[str] | None,
    kb_numbers: list[str] | None,
    reboot_setting: str,
    max_duration_hours: int,
) -> dict[str, Any]:
    """The installPatches request body, validated for the VM's OS."""
    if not 1 <= max_duration_hours <= 4:
        raise ValueError("max_duration_hours must be between 1 and 4.")
    reboot = _canonical([reboot_setting], REBOOT_SETTINGS, "reboot_setting")[0]
    body: dict[str, Any] = {
        "maximumDuration": f"PT{max_duration_hours}H",
        "rebootSetting": reboot,
    }
    wanted = classifications or DEFAULT_CLASSIFICATIONS
    os_lower = (os_type or "").lower()
    if os_lower == "windows":
        params: dict[str, Any] = {
            "classificationsToInclude": _canonical(
                wanted, WINDOWS_CLASSIFICATIONS, "Windows classification"
            )
        }
        if kb_numbers:
            params["kbNumbersToInclude"] = _kb_numbers(kb_numbers)
        body["windowsParameters"] = params
    elif os_lower == "linux":
        if kb_numbers:
            raise ValueError("kb_numbers only apply to Windows VMs.")
        body["linuxParameters"] = {
            "classificationsToInclude": _canonical(
                wanted, LINUX_CLASSIFICATIONS, "Linux classification"
            )
        }
    else:
        raise ValueError(f"Unknown OS type {os_type!r}; cannot build a patch plan.")
    return body


def snapshot_name_for(vm_name: str, now: datetime) -> str:
    """Snapshot name: <vm>-osdisk-<UTC timestamp>, within Azure's 80 character limit."""
    return f"{vm_name[:57]}-osdisk-{now.strftime('%Y%m%d-%H%M%S')}"


def _target(vm: Vm) -> dict[str, Any]:
    """The VM fields a write acts on. Stored in the preview the user approves."""
    return {
        "vm_id": vm.id,
        "vm_name": vm.name,
        "resource_group": vm.resource_group,
        "subscription_id": vm.subscription_id,
        "location": vm.location,
        "os_type": vm.os_type,
        "power_state": vm.power_state,
    }


def _vm_from_preview(preview: dict[str, Any]) -> Vm:
    t = preview["target"]
    return Vm(
        id=t["vm_id"],
        name=t["vm_name"],
        subscription_id=t["subscription_id"],
        resource_group=t["resource_group"],
        location=t.get("location"),
        os_type=t.get("os_type"),
        os_disk_id=preview.get("source_disk_id"),
    )


def _patch_rank(classifications: list[str]) -> int:
    ranks = [CLASSIFICATION_ORDER.index(c) for c in classifications if c in CLASSIFICATION_ORDER]
    return min(ranks, default=len(CLASSIFICATION_ORDER))


def register(ctx: ToolContext) -> None:
    settings = ctx.settings
    guard = ctx.guard

    @asynccontextmanager
    async def compute() -> AsyncIterator[AzureComputeClient]:
        tokens = ctx.tokens()
        client = AzureComputeClient.from_tokens(tokens, transport=ctx.transport)
        try:
            yield client
        finally:
            await client.aclose()
            await tokens.close()

    def subscriptions(subscription_id: str | None) -> list[str]:
        configured = settings.subscription_ids
        if not configured:
            raise SafetyRefusalError(
                "No subscriptions configured. Set AZURE_SUBSCRIPTION_IDS in .env.",
                service="config",
            )
        if subscription_id is None:
            return configured
        if subscription_id not in configured:
            raise SafetyRefusalError(
                f"Subscription {subscription_id} is not in AZURE_SUBSCRIPTION_IDS.",
                service="safety",
                hint="Leave subscription_id out to search every configured subscription.",
            )
        return [subscription_id]

    def shape(vm: Vm) -> dict[str, Any]:
        return {**vm.model_dump(), "honeypot": guard.is_honeypot(vm.name, vm.tags)}

    async def find_vm(
        client: AzureComputeClient, vm_name: str, resource_group: str, subscription_id: str | None
    ) -> Vm:
        guard.check_resource_group(resource_group)
        for sub in subscriptions(subscription_id):
            try:
                return await client.get_vm(sub, resource_group, vm_name)
            except NotFoundError:
                continue
        raise NotFoundError(
            f"VM '{vm_name}' not found in resource group '{resource_group}' in the "
            "configured subscriptions.",
            service="arm",
        )

    @ctx.read_tool("azure_list_vms")
    async def azure_list_vms(
        resource_group: str | None = None,
        include_status: bool = True,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List the Azure VMs you are allowed to work on: every VM in the allowed resource
        groups across the configured subscriptions (or in one resource_group).
        Each VM has name, resource group, subscription, OS, size, power state, private IPs,
        tags and honeypot (true = never scan or change it).
        Set include_status=false for a faster list without power state and IPs.
        Read-only; no approval needed. Results are paged with limit/offset."""
        groups = (
            [resource_group] if resource_group else list(settings.vulnops_allowed_resource_groups)
        )
        if not groups:
            guard.check_resource_group("")  # raises the "no RGs allowed" refusal
        for rg in groups:
            guard.check_resource_group(rg)
        vms: list[Vm] = []
        errors: list[dict[str, Any]] = []
        async with compute() as client:
            for sub in subscriptions(None):
                for rg in groups:
                    try:
                        vms.extend(await client.list_vms(sub, rg, with_status=include_status))
                    except VulnOpsError as exc:
                        errors.append(
                            {"subscription_id": sub, "resource_group": rg, **exc.to_dict()}
                        )
        vms.sort(key=lambda v: (v.resource_group.lower(), v.name.lower()))
        page = vms[offset : offset + limit]
        return {
            "total": len(vms),
            "offset": offset,
            "returned": len(page),
            "more": offset + len(page) < len(vms),
            "honeypots": sorted(v.name for v in vms if guard.is_honeypot(v.name, v.tags)),
            "vms": [shape(v) for v in page],
            "errors": errors,
        }

    @ctx.read_tool("azure_get_vm")
    async def azure_get_vm(
        vm_name: str, resource_group: str, subscription_id: str | None = None
    ) -> dict[str, Any]:
        """Details for one VM: OS name and version, image, size, power state, private IPs,
        whether it has a public IP, tags, installed VM extensions and the honeypot flag.
        subscription_id is optional; all configured subscriptions are searched.
        Read-only; no approval needed."""
        async with compute() as client:
            vm = await find_vm(client, vm_name, resource_group, subscription_id)
        return shape(vm)

    @ctx.read_tool("azure_get_update_assessment")
    async def azure_get_update_assessment(
        vm_name: str, resource_group: str, subscription_id: str | None = None, limit: int = 50
    ) -> dict[str, Any]:
        """Missing OS patches for a VM from its latest Azure Update Manager assessment:
        when it was assessed, whether a reboot is pending, counts per classification and
        the patch list (most urgent first: Critical, Security, ...) with KB IDs.
        This reads the stored result; it does not start a new assessment.
        Read-only; no approval needed."""
        async with compute() as client:
            vm = await find_vm(client, vm_name, resource_group, subscription_id)
            assessment = await client.get_update_assessment(vm)
        patches = sorted(assessment.patches, key=lambda p: _patch_rank(p.classifications))
        result = assessment.model_dump(exclude={"patches"})
        result.update(
            {
                "vm_name": vm.name,
                "honeypot": guard.is_honeypot(vm.name, vm.tags),
                "total_patches": len(patches),
                "patches": [p.model_dump() for p in patches[:limit]],
            }
        )
        if assessment.status is None:
            result["note"] = (
                "No stored assessment for this VM. Azure Update Manager has not assessed it "
                "yet; run azure_run_update_assessment (needs approval) or assess it in the "
                "portal."
            )
        return result

    @ctx.read_tool("azure_get_operation_status")
    async def azure_get_operation_status(operation_url: str) -> dict[str, Any]:
        """Check a long-running Azure operation (patch install, snapshot, restart) using the
        operation_url a write tool returned. Status is InProgress, Succeeded, Failed or
        Canceled. Only https://management.azure.com URLs are accepted.
        Read-only; no approval needed."""
        async with compute() as client:
            return await client.get_operation_status(operation_url)

    # ---- writes -------------------------------------------------------------------
    # Pattern for every write: find the VM (RG allow-list), refuse honeypots, build the
    # preview, pass the approval gate, then execute what the approved preview says.
    # The VM is looked up again on the confirmed call so a VM that became a honeypot (tag
    # added) in the meantime is still refused.

    async def approved_target(
        client: AzureComputeClient,
        tool: str,
        args: dict[str, Any],
        make_preview: Callable[[Vm], dict[str, Any]],
    ) -> PendingApproval | dict[str, Any]:
        vm = await find_vm(client, args["vm_name"], args["resource_group"], args["subscription_id"])
        guard.check_not_honeypot(vm.name, vm.tags)
        gate = guard.require_write(tool, args, make_preview(vm))
        if isinstance(gate, PendingApproval):
            return gate
        return gate.preview

    @ctx.write_tool("azure_run_update_assessment")
    async def azure_run_update_assessment(
        vm_name: str,
        resource_group: str,
        subscription_id: str | None = None,
        confirm_token: str | None = None,
    ) -> dict[str, Any]:
        """Start a fresh Azure Update Manager patch assessment on a VM (the VM checks
        which updates it is missing; nothing is installed). Takes a few minutes; poll with
        azure_get_operation_status, then read the result with azure_get_update_assessment.
        NEEDS APPROVAL: the first call only returns a preview and a confirm_token. Show the
        preview to the user and call again with the same arguments plus confirm_token only
        if they explicitly approve. Honeypot VMs are refused."""
        tool = "azure_run_update_assessment"
        args = {
            "vm_name": vm_name,
            "resource_group": resource_group,
            "subscription_id": subscription_id,
            "confirm_token": confirm_token,
        }
        async with compute() as client:
            gate = await approved_target(
                client,
                tool,
                args,
                lambda vm: {
                    "action": "Start a patch assessment (read-only scan on the VM, no installs)",
                    "target": _target(vm),
                },
            )
            if isinstance(gate, PendingApproval):
                return gate.model_dump()
            result = await client.assess_patches(_vm_from_preview(gate))
        return {"status": "started", "executed": gate, **result}

    @ctx.write_tool("azure_snapshot_os_disk")
    async def azure_snapshot_os_disk(
        vm_name: str,
        resource_group: str,
        subscription_id: str | None = None,
        confirm_token: str | None = None,
    ) -> dict[str, Any]:
        """Take an incremental snapshot of a VM's OS disk (a restore point) in the VM's
        resource group, tagged created-by=vulnops-mcp. Do this before installing updates.
        Returns the snapshot name and an operation_url for azure_get_operation_status.
        NEEDS APPROVAL: the first call only returns a preview (including the snapshot name)
        and a confirm_token. Call again with the same arguments plus confirm_token only if
        the user explicitly approves. Honeypot VMs are refused."""
        tool = "azure_snapshot_os_disk"
        args = {
            "vm_name": vm_name,
            "resource_group": resource_group,
            "subscription_id": subscription_id,
            "confirm_token": confirm_token,
        }

        def preview(vm: Vm) -> dict[str, Any]:
            if not vm.os_disk_id:
                raise ValueError(f"VM '{vm.name}' has no managed OS disk to snapshot.")
            return {
                "action": "Create an incremental snapshot of the OS disk",
                "target": _target(vm),
                "source_disk_id": vm.os_disk_id,
                "snapshot_name": snapshot_name_for(vm.name, datetime.now(UTC)),
                "tags": {"created-by": "vulnops-mcp", "source-vm": vm.name},
            }

        async with compute() as client:
            gate = await approved_target(client, tool, args, preview)
            if isinstance(gate, PendingApproval):
                return gate.model_dump()
            result = await client.create_snapshot(
                _vm_from_preview(gate), gate["snapshot_name"], dict(gate["tags"])
            )
        return {
            "status": "started",
            "snapshot_name": gate["snapshot_name"],
            "executed": gate,
            **result,
        }

    @ctx.write_tool("azure_install_updates")
    async def azure_install_updates(
        vm_name: str,
        resource_group: str,
        subscription_id: str | None = None,
        classifications: list[str] | None = None,
        kb_numbers: list[str] | None = None,
        reboot_setting: str = "IfRequired",
        max_duration_hours: int = 2,
        confirm_token: str | None = None,
    ) -> dict[str, Any]:
        """Install OS updates on a VM with Azure Update Manager.
        classifications: Windows = Critical, Security, UpdateRollUp, FeaturePack,
        ServicePack, Definition, Tools, Updates; Linux = Critical, Security, Other.
        Default Critical + Security. kb_numbers (Windows only) limits the install to those
        KBs. reboot_setting: IfRequired (default), Never or Always. max_duration_hours: 1-4.
        Take a snapshot first (azure_snapshot_os_disk). Returns an operation_url; poll it
        with azure_get_operation_status (the result lists installed / failed counts).
        NEEDS APPROVAL: the first call only returns a preview of exactly what will be
        installed and a confirm_token. Call again with the same arguments plus
        confirm_token only if the user explicitly approves. Honeypot VMs are refused."""
        tool = "azure_install_updates"
        args = {
            "vm_name": vm_name,
            "resource_group": resource_group,
            "subscription_id": subscription_id,
            "classifications": classifications,
            "kb_numbers": kb_numbers,
            "reboot_setting": reboot_setting,
            "max_duration_hours": max_duration_hours,
            "confirm_token": confirm_token,
        }

        def preview(vm: Vm) -> dict[str, Any]:
            settings_body = build_install_settings(
                vm.os_type, classifications, kb_numbers, reboot_setting, max_duration_hours
            )
            out: dict[str, Any] = {
                "action": "Install OS updates",
                "target": _target(vm),
                "install_settings": settings_body,
            }
            if settings_body["rebootSetting"] != "Never":
                out["warning"] = "The VM may restart during or after the install."
            return out

        async with compute() as client:
            gate = await approved_target(client, tool, args, preview)
            if isinstance(gate, PendingApproval):
                return gate.model_dump()
            result = await client.install_patches(
                _vm_from_preview(gate), dict(gate["install_settings"])
            )
        return {"status": "started", "executed": gate, **result}

    # ---- VM power actions (task 3.5) -------------------------------------------------

    def power_tool(name: str, action: str, summary: str, effect: str) -> None:
        async def tool_fn(
            vm_name: str,
            resource_group: str,
            subscription_id: str | None = None,
            confirm_token: str | None = None,
        ) -> dict[str, Any]:
            args = {
                "vm_name": vm_name,
                "resource_group": resource_group,
                "subscription_id": subscription_id,
                "confirm_token": confirm_token,
            }
            async with compute() as client:
                gate = await approved_target(
                    client,
                    name,
                    args,
                    lambda vm: {
                        "action": summary,
                        "effect": effect,
                        "target": _target(vm),
                    },
                )
                if isinstance(gate, PendingApproval):
                    return gate.model_dump()
                result = await client.power_action(_vm_from_preview(gate), action)
            return {"status": "started", "executed": gate, **result}

        tool_fn.__name__ = name
        tool_fn.__doc__ = (
            f"{summary}. {effect} The preview shows the VM's current power state. "
            "Returns an operation_url; poll it with azure_get_operation_status.\n"
            "NEEDS APPROVAL: the first call only returns a preview and a confirm_token. Call "
            "again with the same arguments plus confirm_token only if the user explicitly "
            "approves. Honeypot VMs are refused."
        )
        ctx.write_tool(name)(tool_fn)

    power_tool(
        "azure_start_vm",
        "start",
        "Start (power on) a VM",
        "Compute billing resumes while it runs.",
    )
    power_tool(
        "azure_stop_vm",
        "powerOff",
        "Stop (power off) a VM without releasing its hardware",
        "The VM shuts down but is still billed for compute; use azure_deallocate_vm to "
        "stop billing.",
    )
    power_tool(
        "azure_restart_vm",
        "restart",
        "Restart a VM",
        "The VM is briefly unavailable; unsaved work on it is lost.",
    )
    power_tool(
        "azure_deallocate_vm",
        "deallocate",
        "Deallocate a VM (shut down and release its hardware)",
        "Compute billing stops. A dynamic public IP may change when it starts again.",
    )

    # ---- remediation scripts (task 3.6) ------------------------------------------

    @ctx.read_tool("azure_list_remediation_scripts")
    async def azure_list_remediation_scripts() -> dict[str, Any]:
        """List the allow-listed remediation scripts azure_run_remediation_script can run:
        name, OS (Windows / Linux), what it changes, whether a reboot is needed, how to
        roll it back, and its sha256. Scripts with a broken header are listed under
        problems and cannot be run. Read-only; no approval needed."""
        scripts, problems = load_catalog(remediation_dir(settings.vulnops_remediation_dir))
        return {
            "scripts": [s.model_dump(exclude={"lines", "command_id"}) for s in scripts.values()],
            "problems": problems,
        }

    @ctx.write_tool("azure_run_remediation_script")
    async def azure_run_remediation_script(
        vm_name: str,
        resource_group: str,
        script_name: str,
        subscription_id: str | None = None,
        confirm_token: str | None = None,
    ) -> dict[str, Any]:
        """Run one allow-listed remediation script (see azure_list_remediation_scripts) on
        a VM with Azure Run Command. The script must match the VM's OS. No free-form
        commands: only files from scripts/remediation, chosen by name. Returns an
        operation_url; azure_get_operation_status shows the script output when done.
        NEEDS APPROVAL: the first call returns a preview with the whole script, what it
        changes, reboot and rollback, plus a confirm_token. Call again with the same
        arguments plus confirm_token only if the user explicitly approves. If the script
        file changed after the preview, the run is refused. Honeypot VMs are refused."""
        tool = "azure_run_remediation_script"
        folder = remediation_dir(settings.vulnops_remediation_dir)
        script = get_script(folder, script_name)
        args = {
            "vm_name": vm_name,
            "resource_group": resource_group,
            "script_name": script_name,
            "subscription_id": subscription_id,
            "confirm_token": confirm_token,
        }

        def preview(vm: Vm) -> dict[str, Any]:
            if (vm.os_type or "").lower() != script.os_type.lower():
                raise ValueError(
                    f"{script.name} is a {script.os_type} script but '{vm.name}' runs "
                    f"{vm.os_type or 'an unknown OS'}."
                )
            return {
                "action": f"Run remediation script {script.name} with Run Command",
                "target": _target(vm),
                "script": script.model_dump(),
            }

        async with compute() as client:
            gate = await approved_target(client, tool, args, preview)
            if isinstance(gate, PendingApproval):
                return gate.model_dump()
            approved = gate["script"]
            if approved["sha256"] != script.sha256:
                raise SafetyRefusalError(
                    f"{script.name} changed on disk after the preview. Nothing was run. "
                    "Call again without a token to preview the current version.",
                    service="safety",
                    hint=STALE_PREVIEW_HINT,
                )
            result = await client.run_command(
                _vm_from_preview(gate), approved["command_id"], list(approved["lines"])
            )
        return {
            "status": "started",
            "script_name": approved["name"],
            "reboot": approved["reboot"],
            "executed": {k: v for k, v in gate.items() if k != "script"},
            **result,
        }
