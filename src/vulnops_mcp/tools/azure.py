"""Azure VM tools (Phase 3). Read tools only so far; write tools arrive in tasks 3.4-3.6."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from vulnops_mcp.clients.azure_compute import AzureComputeClient, Vm
from vulnops_mcp.errors import NotFoundError, SafetyRefusalError, VulnOpsError
from vulnops_mcp.tools.registry import ToolContext

# Patches are listed most urgent first.
CLASSIFICATION_ORDER = ["Critical", "Security", "UpdateRollup", "FeaturePack", "ServicePack"]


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
                "yet; trigger one from the portal (a tool for this comes in task 3.4)."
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
