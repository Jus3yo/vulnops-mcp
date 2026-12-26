"""The lab VMs vulnops may act on, gathered from Azure (used by scan-target checks)."""

from vulnops_mcp.clients.azure_compute import AzureComputeClient, Vm
from vulnops_mcp.errors import NotFoundError, SafetyRefusalError, VulnOpsError


async def lab_vms(
    client: AzureComputeClient, subscriptions: list[str], resource_groups: list[str]
) -> list[Vm]:
    """Every VM (with IPs) in the allowed resource groups across the subscriptions.

    Fails closed: if Azure can't be read, the caller cannot check scan targets, so this
    raises ``SafetyRefusalError``. A resource group missing from one subscription is fine
    (the same name may exist in only some of them)."""
    if not subscriptions or not resource_groups:
        raise SafetyRefusalError(
            "Scan targets are checked against your Azure lab VMs, but AZURE_SUBSCRIPTION_IDS "
            "or VULNOPS_ALLOWED_RESOURCE_GROUPS is empty.",
            service="config",
        )
    vms: list[Vm] = []
    for sub in subscriptions:
        for rg in resource_groups:
            try:
                vms.extend(await client.list_vms(sub, rg, with_status=True))
            except NotFoundError:
                continue
            except VulnOpsError as exc:
                raise SafetyRefusalError(
                    f"Could not read the lab VMs to check scan targets, so nothing was done. "
                    f"Azure said: {exc.message}",
                    status_code=exc.status_code,
                    code=exc.code,
                    service="safety",
                    hint=exc.hint,
                ) from exc
    return vms
