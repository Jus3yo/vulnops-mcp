"""Azure Resource Manager client for virtual machines (read operations).

Talks to https://management.azure.com with the operator's ``az login`` token.
No MCP imports here: this module only knows about HTTP and data models.
"""

import re
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from vulnops_mcp import auth
from vulnops_mcp.clients.base import ApiClient, HeaderFactory
from vulnops_mcp.errors import NEXT_LINK_HINT, UpstreamError, VulnOpsError

ARM_BASE = "https://management.azure.com"
ARM_HOST = "management.azure.com"
COMPUTE_API = "2024-07-01"
SNAPSHOT_API = "2024-03-02"
NETWORK_API = "2024-05-01"
RESOURCE_GRAPH_API = "2022-10-01"
# ARM VM power verbs (POST .../virtualMachines/{vm}/<verb>).
POWER_ACTIONS = ("start", "powerOff", "restart", "deallocate")

# Azure resource names: letters, digits and . _ - ( ). Anything else is rejected before it
# reaches a URL or a Resource Graph query (prevents path and query injection).
_NAME_RE = re.compile(r"^[A-Za-z0-9._()\-]{1,90}$")
_GUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")


def validate_name(value: str, what: str) -> str:
    if not _NAME_RE.match(value):
        raise ValueError(f"Invalid {what}: {value!r}")
    return value


def validate_subscription(value: str) -> str:
    if not _GUID_RE.match(value):
        raise ValueError(f"Invalid subscription id: {value!r}")
    return value


class Vm(BaseModel):
    """A virtual machine, reduced to what triage and remediation need."""

    id: str
    name: str
    subscription_id: str
    resource_group: str
    location: str | None = None
    size: str | None = None
    os_type: str | None = None
    os_disk_id: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    image: str | None = None
    power_state: str | None = None
    provisioning_state: str | None = None
    private_ips: list[str] = Field(default_factory=list)
    has_public_ip: bool = False
    public_ips: list[str] = Field(default_factory=list)
    tags: dict[str, str] = Field(default_factory=dict)
    extensions: list[str] = Field(default_factory=list)


class Patch(BaseModel):
    name: str | None = None
    kb_id: str | None = None
    classifications: list[str] = Field(default_factory=list)
    severity: str | None = None
    reboot_behavior: str | None = None
    version: str | None = None
    published: str | None = None


class UpdateAssessment(BaseModel):
    vm_id: str
    status: str | None = None
    last_assessed: str | None = None
    reboot_pending: bool | None = None
    os_type: str | None = None
    counts_by_classification: dict[str, int] = Field(default_factory=dict)
    patches: list[Patch] = Field(default_factory=list)


def parse_resource_id(resource_id: str) -> dict[str, str]:
    """'/subscriptions/S/resourceGroups/R/providers/.../virtualMachines/N' -> parts."""
    parts = resource_id.strip("/").split("/")
    out: dict[str, str] = {}
    for key, value in zip(parts[::2], parts[1::2], strict=False):
        out[key.lower()] = value
    return out


def _power_state(instance_view: dict[str, Any]) -> tuple[str | None, str | None]:
    power = provisioning = None
    for status in instance_view.get("statuses", []):
        code = str(status.get("code", ""))
        if code.startswith("PowerState/"):
            power = code.split("/", 1)[1]
        elif code.startswith("ProvisioningState/"):
            provisioning = code.split("/", 1)[1]
    return power, provisioning


def vm_from_arm(raw: dict[str, Any]) -> Vm:
    props = raw.get("properties", {})
    ids = parse_resource_id(raw["id"])
    image_ref = props.get("storageProfile", {}).get("imageReference", {})
    image = (
        ":".join(str(image_ref[k]) for k in ("publisher", "offer", "sku") if image_ref.get(k))
        or None
    )
    view = props.get("instanceView", {})
    power, provisioning = _power_state(view)
    return Vm(
        id=raw["id"],
        name=raw["name"],
        subscription_id=ids.get("subscriptions", ""),
        resource_group=ids.get("resourcegroups", ""),
        location=raw.get("location"),
        size=props.get("hardwareProfile", {}).get("vmSize"),
        os_type=props.get("storageProfile", {}).get("osDisk", {}).get("osType"),
        os_disk_id=props.get("storageProfile", {})
        .get("osDisk", {})
        .get("managedDisk", {})
        .get("id"),
        os_name=view.get("osName"),
        os_version=view.get("osVersion"),
        image=image,
        power_state=power,
        provisioning_state=provisioning or props.get("provisioningState"),
        tags={str(k): str(v) for k, v in (raw.get("tags") or {}).items()},
        extensions=[e.get("name", "") for e in view.get("extensions", []) if e.get("name")],
    )


class AzureComputeClient:
    """Read VMs, NICs, update assessments and long-running operation status."""

    def __init__(self, api: ApiClient) -> None:
        self._api = api

    @classmethod
    def from_tokens(cls, tokens: auth.TokenProvider, **kwargs: Any) -> "AzureComputeClient":
        async def headers() -> dict[str, str]:
            return {"Authorization": f"Bearer {await tokens.get_token(auth.ARM_SCOPE)}"}

        factory: HeaderFactory = headers
        return cls(ApiClient("arm", ARM_BASE, factory, **kwargs))

    async def aclose(self) -> None:
        await self._api.aclose()

    # ---- helpers ------------------------------------------------------------------

    async def _get_all(self, path: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        """GET a list endpoint and follow ``nextLink`` (only to management.azure.com)."""
        items: list[dict[str, Any]] = []
        body = await self._api.get(path, params=params)
        while True:
            items.extend(body.get("value", []))
            next_link = body.get("nextLink")
            if not next_link:
                return items
            if urlparse(next_link).hostname != ARM_HOST:
                raise UpstreamError(
                    f"Refusing to follow nextLink to {next_link}",
                    service="arm",
                    hint=NEXT_LINK_HINT,
                )
            body = await self._api.get(next_link)

    @staticmethod
    def _vm_path(subscription_id: str, resource_group: str, vm_name: str = "") -> str:
        validate_subscription(subscription_id)
        validate_name(resource_group, "resource group")
        path = (
            f"/subscriptions/{subscription_id}/resourceGroups/{resource_group}"
            "/providers/Microsoft.Compute/virtualMachines"
        )
        if vm_name:
            path += f"/{validate_name(vm_name, 'VM name')}"
        return path

    # ---- VMs ----------------------------------------------------------------------

    async def list_vms(
        self, subscription_id: str, resource_group: str, *, with_status: bool = True
    ) -> list[Vm]:
        """VMs in one resource group. Raises ``NotFoundError`` (code ResourceGroupNotFound)
        if the group does not exist in that subscription, so typos are never silent."""
        raw = await self._get_all(
            self._vm_path(subscription_id, resource_group), {"api-version": COMPUTE_API}
        )
        vms = [vm_from_arm(r) for r in raw]
        if with_status:
            for vm, r in zip(vms, raw, strict=True):
                await self._fill_status_and_network(vm, r)
        return vms

    async def get_vm(self, subscription_id: str, resource_group: str, vm_name: str) -> Vm:
        raw = await self._api.get(
            self._vm_path(subscription_id, resource_group, vm_name),
            params={"api-version": COMPUTE_API, "$expand": "instanceView"},
        )
        vm = vm_from_arm(raw)
        await self._fill_network(vm, raw)
        return vm

    async def _fill_status_and_network(self, vm: Vm, raw: dict[str, Any]) -> None:
        view = await self._api.get(
            f"{self._vm_path(vm.subscription_id, vm.resource_group, vm.name)}/instanceView",
            params={"api-version": COMPUTE_API},
        )
        vm.power_state, prov = _power_state(view)
        vm.provisioning_state = prov or vm.provisioning_state
        vm.os_name = view.get("osName") or vm.os_name
        vm.os_version = view.get("osVersion") or vm.os_version
        await self._fill_network(vm, raw)

    async def _fill_network(self, vm: Vm, raw: dict[str, Any]) -> None:
        nics = raw.get("properties", {}).get("networkProfile", {}).get("networkInterfaces", [])
        for nic in nics:
            nic_id = nic.get("id")
            if not nic_id or not str(nic_id).startswith("/subscriptions/"):
                continue
            body = await self._api.get(nic_id, params={"api-version": NETWORK_API})
            for cfg in body.get("properties", {}).get("ipConfigurations", []):
                cfg_props = cfg.get("properties", {})
                ip = cfg_props.get("privateIPAddress")
                if ip:
                    vm.private_ips.append(ip)
                public = cfg_props.get("publicIPAddress")
                if public:
                    vm.has_public_ip = True
                    address = await self._public_ip(public.get("id"))
                    if address:
                        vm.public_ips.append(address)

    async def _public_ip(self, resource_id: Any) -> str | None:
        """The address of a public IP resource (None if unassigned or unreadable)."""
        if not resource_id or not str(resource_id).startswith("/subscriptions/"):
            return None
        try:
            body = await self._api.get(str(resource_id), params={"api-version": NETWORK_API})
        except VulnOpsError:
            return None  # scan-target checks then simply don't know this address
        address = body.get("properties", {}).get("ipAddress")
        return str(address) if address else None

    # ---- update assessment (Azure Update Manager, via Resource Graph) -------------

    async def get_update_assessment(self, vm: Vm) -> UpdateAssessment:
        """Latest stored patch assessment for a VM. Read-only: it does not start a new
        assessment (that is a separate, approved action)."""
        vm_id = vm.id.lower()
        query = (
            "patchassessmentresources"
            " | where type in~ ("
            "'microsoft.compute/virtualmachines/patchassessmentresults',"
            "'microsoft.compute/virtualmachines/patchassessmentresults/softwarepatches')"
            f" | where tolower(id) startswith '{vm_id}/'"
            " | project id, type, properties"
        )
        body = await self._api.post(
            "/providers/Microsoft.ResourceGraph/resources",
            params={"api-version": RESOURCE_GRAPH_API},
            json={"subscriptions": [vm.subscription_id], "query": query},
            retry=True,  # a query, safe to retry
        )
        result = UpdateAssessment(vm_id=vm.id)
        for row in body.get("data", []):
            props = row.get("properties", {})
            if str(row.get("type", "")).lower().endswith("/softwarepatches"):
                result.patches.append(
                    Patch(
                        name=props.get("patchName"),
                        kb_id=props.get("kbId"),
                        classifications=list(props.get("classifications") or []),
                        severity=props.get("msrcSeverity"),
                        reboot_behavior=props.get("rebootBehavior"),
                        version=props.get("version"),
                        published=props.get("publishedDateTime"),
                    )
                )
            else:
                result.status = props.get("status")
                result.last_assessed = props.get("lastModifiedDateTime")
                result.reboot_pending = props.get("rebootPending")
                result.os_type = props.get("osType")
                counts = props.get("availablePatchCountByClassification") or {}
                result.counts_by_classification = {
                    str(k): int(v) for k, v in counts.items() if isinstance(v, int)
                }
        return result

    # ---- writes (callers must have passed the approval gate) -----------------------
    # None of these are retried automatically (ApiClient only retries GET/HEAD).

    async def _start_operation(
        self, method: str, path: str, params: dict[str, Any], body: Any = None
    ) -> dict[str, Any]:
        response = await self._api.send(method, path, params=params, json=body)
        operation_url = response.headers.get("Azure-AsyncOperation") or response.headers.get(
            "Location"
        )
        return {
            "accepted": True,
            "http_status": response.status_code,
            "operation_url": operation_url,
            "resource": response.json() if response.content else None,
        }

    async def assess_patches(self, vm: Vm) -> dict[str, Any]:
        """Start a fresh Azure Update Manager assessment on the VM (runs on the VM)."""
        path = self._vm_path(vm.subscription_id, vm.resource_group, vm.name)
        return await self._start_operation(
            "POST", f"{path}/assessPatches", {"api-version": COMPUTE_API}
        )

    async def install_patches(self, vm: Vm, settings: dict[str, Any]) -> dict[str, Any]:
        """Install patches. ``settings`` is the installPatches request body."""
        path = self._vm_path(vm.subscription_id, vm.resource_group, vm.name)
        return await self._start_operation(
            "POST", f"{path}/installPatches", {"api-version": COMPUTE_API}, settings
        )

    async def power_action(self, vm: Vm, action: str) -> dict[str, Any]:
        """Start, power off, restart or deallocate the VM (``action`` is the ARM verb)."""
        if action not in POWER_ACTIONS:
            raise ValueError(
                f"Invalid power action {action!r}. Allowed: {', '.join(POWER_ACTIONS)}"
            )
        path = self._vm_path(vm.subscription_id, vm.resource_group, vm.name)
        return await self._start_operation("POST", f"{path}/{action}", {"api-version": COMPUTE_API})

    async def run_command(self, vm: Vm, command_id: str, script: list[str]) -> dict[str, Any]:
        """Run a script on the VM with Run Command (``RunPowerShellScript`` or
        ``RunShellScript``). Callers pass only allow-listed, approved script lines."""
        if command_id not in ("RunPowerShellScript", "RunShellScript"):
            raise ValueError(f"Invalid Run Command id {command_id!r}")
        path = self._vm_path(vm.subscription_id, vm.resource_group, vm.name)
        return await self._start_operation(
            "POST",
            f"{path}/runCommand",
            {"api-version": COMPUTE_API},
            {"commandId": command_id, "script": script},
        )

    async def create_snapshot(
        self, vm: Vm, snapshot_name: str, tags: dict[str, str]
    ) -> dict[str, Any]:
        """Incremental snapshot of the VM's OS disk, in the VM's resource group."""
        if not vm.os_disk_id:
            raise ValueError(f"VM '{vm.name}' has no managed OS disk to snapshot")
        validate_name(snapshot_name, "snapshot name")
        validate_subscription(vm.subscription_id)
        validate_name(vm.resource_group, "resource group")
        path = (
            f"/subscriptions/{vm.subscription_id}/resourceGroups/{vm.resource_group}"
            f"/providers/Microsoft.Compute/snapshots/{snapshot_name}"
        )
        body = {
            "location": vm.location,
            "tags": tags,
            "properties": {
                "creationData": {"createOption": "Copy", "sourceResourceId": vm.os_disk_id},
                "incremental": True,
            },
        }
        return await self._start_operation("PUT", path, {"api-version": SNAPSHOT_API}, body)

    # ---- long-running operations --------------------------------------------------

    async def get_operation_status(self, operation_url: str) -> dict[str, Any]:
        """Poll an ARM async-operation URL (returned by write tools)."""
        parsed = urlparse(operation_url)
        if parsed.scheme != "https" or parsed.hostname != ARM_HOST:
            raise ValueError("operation_url must be an https://management.azure.com URL")
        body = await self._api.get(operation_url)
        if not body:  # "Location" URLs answer 202 with no body while still running
            return {"status": "InProgress", "start_time": None, "end_time": None, "error": None}
        result = {
            "status": body.get("status"),
            "start_time": body.get("startTime"),
            "end_time": body.get("endTime"),
            "error": body.get("error"),
        }
        output = (body.get("properties") or {}).get("output")
        if output:
            result["output"] = output  # e.g. installPatches: counts, reboot status
        return result
