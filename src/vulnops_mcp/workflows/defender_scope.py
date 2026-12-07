"""Which Defender machines vulnops may show and act on.

A Defender machine is in scope only if it is one of the operator's lab VMs: a VM in an
allowed resource group. Matching uses the Azure resource id Defender reports
(``vmMetadata``); if Defender has none, the computer name must match exactly one lab VM
name. Everything else in the tenant (other students' machines) stays hidden.
"""

from pydantic import BaseModel

from vulnops_mcp.clients.azure_compute import Vm
from vulnops_mcp.clients.defender import Machine
from vulnops_mcp.errors import NotFoundError
from vulnops_mcp.safety import SafetyGuard


class LabMachine(BaseModel):
    machine: Machine
    vm: Vm
    honeypot: bool


def scope_machines(
    machines: list[Machine], vms: list[Vm], guard: SafetyGuard
) -> tuple[list[LabMachine], int]:
    """(lab machines, number of tenant machines left out)."""
    by_id = {vm.id.lower(): vm for vm in vms}
    by_name: dict[str, list[Vm]] = {}
    for vm in vms:
        by_name.setdefault(vm.name.lower(), []).append(vm)
    out: list[LabMachine] = []
    for m in machines:
        match: Vm | None = None
        if m.azure_resource_id:
            match = by_id.get(m.azure_resource_id.lower())
        else:
            same_name = by_name.get(m.short_name, [])
            match = same_name[0] if len(same_name) == 1 else None
        if match is None:
            continue
        honeypot = guard.is_honeypot(match.name, match.tags) or guard.is_honeypot(
            m.computer_dns_name or ""
        )
        out.append(LabMachine(machine=m, vm=match, honeypot=honeypot))
    out.sort(key=lambda lm: (lm.machine.computer_dns_name or "").lower())
    return out, len(machines) - len(out)


def find_lab_machine(ref: str, lab: list[LabMachine]) -> LabMachine:
    """Find a lab machine by Defender id, computer name (full or short) or VM name."""
    key = ref.strip().lower()
    for lm in lab:
        names = {
            lm.machine.id.lower(),
            (lm.machine.computer_dns_name or "").lower(),
            lm.machine.short_name,
            lm.vm.name.lower(),
        }
        if key in names:
            return lm
    available = ", ".join(lm.vm.name for lm in lab) or "none"
    raise NotFoundError(
        f"'{ref}' is not one of your lab machines in Defender (only VMs in the allowed "
        f"resource groups are visible). Available: {available}.",
        service="defender",
    )
