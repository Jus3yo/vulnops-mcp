"""Which addresses Tenable may scan.

Rule: a scan target must be an IP address (or the name) of a VM in an allowed resource
group that is not a honeypot. Anything else (unknown IPs, ranges, hostnames of other
machines, honeypots) is refused, so a scan can never reach outside the operator's lab VMs.
"""

import ipaddress
from collections.abc import Iterable

from pydantic import BaseModel

from vulnops_mcp.clients.azure_compute import Vm
from vulnops_mcp.errors import SafetyRefusalError
from vulnops_mcp.safety import SafetyGuard


class ScanTarget(BaseModel):
    address: str
    vm_name: str
    kind: str  # "private" or "public"


def _addresses(vm: Vm) -> list[tuple[str, str]]:
    return [(ip, "private") for ip in vm.private_ips] + [(ip, "public") for ip in vm.public_ips]


def honeypot_addresses(vms: Iterable[Vm], guard: SafetyGuard) -> set[str]:
    out: set[str] = set()
    for vm in vms:
        if guard.is_honeypot(vm.name, vm.tags):
            out.add(vm.name.lower())
            out.update(ip for ip, _ in _addresses(vm))
    return out


def resolve_targets(
    requested: Iterable[str], vms: list[Vm], guard: SafetyGuard, use_public_ip: bool = False
) -> list[ScanTarget]:
    """Turn requested targets (VM names or IPs) into checked scan targets.

    A VM name becomes that VM's private IP (or public IP with ``use_public_ip``).
    Raises ``SafetyRefusalError`` for honeypots and for anything that is not an address
    of an allowed lab VM; raises ``ValueError`` for an empty list.
    """
    wanted = [t.strip() for t in requested if t.strip()]
    if not wanted:
        raise ValueError("Give at least one target (a VM name or one of its IP addresses).")
    guard.check_targets_not_honeypot(wanted, honeypot_addresses(vms, guard))

    by_name = {vm.name.lower(): vm for vm in vms if not guard.is_honeypot(vm.name, vm.tags)}
    by_ip: dict[str, ScanTarget] = {}
    for vm in by_name.values():
        for ip, kind in _addresses(vm):
            by_ip[ip] = ScanTarget(address=ip, vm_name=vm.name, kind=kind)

    out: list[ScanTarget] = []
    unknown: list[str] = []
    for target in wanted:
        named = by_name.get(target.lower())
        if named is not None:
            ips = named.public_ips if use_public_ip else named.private_ips
            if not ips:
                kind = "public" if use_public_ip else "private"
                raise SafetyRefusalError(
                    f"VM '{named.name}' has no {kind} IP address to scan.", service="safety"
                )
            out.extend(by_ip[ip] for ip in ips)
            continue
        try:
            ip = str(ipaddress.ip_address(target))
        except ValueError:
            unknown.append(target)
            continue
        if ip in by_ip:
            out.append(by_ip[ip])
        else:
            unknown.append(target)
    if unknown:
        raise SafetyRefusalError(
            f"Not addresses of VMs in the allowed resource groups: {sorted(unknown)}. "
            "Scan targets must be names or IPs of your lab VMs (see azure_list_vms); "
            "ranges and other hosts are refused.",
            service="safety",
        )
    unique: dict[str, ScanTarget] = {t.address: t for t in out}
    return list(unique.values())
