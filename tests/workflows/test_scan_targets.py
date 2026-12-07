import pytest

from tests.fakes import FAKE_SUB_A
from vulnops_mcp.clients.azure_compute import Vm
from vulnops_mcp.config import Settings
from vulnops_mcp.errors import SafetyRefusalError
from vulnops_mcp.safety import SafetyGuard
from vulnops_mcp.workflows.scan_targets import honeypot_addresses, resolve_targets


def vm(name: str, private: list[str], public: list[str] | None = None, **tags: str) -> Vm:
    return Vm(
        id=f"/subscriptions/{FAKE_SUB_A}/resourceGroups/rg-lab/providers/Microsoft.Compute/virtualMachines/{name}",
        name=name,
        subscription_id=FAKE_SUB_A,
        resource_group="rg-lab",
        private_ips=private,
        public_ips=public or [],
        tags=tags,
    )


@pytest.fixture
def lab() -> list[Vm]:
    return [
        vm("vm-web-01", ["10.0.0.4"], ["203.0.113.10"]),
        vm("vm-db-01", ["10.0.0.5"]),
        vm("vm-honeypot-01", ["10.0.0.9"], ["203.0.113.99"]),
        vm("vm-trap", ["10.0.0.8"], role="honeypot"),
    ]


@pytest.fixture
def guard(settings: Settings) -> SafetyGuard:
    return SafetyGuard(settings)


def test_names_and_ips_resolve(lab: list[Vm], guard: SafetyGuard) -> None:
    out = resolve_targets(["VM-WEB-01", "10.0.0.5", "10.0.0.4"], lab, guard)
    assert [(t.address, t.vm_name, t.kind) for t in out] == [
        ("10.0.0.4", "vm-web-01", "private"),
        ("10.0.0.5", "vm-db-01", "private"),
    ]
    public = resolve_targets(["vm-web-01", "203.0.113.10"], lab, guard, use_public_ip=True)
    assert [(t.address, t.kind) for t in public] == [("203.0.113.10", "public")]


@pytest.mark.parametrize("target", ["vm-honeypot-01", "10.0.0.9", "203.0.113.99", "10.0.0.8"])
def test_honeypots_refused(lab: list[Vm], guard: SafetyGuard, target: str) -> None:
    with pytest.raises(SafetyRefusalError, match="honeypot"):
        resolve_targets(["vm-web-01", target], lab, guard)


@pytest.mark.parametrize("target", ["10.0.0.0/24", "8.8.8.8", "other-host", "10.0.0.4-10.0.0.9"])
def test_unknown_targets_refused(lab: list[Vm], guard: SafetyGuard, target: str) -> None:
    with pytest.raises(SafetyRefusalError, match="Not addresses of VMs"):
        resolve_targets([target], lab, guard)


def test_missing_public_ip_and_empty(lab: list[Vm], guard: SafetyGuard) -> None:
    with pytest.raises(SafetyRefusalError, match="no public IP"):
        resolve_targets(["vm-db-01"], lab, guard, use_public_ip=True)
    with pytest.raises(ValueError, match="at least one target"):
        resolve_targets([" "], lab, guard)


def test_honeypot_addresses(lab: list[Vm], guard: SafetyGuard) -> None:
    assert honeypot_addresses(lab, guard) == {
        "vm-honeypot-01",
        "10.0.0.9",
        "203.0.113.99",
        "vm-trap",
        "10.0.0.8",
    }
