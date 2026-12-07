import pytest

from tests.defender_mocks import load
from tests.fakes import FAKE_SUB_A
from vulnops_mcp.clients.azure_compute import Vm
from vulnops_mcp.clients.defender import machine_from_api
from vulnops_mcp.config import Settings
from vulnops_mcp.errors import NotFoundError
from vulnops_mcp.safety import SafetyGuard
from vulnops_mcp.workflows.defender_scope import find_lab_machine, scope_machines


def vm(name: str, **tags: str) -> Vm:
    return Vm(
        id=f"/subscriptions/{FAKE_SUB_A}/resourceGroups/rg-lab/providers/Microsoft.Compute/virtualMachines/{name}",
        name=name,
        subscription_id=FAKE_SUB_A,
        resource_group="rg-lab",
        tags=tags,
    )


def machines() -> list:  # type: ignore[type-arg]
    raw = load("machines_page1.json")["value"] + load("machines_page2.json")["value"][:1]
    return [machine_from_api(m) for m in raw]


def test_scope_by_resource_id_and_by_name(settings: Settings) -> None:
    lab, hidden = scope_machines(
        machines(), [vm("vm-web-01"), vm("vm-honeypot-01")], SafetyGuard(settings)
    )
    assert [(lm.vm.name, lm.honeypot) for lm in lab] == [
        ("vm-honeypot-01", True),
        ("vm-web-01", False),
    ]
    assert hidden == 1  # the other student's machine


def test_name_match_must_be_unique_and_tags_mark_honeypots(settings: Settings) -> None:
    guard = SafetyGuard(settings)
    twin = vm("vm-honeypot-01").model_copy(
        update={
            "id": "/subscriptions/x/resourceGroups/rg-lab/providers/Microsoft.Compute/virtualMachines/VM-HONEYPOT-01"
        }
    )
    lab, _ = scope_machines(
        machines(), [vm("vm-web-01", role="honeypot"), vm("vm-honeypot-01"), twin], guard
    )
    assert [(lm.vm.name, lm.honeypot) for lm in lab] == [("vm-web-01", True)]


def test_find_lab_machine(settings: Settings) -> None:
    lab, _ = scope_machines(
        machines(), [vm("vm-web-01"), vm("vm-honeypot-01")], SafetyGuard(settings)
    )
    assert find_lab_machine("a" * 40, lab).vm.name == "vm-web-01"
    assert find_lab_machine("VM-HONEYPOT-01", lab).vm.name == "vm-honeypot-01"
    assert find_lab_machine("vm-honeypot-01.internal.example", lab).machine.id == "b" * 40
    with pytest.raises(
        NotFoundError,
        match=r"'someone-else-vm' is not one of your lab machines.*Available: vm-honeypot-01, vm-web-01",
    ):
        find_lab_machine("someone-else-vm", lab)
    with pytest.raises(NotFoundError, match="Available: none"):
        find_lab_machine("x", [])
