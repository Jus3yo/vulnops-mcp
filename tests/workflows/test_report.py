"""Report building and audit-log actions (task 7.5)."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from vulnops_mcp.workflows.report import actions_from_audit, build_markdown, write_report

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)


def entry(tool: str, outcome: str, args: dict[str, object], ts: datetime = NOW) -> str:
    return json.dumps({"ts": ts.isoformat(), "tool": tool, "outcome": outcome, "args": args})


def test_actions_from_audit(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    vm = {"vm_name": "vm-web-01", "resource_group": "rg-lab"}
    log.write_text(
        "\n".join(
            [
                "not json",
                json.dumps({"tool": "x"}),  # no ts
                entry("azure_install_updates", "approval_required", {**vm}),
                entry("azure_install_updates", "ok", {**vm, "confirm_token": "[REDACTED]"}),
                entry("azure_get_vm", "ok", {**vm}),  # a read, no token
                entry("tenable_launch_scan", "ok", {"scan_id": 12, "confirm_token": "x"}),
                entry("tenable_launch_scan", "ok", {"scan_id": 99, "confirm_token": "x"}),
                entry(
                    "azure_restart_vm",
                    "ok",
                    {**vm, "confirm_token": "x"},
                    ts=NOW - timedelta(days=3),
                ),
                entry("azure_restart_vm", "error", {**vm, "confirm_token": "x"}),
            ]
        )
    )
    actions = actions_from_audit(log, "VM-WEB-01", {12}, NOW - timedelta(hours=1))
    assert [a["tool"] for a in actions] == ["azure_install_updates", "tenable_launch_scan"]
    assert "confirm_token" not in actions[0]["args"]
    assert actions_from_audit(tmp_path / "missing.jsonl", "vm", set(), NOW) == []


PRIORITIZED = [
    {
        "rank": 1,
        "key": "CVE-1",
        "title": "Bad | thing",
        "severity": "high",
        "score": 50,
        "sources": ["tenable", "defender"],
    },
    {"rank": 2, "key": "tenable:2", "title": "Note", "severity": "low", "score": 10, "sources": []},
]
CROSS = {"counts": {"both": 1, "tenable_only": 0, "defender_only": 0, "tenable_without_cve": 1}}


def test_markdown_without_verification() -> None:
    md = build_markdown("vm-web-01", NOW, {"VM": "vm-web-01"}, PRIORITIZED, CROSS, [], None)
    assert md.startswith("# Vulnerability report: vm-web-01")
    assert "2026-12-07 12:00 UTC" in md
    assert "Bad / thing" in md  # pipes escaped so the table stays intact
    assert "## Actions taken (approved)\n\n_None._" in md
    assert "### Tenable (network scan)\n\n_Not compared" in md
    assert "does not say whether any Defender CVE was fixed" in md
    assert "1 medium-or-higher finding(s) remain open." in md


def test_markdown_with_verification_and_actions(tmp_path: Path) -> None:
    verification = {
        "counts": {"fixed": 1, "still_open": 0, "new": 0},
        "fixed": [{"key": "CVE-1", "title": "Bad", "severity": "high"}],
        "still_open": [],
        "new": [],
    }
    actions = [{"time": NOW.isoformat(), "tool": "azure_install_updates", "args": {"a": 1}}]
    defender = {
        "counts": {"fixed": 1, "still_open": 1, "new": 0},
        "fixed": ["CVE-9"],
        "still_open": ["CVE-8"],
        "new": [],
    }
    md = build_markdown(
        "vm-web-01", NOW, {"VM": "x"}, PRIORITIZED, CROSS, actions, verification, defender
    )
    assert "Fixed: CVE-9" in md and "Still open: CVE-8" in md and "New: none" in md
    assert "azure_install_updates" in md and '{"a": 1}' in md
    assert "Fixed:" in md and "No medium-or-higher findings remain open." in md
    path = write_report(tmp_path / "reports", "vm-web-01", NOW, md)
    assert path.name == "20261207-120000-vm-web-01.md"
    assert path.read_text() == md
