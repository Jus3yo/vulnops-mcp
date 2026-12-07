"""Markdown report for one VM: scope, findings, actions taken, verification, residual risk."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any


def actions_from_audit(
    path: Path, vm_name: str, scan_ids: set[int], since: datetime
) -> list[dict[str, Any]]:
    """Writes that actually ran (approved: outcome ok with a confirm_token) for this VM or
    these scans, oldest first."""
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            entry = json.loads(line)
            ts = datetime.fromisoformat(entry["ts"])
        except (ValueError, KeyError, TypeError):
            continue
        args = entry.get("args") or {}
        if entry.get("outcome") != "ok" or "confirm_token" not in args or ts < since:
            continue
        about_vm = vm_name.lower() in json.dumps(args).lower()
        about_scan = args.get("scan_id") in scan_ids
        if about_vm or about_scan:
            shown = {k: v for k, v in args.items() if k != "confirm_token"}
            out.append({"time": entry["ts"], "tool": entry["tool"], "args": shown})
    return out


def _table(rows: list[dict[str, Any]], columns: list[str]) -> str:
    if not rows:
        return "_None._\n"
    head = "| " + " | ".join(columns) + " |\n|" + "---|" * len(columns) + "\n"
    body = "".join(
        "| "
        + " | ".join(str(r.get(c, "")).replace("|", "/").replace("\n", " ") for c in columns)
        + " |\n"
        for r in rows
    )
    return head + body


def build_markdown(
    vm_name: str,
    generated: datetime,
    scope: dict[str, Any],
    prioritized: list[dict[str, Any]],
    cross: dict[str, Any],
    actions: list[dict[str, Any]],
    verification: dict[str, Any] | None,
    defender_verification: dict[str, Any] | None = None,
) -> str:
    lines = [
        f"# Vulnerability report: {vm_name}",
        "",
        f"Generated {generated.strftime('%Y-%m-%d %H:%M UTC')} by vulnops-mcp.",
        "",
        "## Scope",
        "",
        _table([scope], list(scope)),
        "## Findings (prioritized)",
        "",
        _table(
            [
                {
                    "Rank": i["rank"],
                    "Finding": i["key"],
                    "Title": i["title"],
                    "Severity": i["severity"],
                    "Score": i["score"],
                    "Sources": ", ".join(i["sources"]),
                }
                for i in prioritized
            ],
            ["Rank", "Finding", "Title", "Severity", "Score", "Sources"],
        ),
        "## Tenable vs Defender",
        "",
        _table([cross["counts"]], list(cross["counts"])),
        "## Actions taken (approved)",
        "",
        _table(
            [
                {"Time": a["time"], "Tool": a["tool"], "Arguments": json.dumps(a["args"])}
                for a in actions
            ],
            ["Time", "Tool", "Arguments"],
        ),
        "## Verification",
        "",
    ]
    lines += ["### Tenable (network scan)", ""]
    if verification is None:
        lines += ["_Not compared: pass before_history_id (an earlier run of the scan)._", ""]
    else:
        lines += [
            _table([verification["counts"]], list(verification["counts"])),
            "Fixed:",
            "",
            _table(verification["fixed"], ["key", "title", "severity"]),
            "Still open:",
            "",
            _table(verification["still_open"], ["key", "title", "severity"]),
            "New:",
            "",
            _table(verification["new"], ["key", "title", "severity"]),
        ]
    lines += ["### Defender (on the VM)", ""]
    if defender_verification is None:
        lines += [
            "_Not compared: pass defender_before_cves (Defender keeps no history), so this "
            "report does not say whether any Defender CVE was fixed._",
            "",
        ]
    else:
        dv = defender_verification
        lines += [
            _table([dv["counts"]], list(dv["counts"])),
            f"Fixed: {', '.join(dv['fixed']) or 'none'}",
            "",
            f"Still open: {', '.join(dv['still_open']) or 'none'}",
            "",
            f"New: {', '.join(dv['new']) or 'none'}",
            "",
        ]
    open_items = [i for i in prioritized if i["severity"] in ("critical", "high", "medium")]
    if verification is not None:
        fixed = {f["key"] for f in verification["fixed"]}
        open_items = [i for i in open_items if i["key"] not in fixed]
    lines += [
        "## Residual risk",
        "",
        f"{len(open_items)} medium-or-higher finding(s) remain open."
        if open_items
        else "No medium-or-higher findings remain open.",
        "",
    ]
    return "\n".join(lines)


def write_report(folder: Path, vm_name: str, generated: datetime, markdown: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{generated.strftime('%Y%m%d-%H%M%S')}-{vm_name}.md"
    path.write_text(markdown, encoding="utf-8")
    return path
