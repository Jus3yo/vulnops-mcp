"""Summaries of Tenable scan results and vulnerability exports (pure functions)."""

from typing import Any

from vulnops_mcp.clients.tenable import ScanDetails, ScanHost, ScanVuln

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)


def _host_key(h: ScanHost) -> tuple[int, ...]:
    return (-h.critical, -h.high, -h.medium, -h.low, h.host_id)


def summarize_scan(details: ScanDetails, limit: int = 50, offset: int = 0) -> dict[str, Any]:
    """Counts by severity, hosts worst first, findings most severe first (paged)."""
    counts = dict.fromkeys(SEVERITY_ORDER, 0)
    for v in details.vulnerabilities:
        if v.severity in counts:
            counts[v.severity] += v.count
    vulns: list[ScanVuln] = sorted(
        details.vulnerabilities, key=lambda v: (_rank(v.severity), -v.count, v.plugin_id)
    )
    page = vulns[offset : offset + limit]
    return {
        "scan_id": details.id,
        "name": details.name,
        "status": details.status,
        "targets": details.targets,
        "history": details.history,
        "scan_start": details.scan_start,
        "scan_end": details.scan_end,
        "counts_by_severity": counts,
        "hosts": [h.model_dump() for h in sorted(details.hosts, key=_host_key)],
        "total_findings": len(vulns),
        "offset": offset,
        "returned": len(page),
        "more": offset + len(page) < len(vulns),
        "findings": [v.model_dump() for v in page],
    }


def shape_export_vuln(raw: dict[str, Any]) -> dict[str, Any]:
    asset = raw.get("asset") or {}
    plugin = raw.get("plugin") or {}
    vpr = plugin.get("vpr") or {}
    return {
        "hostname": asset.get("hostname") or asset.get("fqdn"),
        "ipv4": asset.get("ipv4"),
        "asset_uuid": asset.get("uuid"),
        "plugin_id": plugin.get("id"),
        "plugin_name": plugin.get("name"),
        "severity": str(raw.get("severity") or "unknown").lower(),
        "state": raw.get("state"),
        "cves": list(plugin.get("cve") or []),
        "cvss3_base_score": plugin.get("cvss3_base_score"),
        "vpr_score": vpr.get("score"),
        "exploit_available": plugin.get("exploit_available"),
        "solution": plugin.get("solution"),
        "first_found": raw.get("first_found"),
        "last_found": raw.get("last_found"),
    }


def sort_export_vulns(vulns: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        vulns,
        key=lambda v: (_rank(v["severity"]), -(v.get("vpr_score") or 0), v.get("plugin_id") or 0),
    )
