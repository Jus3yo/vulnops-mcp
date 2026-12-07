"""Tenable vs Defender for one host: found by both, Tenable only, Defender only."""

from typing import Any

from vulnops_mcp.workflows.findings import Finding, severity_rank


def _brief(f: Finding) -> dict[str, Any]:
    return {"key": f.key, "title": f.title, "severity": f.severity}


def _unique(findings: list[Finding]) -> dict[str, Finding]:
    out: dict[str, Finding] = {}
    for f in findings:
        current = out.get(f.key)
        if current is None or severity_rank(f.severity) < severity_rank(current.severity):
            out[f.key] = f
    return out


def cross_check(tenable: list[Finding], defender: list[Finding]) -> dict[str, Any]:
    """Compare by CVE. Tenable checks without a CVE can't be matched and are listed apart."""
    t = _unique(tenable)
    d = _unique(defender)
    t_cves = {k for k in t if k.startswith("CVE-")}
    d_cves = {k for k in d if k.startswith("CVE-")}

    def ordered(keys: set[str], pool: dict[str, Finding]) -> list[dict[str, Any]]:
        return [
            _brief(pool[k])
            for k in sorted(keys, key=lambda k: (severity_rank(pool[k].severity), k))
        ]

    both = t_cves & d_cves
    merged = {**t, **{k: v for k, v in d.items() if k not in t}}
    no_cve = {k for k in t if not k.startswith("CVE-")}
    return {
        "counts": {
            "both": len(both),
            "tenable_only": len(t_cves - d_cves),
            "defender_only": len(d_cves - t_cves),
            "tenable_without_cve": len(no_cve),
        },
        "both": ordered(both, merged),
        "tenable_only": ordered(t_cves - d_cves, t),
        "defender_only": ordered(d_cves - t_cves, d),
        "tenable_without_cve": ordered(no_cve, t),
        "note": (
            "Defender only usually means local issues a network scan can't see (missing "
            "patches inside Windows). Tenable only usually means network-visible issues "
            "(services, certificates, protocols). Tenable checks without a CVE can't be "
            "matched to Defender."
        ),
    }
