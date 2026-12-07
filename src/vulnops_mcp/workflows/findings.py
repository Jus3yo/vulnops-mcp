"""One shape for findings from Tenable and Defender, so they can be compared.

A finding's ``key`` is its CVE when it has one (that is what both tools share), otherwise
``tenable:<plugin id>`` for Tenable checks without a CVE (for example a self-signed
certificate) or ``defender:<id>``.
"""

from typing import Any

from pydantic import BaseModel, Field

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def norm_severity(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text in ("informational", "none"):
        return "info"
    return text if text in SEVERITY_ORDER else "unknown"


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)


def _float(value: Any) -> float | None:
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


class Finding(BaseModel):
    key: str
    source: str  # "tenable" or "defender"
    title: str
    severity: str
    cves: list[str] = Field(default_factory=list)
    cvss: float | None = None
    vpr: float | None = None
    exploit: bool = False
    plugin_id: int | None = None
    solution: str | None = None
    # KB numbers Defender says fix this CVE (digits only); empty when unknown.
    fixing_kbs: list[str] = Field(default_factory=list)


def tenable_findings(
    host_vulns: list[dict[str, Any]], details: dict[int, dict[str, Any]]
) -> list[Finding]:
    """Tenable host vulnerabilities (+ per-plugin details with CVEs) as findings, one per
    CVE. Informational plugins are skipped."""
    out: list[Finding] = []
    for v in host_vulns:
        severity = norm_severity(v.get("severity"))
        if severity in ("info", "unknown"):
            continue
        pid = int(v["plugin_id"])
        d = details.get(pid, {})
        cves = sorted({str(c).upper() for c in d.get("cves") or []})
        common: dict[str, Any] = {
            "source": "tenable",
            "title": str(v.get("plugin_name") or d.get("plugin_name") or f"Plugin {pid}"),
            "severity": severity,
            "cves": cves,
            "cvss": _float(d.get("cvss3_base_score")),
            "vpr": _float(d.get("vpr_score")),
            "exploit": bool(d.get("exploit_available")),
            "plugin_id": pid,
            "solution": d.get("solution"),
        }
        if cves:
            out.extend(Finding(key=c, **common) for c in cves)
        else:
            out.append(Finding(key=f"tenable:{pid}", **common))
    return out


def defender_findings(
    vulns: list[dict[str, Any]], fixing_kbs: dict[str, list[str]] | None = None
) -> list[Finding]:
    kbs = fixing_kbs or {}
    out: list[Finding] = []
    for v in vulns:
        cve = str(v.get("cve") or "").upper()
        if not cve:
            continue
        out.append(
            Finding(
                key=cve if cve.startswith("CVE-") else f"defender:{cve}",
                source="defender",
                title=str(v.get("name") or cve),
                severity=norm_severity(v.get("severity")),
                cves=[cve] if cve.startswith("CVE-") else [],
                cvss=_float(v.get("cvss_v3")),
                exploit=bool(
                    v.get("public_exploit") or v.get("exploit_verified") or v.get("exploit_in_kit")
                ),
                fixing_kbs=kbs.get(cve, []),
            )
        )
    return out
