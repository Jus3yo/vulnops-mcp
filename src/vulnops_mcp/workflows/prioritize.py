"""Merge Tenable and Defender findings for one host and rank them."""

from typing import Any

from pydantic import BaseModel, Field

from vulnops_mcp.workflows.findings import Finding, severity_rank

SEVERITY_POINTS = {"critical": 40, "high": 30, "medium": 20, "low": 10}


class PriorityItem(BaseModel):
    rank: int = 0
    key: str
    title: str
    severity: str
    cvss: float | None = None
    vpr: float | None = None
    exploit: bool = False
    sources: list[str] = Field(default_factory=list)
    plugin_ids: list[int] = Field(default_factory=list)
    solution: str | None = None
    fixing_kbs: list[str] = Field(default_factory=list)
    score: float = 0
    reasons: list[str] = Field(default_factory=list)


def _max(a: float | None, b: float | None) -> float | None:
    values = [x for x in (a, b) if x is not None]
    return max(values) if values else None


def prioritize(
    tenable: list[Finding], defender: list[Finding], internet_exposed: bool
) -> list[PriorityItem]:
    """One item per key (CVE or Tenable check), ranked by a transparent score:
    severity (10-40) + CVSS x2 (max 20) + exploit (15) + network-visible on an
    internet-facing VM (10) + confirmed by both tools (5)."""
    items: dict[str, PriorityItem] = {}
    for f in [*tenable, *defender]:
        item = items.get(f.key)
        if item is None:
            item = items[f.key] = PriorityItem(key=f.key, title=f.title, severity=f.severity)
        if severity_rank(f.severity) < severity_rank(item.severity):
            item.severity = f.severity
        item.cvss = _max(item.cvss, f.cvss)
        item.vpr = _max(item.vpr, f.vpr)
        item.exploit = item.exploit or f.exploit
        if f.source not in item.sources:
            item.sources.append(f.source)
        if f.plugin_id is not None and f.plugin_id not in item.plugin_ids:
            item.plugin_ids.append(f.plugin_id)
        if f.source == "tenable":
            item.title = f.title  # Tenable titles describe the fix better
        item.solution = item.solution or f.solution
        item.fixing_kbs = sorted({*item.fixing_kbs, *f.fixing_kbs})

    for item in items.values():
        points: float = SEVERITY_POINTS.get(item.severity, 0)
        reasons = [f"{item.severity} severity (+{points})"]
        if item.cvss is not None:
            cvss_points = min(item.cvss * 2, 20)
            points += cvss_points
            reasons.append(f"CVSS {item.cvss} (+{cvss_points:g})")
        if item.exploit:
            points += 15
            reasons.append("exploit available (+15)")
        if internet_exposed and "tenable" in item.sources:
            points += 10
            reasons.append("visible over the network on an internet-facing VM (+10)")
        if len(item.sources) > 1:
            points += 5
            reasons.append("found by both Tenable and Defender (+5)")
        item.score = round(points, 1)
        item.reasons = reasons

    ranked = sorted(items.values(), key=lambda i: (-i.score, severity_rank(i.severity), i.key))
    for n, item in enumerate(ranked, start=1):
        item.rank = n
    return ranked


def summary(items: list[PriorityItem]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for i in items:
        counts[i.severity] = counts.get(i.severity, 0) + 1
    return {"total": len(items), "by_severity": counts}
