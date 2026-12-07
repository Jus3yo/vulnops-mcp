"""Before / after comparison of findings: fixed, still open, new."""

from typing import Any

from vulnops_mcp.workflows.findings import Finding, severity_rank


def diff_findings(before: list[Finding], after: list[Finding]) -> dict[str, Any]:
    b = {f.key: f for f in before if f.severity not in ("info", "unknown")}
    a = {f.key: f for f in after if f.severity not in ("info", "unknown")}

    def listing(keys: set[str], pool: dict[str, Finding]) -> list[dict[str, Any]]:
        return [
            {"key": k, "title": pool[k].title, "severity": pool[k].severity}
            for k in sorted(keys, key=lambda k: (severity_rank(pool[k].severity), k))
        ]

    fixed, still, new = set(b) - set(a), set(b) & set(a), set(a) - set(b)
    return {
        "counts": {"fixed": len(fixed), "still_open": len(still), "new": len(new)},
        "fixed": listing(fixed, b),
        "still_open": listing(still, a),
        "new": listing(new, a),
    }


def diff_keys(before: list[str], after: list[Finding]) -> dict[str, Any]:
    """Defender keeps no history, so 'before' is the list of CVEs the user recorded."""
    current = {f.key: f for f in after}
    b = {k.strip().upper() for k in before if k.strip()}
    fixed, still, new = b - set(current), b & set(current), set(current) - b
    return {
        "counts": {"fixed": len(fixed), "still_open": len(still), "new": len(new)},
        "fixed": sorted(fixed),
        "still_open": sorted(still),
        "new": sorted(new),
    }
