"""Before / after comparison (task 7.4)."""

from vulnops_mcp.workflows.findings import Finding
from vulnops_mcp.workflows.verify import diff_findings, diff_keys


def f(key: str, severity: str = "high") -> Finding:
    return Finding(key=key, source="tenable", title=key, severity=severity)


def test_diff_findings() -> None:
    before = [f("CVE-1"), f("CVE-2", "critical"), f("tenable:1", "info")]
    after = [f("CVE-2", "critical"), f("CVE-3", "medium")]
    out = diff_findings(before, after)
    assert out["counts"] == {"fixed": 1, "still_open": 1, "new": 1}
    assert out["fixed"] == [{"key": "CVE-1", "title": "CVE-1", "severity": "high"}]
    assert out["still_open"][0]["key"] == "CVE-2"
    assert out["new"][0]["key"] == "CVE-3"


def test_diff_keys_normalises_input() -> None:
    out = diff_keys([" cve-1 ", "CVE-2", ""], [f("CVE-2"), f("CVE-3")])
    assert out == {
        "counts": {"fixed": 1, "still_open": 1, "new": 1},
        "fixed": ["CVE-1"],
        "still_open": ["CVE-2"],
        "new": ["CVE-3"],
    }
