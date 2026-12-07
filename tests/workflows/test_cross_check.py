"""Tenable vs Defender comparison (task 7.1)."""

from vulnops_mcp.workflows.cross_check import cross_check
from vulnops_mcp.workflows.findings import Finding


def f(key: str, source: str, severity: str = "high", title: str = "") -> Finding:
    return Finding(key=key, source=source, title=title or key, severity=severity)


def test_cross_check_buckets_and_counts() -> None:
    tenable = [
        f("CVE-1", "tenable", "medium"),
        f("CVE-1", "tenable", "critical"),  # duplicate key keeps the worst severity
        f("CVE-2", "tenable", "low"),
        f("tenable:51192", "tenable", "medium"),
    ]
    defender = [f("CVE-1", "defender"), f("CVE-3", "defender", "critical"), f("CVE-4", "defender")]
    out = cross_check(tenable, defender)
    assert out["counts"] == {
        "both": 1,
        "tenable_only": 1,
        "defender_only": 2,
        "tenable_without_cve": 1,
    }
    assert out["both"] == [{"key": "CVE-1", "title": "CVE-1", "severity": "critical"}]
    assert [x["key"] for x in out["defender_only"]] == ["CVE-3", "CVE-4"]  # worst first
    assert out["tenable_without_cve"][0]["key"] == "tenable:51192"


def test_cross_check_empty() -> None:
    out = cross_check([], [])
    assert set(out["counts"].values()) == {0}
