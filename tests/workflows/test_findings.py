"""Finding normalisation (task 7.1)."""

from vulnops_mcp.workflows.findings import (
    defender_findings,
    norm_severity,
    severity_rank,
    tenable_findings,
)


def test_norm_severity() -> None:
    assert norm_severity("High") == "high"
    assert norm_severity(" Informational ") == "info"
    assert norm_severity("none") == "info"
    assert norm_severity(None) == "unknown"
    assert norm_severity("weird") == "unknown"


def test_severity_rank_orders_unknown_last() -> None:
    assert severity_rank("critical") < severity_rank("low") < severity_rank("unknown")


def test_tenable_findings_one_per_cve_and_skips_info() -> None:
    vulns = [
        {"plugin_id": 97833, "plugin_name": "MS17-010", "severity": "critical"},
        {"plugin_id": 51192, "plugin_name": "Untrusted cert", "severity": "medium"},
        {"plugin_id": 19506, "plugin_name": "Scan info", "severity": "info"},
    ]
    details = {
        97833: {
            "cves": ["cve-2017-0144", "CVE-2017-0143"],
            "cvss3_base_score": "8.1",
            "exploit_available": True,
            "solution": "Disable SMBv1.",
        },
        51192: {"cvss3_base_score": "", "cves": []},
    }
    found = tenable_findings(vulns, details)
    assert [f.key for f in found] == ["CVE-2017-0143", "CVE-2017-0144", "tenable:51192"]
    assert found[0].cvss == 8.1 and found[0].exploit and found[0].plugin_id == 97833
    assert found[0].solution == "Disable SMBv1."
    assert found[2].cvss is None and found[2].cves == []


def test_tenable_findings_without_details_and_bad_score() -> None:
    found = tenable_findings(
        [{"plugin_id": 1, "severity": "high"}], {1: {"cvss3_base_score": "n/a"}}
    )
    assert found[0].title == "Plugin 1" and found[0].cvss is None


def test_defender_findings() -> None:
    found = defender_findings(
        [
            {"cve": "cve-2024-0001", "name": "A", "severity": "High", "cvss_v3": 7.5},
            {"cve": "TVM-123", "severity": "Low", "exploit_in_kit": True},
            {"cve": None, "name": "no id"},
        ]
    )
    assert [f.key for f in found] == ["CVE-2024-0001", "defender:TVM-123"]
    assert found[0].cves == ["CVE-2024-0001"] and found[0].cvss == 7.5
    assert found[1].cves == [] and found[1].exploit and found[1].title == "TVM-123"
    assert found[0].fixing_kbs == []
    linked = defender_findings([{"cve": "CVE-1"}], {"CVE-1": ["5099999"]})
    assert linked[0].fixing_kbs == ["5099999"]
