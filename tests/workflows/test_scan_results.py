from tests.tenable_mocks import load
from vulnops_mcp.clients.tenable import ScanDetails, ScanHost, ScanVuln
from vulnops_mcp.workflows.scan_results import shape_export_vuln, sort_export_vulns, summarize_scan


def details() -> ScanDetails:
    return ScanDetails(
        id=12,
        name="lab scan",
        hosts=[ScanHost(host_id=2, medium=1), ScanHost(host_id=1, critical=1, high=2)],
        vulnerabilities=[
            ScanVuln(plugin_id=1, severity="info", count=5),
            ScanVuln(plugin_id=2, severity="critical", count=1),
            ScanVuln(plugin_id=3, severity="medium", count=3),
            ScanVuln(plugin_id=4, severity="medium", count=7),
            ScanVuln(plugin_id=5, severity="weird", count=1),
        ],
    )


def test_summary_orders_and_counts() -> None:
    out = summarize_scan(details())
    assert out["counts_by_severity"] == {
        "critical": 1,
        "high": 0,
        "medium": 10,
        "low": 0,
        "info": 5,
    }
    assert [h["host_id"] for h in out["hosts"]] == [1, 2]
    assert [f["plugin_id"] for f in out["findings"]] == [2, 4, 3, 1, 5]
    assert out["more"] is False


def test_summary_paging() -> None:
    out = summarize_scan(details(), limit=2, offset=1)
    assert [f["plugin_id"] for f in out["findings"]] == [4, 3]
    assert out["returned"] == 2 and out["more"] is True and out["total_findings"] == 5


def test_export_shape_and_sort() -> None:
    shaped = [shape_export_vuln(v) for v in load("export_chunk.json")]
    assert shaped[1]["hostname"] == "vm-web-01.internal.example"
    assert shaped[1]["cves"] == ["CVE-2017-0144"] and shaped[1]["vpr_score"] == 9.0
    assert shaped[2]["severity"] == "unknown"
    assert [v["plugin_id"] for v in sort_export_vulns(shaped)] == [97833, 104743, 5]
