"""Priority scoring (task 7.2)."""

from vulnops_mcp.workflows.findings import Finding
from vulnops_mcp.workflows.prioritize import prioritize, summary


def test_score_parts_and_merge() -> None:
    tenable = [
        Finding(
            key="CVE-1",
            source="tenable",
            title="Tenable title",
            severity="high",
            cvss=7.0,
            plugin_id=10,
            solution="Patch it",
        ),
        Finding(key="tenable:20", source="tenable", title="Cert", severity="medium", plugin_id=20),
    ]
    defender = [
        Finding(
            key="CVE-1", source="defender", title="Def", severity="critical", cvss=9.8, exploit=True
        ),
        Finding(key="CVE-2", source="defender", title="Low one", severity="low"),
    ]
    items = prioritize(tenable, defender, internet_exposed=True)
    top = items[0]
    assert top.key == "CVE-1" and top.rank == 1
    assert top.severity == "critical" and top.cvss == 9.8 and top.exploit
    assert top.title == "Tenable title" and top.solution == "Patch it"
    assert top.sources == ["tenable", "defender"] and top.plugin_ids == [10]
    # 40 critical + 19.6 CVSS + 15 exploit + 10 exposed + 5 both
    assert top.score == 89.6
    assert len(top.reasons) == 5
    cert = next(i for i in items if i.key == "tenable:20")
    assert cert.score == 30  # 20 medium + 10 exposed
    assert [i.rank for i in items] == [1, 2, 3]
    assert items[-1].key == "CVE-2" and items[-1].score == 10


def test_not_exposed_and_cvss_capped() -> None:
    items = prioritize(
        [Finding(key="CVE-9", source="tenable", title="x", severity="unknown", cvss=11.0)],
        [],
        internet_exposed=False,
    )
    assert items[0].score == 20  # unknown severity 0 + CVSS capped at 20, no exposure points


def test_summary() -> None:
    items = prioritize(
        [],
        [
            Finding(key="CVE-1", source="defender", title="a", severity="high"),
            Finding(key="CVE-2", source="defender", title="b", severity="high"),
        ],
        internet_exposed=False,
    )
    assert summary(items) == {"total": 2, "by_severity": {"high": 2}}
