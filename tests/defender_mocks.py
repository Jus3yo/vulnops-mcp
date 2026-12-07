"""respx routes for a fake Defender for Endpoint tenant. All IDs and names are fictional."""

import json
from pathlib import Path
from typing import Any

import httpx
import respx

FIX = Path(__file__).parent / "fixtures" / "defender"
MDE = "https://api.securitycenter.microsoft.com"
WEB_ID = "a" * 40
HONEYPOT_ID = "b" * 40
OTHER_ID = "c" * 40
ACTION_ID = "44444444-4444-4444-4444-444444444444"


def load(name: str) -> Any:
    return json.loads((FIX / name).read_text())


def mock_defender(router: respx.MockRouter) -> None:
    router.get(f"{MDE}/api/machines", params={"$skiptoken": "2"}).mock(
        return_value=httpx.Response(200, json=load("machines_page2.json"))
    )
    router.get(f"{MDE}/api/machines").mock(
        return_value=httpx.Response(200, json=load("machines_page1.json"))
    )
    router.get(f"{MDE}/api/machines/{WEB_ID}").mock(
        return_value=httpx.Response(200, json=load("machine_web.json"))
    )
    for part, fixture in (
        ("vulnerabilities", "vulnerabilities.json"),
        ("software", "software.json"),
        ("recommendations", "recommendations.json"),
    ):
        router.get(f"{MDE}/api/machines/{WEB_ID}/{part}").mock(
            return_value=httpx.Response(200, json=load(fixture))
        )
    router.get(f"{MDE}/api/vulnerabilities/machinesVulnerabilities").mock(
        return_value=httpx.Response(200, json=load("machine_vulnerabilities_kb.json"))
    )
    router.post(f"{MDE}/api/advancedqueries/run").mock(
        return_value=httpx.Response(200, json=load("hunting.json"))
    )
    router.get(f"{MDE}/api/machineactions/{ACTION_ID}").mock(
        return_value=httpx.Response(200, json=load("action.json"))
    )
