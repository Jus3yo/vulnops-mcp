"""respx routes for a fake Sentinel workspace. All IDs and names are fictional."""

import json
from pathlib import Path
from typing import Any

import httpx
import respx

from tests.fakes import FAKE_SUB_A, FAKE_WORKSPACE

FIX = Path(__file__).parent / "fixtures" / "sentinel"
LA = f"https://api.loganalytics.io/v1/workspaces/{FAKE_WORKSPACE}/query"
INCIDENTS = (
    f"https://management.azure.com/subscriptions/{FAKE_SUB_A}/resourceGroups/rg-sec/providers/"
    "Microsoft.OperationalInsights/workspaces/ws-lab/providers/Microsoft.SecurityInsights/incidents"
)
INC_ID = "55555555-5555-5555-5555-555555555555"
INC = f"{INCIDENTS}/{INC_ID}"


def load(name: str) -> Any:
    return json.loads((FIX / name).read_text())


def mock_sentinel(router: respx.MockRouter) -> None:
    router.post(LA).mock(return_value=httpx.Response(200, json=load("query.json")))
    router.get(INCIDENTS).mock(return_value=httpx.Response(200, json=load("incidents.json")))
    router.get(INC).mock(return_value=httpx.Response(200, json=load("incident.json")))
    router.post(f"{INC}/alerts").mock(return_value=httpx.Response(200, json=load("alerts.json")))
    router.post(f"{INC}/entities").mock(
        return_value=httpx.Response(200, json=load("entities.json"))
    )
