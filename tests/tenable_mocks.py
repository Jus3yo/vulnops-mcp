"""respx routes for a fake Tenable account. All IDs, names and IPs are fictional."""

import json
from pathlib import Path
from typing import Any

import httpx
import respx

FIX = Path(__file__).parent / "fixtures" / "tenable"
TIO = "https://cloud.tenable.com"
BASIC_UUID = "731a8e52-3ea6-a291-ec0a-d2ff0619c19d7bd788d6be818b65"
EXPORT_UUID = "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"


def load(name: str) -> Any:
    return json.loads((FIX / name).read_text())


def mock_tenable(router: respx.MockRouter) -> None:
    router.get(f"{TIO}/scanners").mock(return_value=httpx.Response(200, json=load("scanners.json")))
    router.get(f"{TIO}/editor/scan/templates").mock(
        return_value=httpx.Response(200, json=load("templates.json"))
    )
    router.get(f"{TIO}/scans").mock(return_value=httpx.Response(200, json=load("scans.json")))
    router.get(f"{TIO}/scans/12").mock(
        return_value=httpx.Response(200, json=load("scan_details.json"))
    )
    router.get(f"{TIO}/editor/scan/12").mock(
        return_value=httpx.Response(200, json=load("scan_editor.json"))
    )
    router.get(f"{TIO}/scans/12/latest-status").mock(
        return_value=httpx.Response(200, json={"status": "running"})
    )
    router.get(f"{TIO}/scans/12/hosts/1").mock(
        return_value=httpx.Response(200, json=load("host_details.json"))
    )
    router.get(f"{TIO}/scans/12/hosts/1/plugins/97833").mock(
        return_value=httpx.Response(200, json=load("plugin_output.json"))
    )
