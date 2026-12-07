import json

import httpx
import pytest
import respx

from tests.tenable_mocks import BASIC_UUID, EXPORT_UUID, TIO, load, mock_tenable
from vulnops_mcp.clients.tenable import (
    TenableClient,
    severity_name,
    split_targets,
    validate_id,
    validate_uuid,
)
from vulnops_mcp.errors import AuthError, UpstreamError

KEYS = {"X-ApiKeys": "accessKey=a;secretKey=b"}


def client() -> TenableClient:
    return TenableClient.from_headers(TIO, KEYS)


@respx.mock
async def test_reads_send_api_keys_and_parse() -> None:
    mock_tenable(respx.mock)
    c = client()
    scanners = await c.list_scanners()
    assert respx.calls.last.request.headers["X-ApiKeys"] == "accessKey=a;secretKey=b"
    assert [s.id for s in scanners] == [1, 7]
    templates = await c.list_templates()
    assert [t.name for t in templates] == ["basic", "advanced"]  # entry without uuid dropped
    scans = await c.list_scans()
    assert [s.id for s in scans] == [11, 12]
    assert await c.scan_status(12) == "running"
    details = await c.scan_details(12)
    assert details.targets == ["10.0.0.4"]
    assert details.vulnerabilities[1].severity == "critical"
    host = await c.host_details(12, 1)
    assert host["ip"] == "10.0.0.4" and len(host["vulnerabilities"]) == 3
    finding = await c.plugin_output(12, 1, 97833)
    await c.aclose()
    assert finding["cves"] == ["CVE-2017-0143", "CVE-2017-0144"]
    assert finding["solution"].startswith("Apply the updates")
    assert finding["outputs"] == [{"output": "SMBv1 is enabled", "ports": ["445 / tcp / cifs"]}]


@respx.mock
async def test_plugin_output_tolerates_sparse_body_and_single_ref() -> None:
    respx.get(f"{TIO}/scans/1/hosts/2/plugins/3").mock(
        return_value=httpx.Response(
            200,
            json={
                "info": {
                    "plugindescription": {
                        "pluginattributes": {
                            "plugin_name": "x",
                            "ref_information": {
                                "ref": {"name": "CVE", "values": {"value": "CVE-1"}}
                            },
                        }
                    }
                }
            },
        )
    )
    out = await client().plugin_output(1, 2, 3)
    assert out["plugin_name"] == "x" and out["cves"] == ["CVE-1"] and out["outputs"] == []


@respx.mock
async def test_scan_status_missing_and_empty_lists() -> None:
    respx.get(f"{TIO}/scans/5/latest-status").mock(return_value=httpx.Response(200, json={}))
    respx.get(f"{TIO}/scans/5").mock(return_value=httpx.Response(200, json={}))
    c = client()
    assert await c.scan_status(5) is None
    details = await c.scan_details(5)
    assert details.targets == [] and details.hosts == []


@respx.mock
async def test_exports() -> None:
    start = respx.post(f"{TIO}/vulns/export").mock(
        return_value=httpx.Response(200, json={"export_uuid": EXPORT_UUID})
    )
    respx.get(f"{TIO}/vulns/export/{EXPORT_UUID}/status").mock(
        return_value=httpx.Response(200, json={"status": "FINISHED", "chunks_available": [1]})
    )
    respx.get(f"{TIO}/vulns/export/{EXPORT_UUID}/chunks/1").mock(
        return_value=httpx.Response(200, json=load("export_chunk.json"))
    )
    c = client()
    assert await c.start_vuln_export({"severity": ["high"]}) == EXPORT_UUID
    assert json.loads(start.calls.last.request.content) == {
        "num_assets": 50,
        "filters": {"severity": ["high"]},
    }
    assert await c.vuln_export_status(EXPORT_UUID) == {
        "status": "FINISHED",
        "chunks_available": [1],
    }
    assert len(await c.vuln_export_chunk(EXPORT_UUID, 1)) == 3


@respx.mock
async def test_create_and_launch_bodies_and_no_retry() -> None:
    create = respx.post(f"{TIO}/scans").mock(
        return_value=httpx.Response(200, json={"scan": {"id": 99, "uuid": "u", "name": "n"}})
    )
    launch = respx.post(f"{TIO}/scans/99/launch").mock(
        side_effect=[httpx.Response(503, json={"error": "busy"})]
    )
    c = client()
    out = await c.create_scan("n", BASIC_UUID, ["10.0.0.4", "10.0.0.5"], 7)
    assert out == {"scan_id": 99, "scan_uuid": "u", "name": "n"}
    assert json.loads(create.calls.last.request.content) == {
        "uuid": BASIC_UUID,
        "settings": {
            "name": "n",
            "text_targets": "10.0.0.4,10.0.0.5",
            "enabled": False,
            "scanner_id": 7,
        },
    }
    await c.create_scan("n", BASIC_UUID, ["10.0.0.4"], None)
    assert "scanner_id" not in json.loads(create.calls.last.request.content)["settings"]
    with pytest.raises(UpstreamError, match="busy"):
        await c.launch_scan(99)
    assert launch.call_count == 1


@respx.mock
async def test_launch_returns_instance_uuid() -> None:
    respx.post(f"{TIO}/scans/3/launch").mock(
        return_value=httpx.Response(200, json={"scan_uuid": "inst-1"})
    )
    assert await client().launch_scan(3) == {"scan_id": 3, "scan_instance_uuid": "inst-1"}


@respx.mock
async def test_bad_keys_error_is_verbatim() -> None:
    respx.get(f"{TIO}/scanners").mock(
        return_value=httpx.Response(401, json={"error": "Invalid Credentials"})
    )
    with pytest.raises(AuthError, match="Invalid Credentials"):
        await client().list_scanners()


def test_helpers() -> None:
    assert severity_name(4) == "critical"
    assert severity_name("2") == "medium"
    assert severity_name(9) == "unknown"
    assert severity_name("High") == "high"
    assert severity_name(None) == "unknown"
    assert split_targets("10.0.0.4, 10.0.0.5\n10.0.0.6") == ["10.0.0.4", "10.0.0.5", "10.0.0.6"]
    assert split_targets(None) == []
    with pytest.raises(ValueError, match="Invalid export_uuid"):
        validate_uuid("../x", "export_uuid")
    with pytest.raises(ValueError, match="Invalid scan_id"):
        validate_id(-1, "scan_id")


@respx.mock
async def test_configured_targets_from_editor() -> None:
    respx.get(f"{TIO}/editor/scan/4").mock(
        return_value=httpx.Response(
            200,
            json={
                "settings": [
                    {"id": "text_targets", "value": "10.0.0.4, 10.0.0.5"},
                    {"inputs": [{"id": "text_targets", "default": "10.0.0.4"}]},
                    {"id": "text_targets", "default": 5},
                ]
            },
        )
    )
    assert await client().configured_targets(4) == ["10.0.0.4", "10.0.0.5"]


@respx.mock
async def test_history_id_selects_an_earlier_run() -> None:
    mock_tenable(respx.mock)
    body = load("scan_details.json")
    body["history"] = [
        {"history_id": 5, "status": "completed", "creation_date": 1, "last_modification_date": 2},
        {"status": "aborted"},  # no id: dropped
    ]
    respx.get(f"{TIO}/scans/12").mock(return_value=httpx.Response(200, json=body))
    c = client()
    details = await c.scan_details(12, history_id=5)
    assert respx.calls.last.request.url.params["history_id"] == "5"
    assert details.history == [
        {"history_id": 5, "status": "completed", "created": 1, "modified": 2}
    ]
    await c.host_details(12, 1, history_id=5)
    assert respx.calls.last.request.url.params["history_id"] == "5"
    await c.plugin_output(12, 1, 97833, history_id=5)
    assert respx.calls.last.request.url.params["history_id"] == "5"
    await c.scan_details(12)
    assert "history_id" not in respx.calls.last.request.url.params
    with pytest.raises(ValueError, match="Invalid history_id"):
        await c.scan_details(12, history_id=-1)
    await c.aclose()
