"""Tenable Vulnerability Management (tenable.io) client.

Authenticates with the operator's own API keys (``X-ApiKeys`` header) and only talks to
``TENABLE_BASE_URL``. No MCP imports here: this module only knows HTTP and data models.
"""

import re
from typing import Any

from pydantic import BaseModel, Field

from vulnops_mcp.clients.base import ApiClient, HeaderFactory

# Tenable severity numbers in scan results.
SEVERITY_NAMES = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}
EXPORT_SEVERITIES = ("info", "low", "medium", "high", "critical")
_UUID_RE = re.compile(r"^[0-9a-fA-F-]{20,64}$")


def severity_name(value: Any) -> str:
    try:
        return SEVERITY_NAMES.get(int(value), "unknown")
    except (TypeError, ValueError):
        return str(value).lower() if value is not None else "unknown"


def validate_uuid(value: str, what: str) -> str:
    if not _UUID_RE.match(value):
        raise ValueError(f"Invalid {what}: {value!r}")
    return value


def validate_id(value: int, what: str) -> int:
    if value < 0:
        raise ValueError(f"Invalid {what}: {value}")
    return value


class Scanner(BaseModel):
    id: int | None = None
    uuid: str | None = None
    name: str | None = None
    type: str | None = None
    status: str | None = None


class ScanTemplate(BaseModel):
    uuid: str
    name: str | None = None
    title: str | None = None
    description: str | None = None
    cloud_only: bool | None = None


class ScanSummary(BaseModel):
    id: int
    uuid: str | None = None
    name: str | None = None
    status: str | None = None
    enabled: bool | None = None
    last_modified: int | None = None


class ScanHost(BaseModel):
    host_id: int
    hostname: str | None = None
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class ScanVuln(BaseModel):
    plugin_id: int
    plugin_name: str | None = None
    plugin_family: str | None = None
    severity: str
    count: int = 0


class ScanDetails(BaseModel):
    id: int
    name: str | None = None
    status: str | None = None
    targets: list[str] = Field(default_factory=list)
    scan_start: int | None = None
    scan_end: int | None = None
    host_count: int | None = None
    hosts: list[ScanHost] = Field(default_factory=list)
    vulnerabilities: list[ScanVuln] = Field(default_factory=list)
    # Past runs of this scan (newest last as Tenable returns them): history_id, status, time.
    history: list[dict[str, Any]] = Field(default_factory=list)


def split_targets(text: str | None) -> list[str]:
    """Tenable stores targets as one string separated by commas, spaces or newlines."""
    return [t for t in re.split(r"[,\s]+", text or "") if t]


def _history(history_id: int | None) -> dict[str, Any] | None:
    return {"history_id": validate_id(history_id, "history_id")} if history_id is not None else None


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


class TenableClient:
    def __init__(self, api: ApiClient) -> None:
        self._api = api

    @classmethod
    def from_headers(cls, base_url: str, headers: dict[str, str], **kwargs: Any) -> "TenableClient":
        async def factory() -> dict[str, str]:
            return headers

        hf: HeaderFactory = factory
        return cls(ApiClient("tenable", base_url, hf, **kwargs))

    async def aclose(self) -> None:
        await self._api.aclose()

    # ---- reads --------------------------------------------------------------------

    async def list_scanners(self) -> list[Scanner]:
        body = await self._api.get("/scanners")
        return [
            Scanner(
                id=s.get("id"),
                uuid=s.get("uuid"),
                name=s.get("name"),
                type=s.get("type"),
                status=s.get("status"),
            )
            for s in body.get("scanners") or []
        ]

    async def list_templates(self) -> list[ScanTemplate]:
        body = await self._api.get("/editor/scan/templates")
        return [
            ScanTemplate(
                uuid=t["uuid"],
                name=t.get("name"),
                title=t.get("title"),
                description=t.get("desc"),
                cloud_only=t.get("cloud_only"),
            )
            for t in body.get("templates") or []
            if t.get("uuid")
        ]

    async def list_scans(self) -> list[ScanSummary]:
        body = await self._api.get("/scans")
        return [
            ScanSummary(
                id=s["id"],
                uuid=s.get("uuid"),
                name=s.get("name"),
                status=s.get("status"),
                enabled=s.get("enabled"),
                last_modified=s.get("last_modification_date"),
            )
            for s in body.get("scans") or []
            if s.get("id") is not None
        ]

    async def scan_status(self, scan_id: int) -> str | None:
        body = await self._api.get(f"/scans/{validate_id(scan_id, 'scan_id')}/latest-status")
        status = body.get("status")
        return str(status) if status is not None else None

    async def configured_targets(self, scan_id: int) -> list[str]:
        """The targets saved in a scan's configuration.

        ``GET /scans/{id}`` only reports targets after a scan has run, so a new scan looks
        empty there. The scan editor (``GET /editor/scan/{id}``) holds the configured
        ``text_targets`` input; its value is in ``default`` (or ``value``)."""
        body = await self._api.get(f"/editor/scan/{validate_id(scan_id, 'scan_id')}")
        found: list[str] = []

        def walk(node: Any) -> None:
            if isinstance(node, dict):
                if node.get("id") == "text_targets":
                    value = node.get("default") or node.get("value")
                    if isinstance(value, str):
                        found.extend(split_targets(value))
                for child in node.values():
                    walk(child)
            elif isinstance(node, list):
                for child in node:
                    walk(child)

        walk(body)
        return list(dict.fromkeys(found))

    async def scan_details(self, scan_id: int, history_id: int | None = None) -> ScanDetails:
        body = await self._api.get(
            f"/scans/{validate_id(scan_id, 'scan_id')}", params=_history(history_id)
        )
        info = body.get("info") or {}
        return ScanDetails(
            id=scan_id,
            name=info.get("name"),
            status=info.get("status"),
            targets=split_targets(info.get("targets")),
            scan_start=info.get("scan_start"),
            scan_end=info.get("scan_end"),
            host_count=info.get("hostcount"),
            hosts=[
                ScanHost(
                    host_id=h["host_id"],
                    hostname=h.get("hostname"),
                    critical=_int(h.get("critical")),
                    high=_int(h.get("high")),
                    medium=_int(h.get("medium")),
                    low=_int(h.get("low")),
                    info=_int(h.get("info")),
                )
                for h in body.get("hosts") or []
                if h.get("host_id") is not None
            ],
            vulnerabilities=[
                ScanVuln(
                    plugin_id=v["plugin_id"],
                    plugin_name=v.get("plugin_name"),
                    plugin_family=v.get("plugin_family"),
                    severity=severity_name(v.get("severity")),
                    count=_int(v.get("count")),
                )
                for v in body.get("vulnerabilities") or []
                if v.get("plugin_id") is not None
            ],
            history=[
                {
                    "history_id": h.get("history_id"),
                    "status": h.get("status"),
                    "created": h.get("creation_date"),
                    "modified": h.get("last_modification_date"),
                }
                for h in body.get("history") or []
                if h.get("history_id") is not None
            ],
        )

    async def host_details(
        self, scan_id: int, host_id: int, history_id: int | None = None
    ) -> dict[str, Any]:
        body = await self._api.get(
            f"/scans/{validate_id(scan_id, 'scan_id')}/hosts/{validate_id(host_id, 'host_id')}",
            params=_history(history_id),
        )
        info = body.get("info") or {}
        return {
            "host_id": host_id,
            "ip": info.get("host-ip"),
            "fqdn": info.get("host-fqdn"),
            "netbios": info.get("netbios-name"),
            "operating_system": info.get("operating-system"),
            "host_start": info.get("host_start"),
            "host_end": info.get("host_end"),
            "vulnerabilities": [
                ScanVuln(
                    plugin_id=v["plugin_id"],
                    plugin_name=v.get("plugin_name"),
                    plugin_family=v.get("plugin_family"),
                    severity=severity_name(v.get("severity")),
                    count=_int(v.get("count")),
                ).model_dump()
                for v in body.get("vulnerabilities") or []
                if v.get("plugin_id") is not None
            ],
        }

    async def plugin_output(
        self, scan_id: int, host_id: int, plugin_id: int, history_id: int | None = None
    ) -> dict[str, Any]:
        """One finding on one host: description, solution, risk and the plugin output."""
        body = await self._api.get(
            f"/scans/{validate_id(scan_id, 'scan_id')}/hosts/{validate_id(host_id, 'host_id')}"
            f"/plugins/{validate_id(plugin_id, 'plugin_id')}",
            params=_history(history_id),
        )
        desc = (body.get("info") or {}).get("plugindescription") or {}
        attrs = desc.get("pluginattributes") or {}
        risk = attrs.get("risk_information") or {}
        refs = (attrs.get("ref_information") or {}).get("ref") or []
        cves: list[str] = []
        for ref in refs if isinstance(refs, list) else [refs]:
            if isinstance(ref, dict) and str(ref.get("name", "")).lower() == "cve":
                values = (ref.get("values") or {}).get("value") or []
                cves.extend(values if isinstance(values, list) else [values])
        return {
            "plugin_id": plugin_id,
            "plugin_name": desc.get("pluginname") or attrs.get("plugin_name"),
            "severity": severity_name(desc.get("severity")),
            "risk_factor": risk.get("risk_factor"),
            "cvss3_base_score": risk.get("cvss3_base_score"),
            "cves": cves,
            "synopsis": attrs.get("synopsis"),
            "description": attrs.get("description"),
            "solution": attrs.get("solution"),
            "outputs": [
                {"output": o.get("plugin_output"), "ports": list((o.get("ports") or {}).keys())}
                for o in body.get("outputs") or []
            ],
        }

    # ---- exports (read-only data, but asynchronous jobs) --------------------------

    async def start_vuln_export(self, filters: dict[str, Any], num_assets: int = 50) -> str:
        body = await self._api.post(
            "/vulns/export", json={"num_assets": num_assets, "filters": filters}
        )
        return str(body["export_uuid"])

    async def vuln_export_status(self, export_uuid: str) -> dict[str, Any]:
        body = await self._api.get(
            f"/vulns/export/{validate_uuid(export_uuid, 'export_uuid')}/status"
        )
        return {
            "status": body.get("status"),
            "chunks_available": [int(c) for c in body.get("chunks_available") or []],
        }

    async def vuln_export_chunk(self, export_uuid: str, chunk_id: int) -> list[dict[str, Any]]:
        body = await self._api.get(
            f"/vulns/export/{validate_uuid(export_uuid, 'export_uuid')}"
            f"/chunks/{validate_id(chunk_id, 'chunk_id')}"
        )
        return list(body or [])

    # ---- writes (callers must have passed the approval gate; never retried) ---------

    async def create_scan(
        self, name: str, template_uuid: str, targets: list[str], scanner_id: int | None
    ) -> dict[str, Any]:
        settings: dict[str, Any] = {
            "name": name,
            "text_targets": ",".join(targets),
            "enabled": False,  # no schedule: launching is a separate approved step
        }
        if scanner_id is not None:
            settings["scanner_id"] = scanner_id
        body = await self._api.post(
            "/scans",
            json={"uuid": validate_uuid(template_uuid, "template uuid"), "settings": settings},
        )
        scan = body.get("scan") or {}
        return {"scan_id": scan.get("id"), "scan_uuid": scan.get("uuid"), "name": scan.get("name")}

    async def launch_scan(self, scan_id: int) -> dict[str, Any]:
        body = await self._api.post(f"/scans/{validate_id(scan_id, 'scan_id')}/launch")
        return {"scan_id": scan_id, "scan_instance_uuid": (body or {}).get("scan_uuid")}
