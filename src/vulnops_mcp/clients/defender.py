"""Microsoft Defender for Endpoint client (direct API, operator's ``az login`` token).

Only talks to ``DEFENDER_BASE_URL``; ``@odata.nextLink`` is followed only to that host.
No MCP imports here: this module only knows HTTP and data models.
"""

import re
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from vulnops_mcp import auth
from vulnops_mcp.clients.azure_compute import parse_resource_id
from vulnops_mcp.clients.base import ApiClient, HeaderFactory
from vulnops_mcp.errors import NEXT_LINK_HINT, UpstreamError

_MACHINE_ID_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_GUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")
SCAN_TYPES = ("Quick", "Full")
ISOLATION_TYPES = ("Full", "Selective")
MAX_PAGES = 20


def validate_machine_id(value: str) -> str:
    if not _MACHINE_ID_RE.match(value):
        raise ValueError(f"Invalid Defender machine id: {value!r}")
    return value


def normalize_kb(value: Any) -> str | None:
    """'KB5034122', '5034122' or 5034122 -> '5034122'; anything else -> None."""
    digits = re.sub(r"(?i)^kb", "", str(value or "").strip())
    return digits if digits.isdigit() else None


def validate_action_id(value: str) -> str:
    if not _GUID_RE.match(value):
        raise ValueError(f"Invalid machine action id: {value!r}")
    return value


class Machine(BaseModel):
    id: str
    computer_dns_name: str | None = None
    os_platform: str | None = None
    os_version: str | None = None
    health_status: str | None = None
    onboarding_status: str | None = None
    risk_score: str | None = None
    exposure_level: str | None = None
    last_seen: str | None = None
    last_ip: str | None = None
    last_external_ip: str | None = None
    tags: list[str] = Field(default_factory=list)
    azure_resource_id: str | None = None
    azure_subscription_id: str | None = None
    azure_resource_group: str | None = None
    azure_vm_name: str | None = None

    @property
    def short_name(self) -> str:
        return (self.computer_dns_name or "").split(".")[0].lower()


def machine_from_api(raw: dict[str, Any]) -> Machine:
    meta = raw.get("vmMetadata") or {}
    resource_id = meta.get("resourceId")
    ids = parse_resource_id(resource_id) if resource_id else {}
    return Machine(
        id=raw["id"],
        computer_dns_name=raw.get("computerDnsName"),
        os_platform=raw.get("osPlatform"),
        os_version=raw.get("osVersion"),
        health_status=raw.get("healthStatus"),
        onboarding_status=raw.get("onboardingStatus"),
        risk_score=raw.get("riskScore"),
        exposure_level=raw.get("exposureLevel"),
        last_seen=raw.get("lastSeen"),
        last_ip=raw.get("lastIpAddress"),
        last_external_ip=raw.get("lastExternalIpAddress"),
        tags=[str(t) for t in raw.get("machineTags") or []],
        azure_resource_id=resource_id,
        azure_subscription_id=ids.get("subscriptions") or meta.get("subscriptionId"),
        azure_resource_group=ids.get("resourcegroups"),
        azure_vm_name=ids.get("virtualmachines"),
    )


def _vulnerability(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "cve": raw.get("id"),
        "name": raw.get("name"),
        "severity": raw.get("severity"),
        "cvss_v3": raw.get("cvssV3"),
        "public_exploit": raw.get("publicExploit"),
        "exploit_verified": raw.get("exploitVerified"),
        "exploit_in_kit": raw.get("exploitInKit"),
        "published_on": raw.get("publishedOn"),
        "description": raw.get("description"),
    }


def _software(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": raw.get("id"),
        "name": raw.get("name"),
        "vendor": raw.get("vendor"),
        "weaknesses": raw.get("weaknesses") or 0,
        "public_exploit": raw.get("publicExploit"),
        "active_alert": raw.get("activeAlert"),
        "impact_score": raw.get("impactScore"),
    }


def _recommendation(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": raw.get("id"),
        "recommendation": raw.get("recommendationName"),
        "product": raw.get("productName"),
        "vendor": raw.get("vendor"),
        "category": raw.get("recommendationCategory"),
        "remediation_type": raw.get("remediationType"),
        "recommended_version": raw.get("recommendedVersion"),
        "severity_score": raw.get("severityScore"),
        "weaknesses": raw.get("weaknesses"),
        "public_exploit": raw.get("publicExploit"),
        "active_alert": raw.get("activeAlert"),
        "status": raw.get("status"),
    }


def machine_action(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "action_id": raw.get("id"),
        "type": raw.get("type"),
        "status": raw.get("status"),
        "machine_id": raw.get("machineId"),
        "computer_dns_name": raw.get("computerDnsName"),
        "requestor": raw.get("requestor"),
        "comment": raw.get("requestorComment"),
        "created": raw.get("creationDateTimeUtc"),
        "updated": raw.get("lastUpdateDateTimeUtc"),
    }


class DefenderClient:
    def __init__(self, api: ApiClient, base_url: str) -> None:
        self._api = api
        self._host = urlparse(base_url).hostname

    @classmethod
    def from_tokens(
        cls, tokens: auth.TokenProvider, base_url: str, **kwargs: Any
    ) -> "DefenderClient":
        async def headers() -> dict[str, str]:
            return {"Authorization": f"Bearer {await tokens.get_token(auth.DEFENDER_SCOPE)}"}

        factory: HeaderFactory = headers
        return cls(ApiClient("defender", base_url, factory, **kwargs), base_url)

    async def aclose(self) -> None:
        await self._api.aclose()

    async def _get_all(self, path: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        body = await self._api.get(path)
        for _ in range(MAX_PAGES):
            items.extend(body.get("value") or [])
            next_link = body.get("@odata.nextLink")
            if not next_link:
                break
            if urlparse(next_link).hostname != self._host:
                raise UpstreamError(
                    f"Refusing to follow nextLink to {next_link}",
                    service="defender",
                    hint=NEXT_LINK_HINT,
                )
            body = await self._api.get(next_link)
        return items

    # ---- reads --------------------------------------------------------------------

    async def list_machines(self) -> list[Machine]:
        return [machine_from_api(m) for m in await self._get_all("/api/machines") if m.get("id")]

    async def get_machine(self, machine_id: str) -> Machine:
        return machine_from_api(
            await self._api.get(f"/api/machines/{validate_machine_id(machine_id)}")
        )

    async def machine_vulnerabilities(self, machine_id: str) -> list[dict[str, Any]]:
        raw = await self._get_all(
            f"/api/machines/{validate_machine_id(machine_id)}/vulnerabilities"
        )
        return [_vulnerability(v) for v in raw]

    async def fixing_kbs(self, machine_id: str) -> dict[str, list[str]]:
        """CVE -> the KB numbers Defender says fix it on this machine (digits only).
        CVEs with no known fixing KB are left out."""
        mid = validate_machine_id(machine_id)
        raw = await self._get_all(
            f"/api/vulnerabilities/machinesVulnerabilities?$filter=machineId eq '{mid}'"
        )
        out: dict[str, set[str]] = {}
        for row in raw:
            cve = str(row.get("cveId") or "").upper()
            kb = normalize_kb(row.get("fixingKbId"))
            if cve and kb:
                out.setdefault(cve, set()).add(kb)
        return {cve: sorted(kbs) for cve, kbs in out.items()}

    async def machine_software(self, machine_id: str) -> list[dict[str, Any]]:
        raw = await self._get_all(f"/api/machines/{validate_machine_id(machine_id)}/software")
        return [_software(s) for s in raw]

    async def machine_recommendations(self, machine_id: str) -> list[dict[str, Any]]:
        raw = await self._get_all(
            f"/api/machines/{validate_machine_id(machine_id)}/recommendations"
        )
        return [_recommendation(r) for r in raw]

    async def advanced_hunting(self, query: str) -> dict[str, Any]:
        """Run a KQL query. KQL cannot change data, so this is a read (and safe to retry)."""
        body = await self._api.post("/api/advancedqueries/run", json={"Query": query}, retry=True)
        return {
            "columns": [c.get("Name") for c in body.get("Schema") or []],
            "rows": list(body.get("Results") or []),
        }

    async def get_machine_action(self, action_id: str) -> dict[str, Any]:
        return machine_action(
            await self._api.get(f"/api/machineactions/{validate_action_id(action_id)}")
        )

    # ---- writes (callers must have passed the approval gate; never retried) ---------

    async def run_av_scan(self, machine_id: str, scan_type: str, comment: str) -> dict[str, Any]:
        if scan_type not in SCAN_TYPES:
            raise ValueError(f"scan_type must be one of {', '.join(SCAN_TYPES)}")
        body = await self._api.post(
            f"/api/machines/{validate_machine_id(machine_id)}/runAntiVirusScan",
            json={"Comment": comment, "ScanType": scan_type},
        )
        return machine_action(body)

    async def isolate(self, machine_id: str, isolation_type: str, comment: str) -> dict[str, Any]:
        if isolation_type not in ISOLATION_TYPES:
            raise ValueError(f"isolation_type must be one of {', '.join(ISOLATION_TYPES)}")
        body = await self._api.post(
            f"/api/machines/{validate_machine_id(machine_id)}/isolate",
            json={"Comment": comment, "IsolationType": isolation_type},
        )
        return machine_action(body)

    async def unisolate(self, machine_id: str, comment: str) -> dict[str, Any]:
        body = await self._api.post(
            f"/api/machines/{validate_machine_id(machine_id)}/unisolate",
            json={"Comment": comment},
        )
        return machine_action(body)
