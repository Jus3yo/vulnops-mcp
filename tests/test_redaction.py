"""Redaction with realistic-looking secrets. Every value is fake and is put together at run
time, so no credential-shaped text sits in the repository (or trips the secrets scan)."""

import json
import logging
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from tests.fakes import fake_jwt
from vulnops_mcp.audit import AuditLog
from vulnops_mcp.clients.base import ApiClient
from vulnops_mcp.errors import UpstreamError
from vulnops_mcp.redaction import REDACTED, redact, redact_text
from vulnops_mcp.server import build_server
from vulnops_mcp.tools.registry import format_error

JWT = fake_jwt({"upn": "student@example.com", "aud": "https://management.azure.com"})
OPAQUE = "0.AX" + "k9Zq_" * 8
TENABLE_ACCESS = "a1b2c3d4" * 8
TENABLE_SECRET = "9f8e7d6c" * 8
CLIENT_SECRET = "Xy7" + "8Q~" + "aB3_dE-f.G" * 3 + "hij"
SIGNATURE = "kP9" + "xT%2Fq7" * 5 + "%3D"
ACCOUNT_KEY = "Zm9v" * 21 + "YQ=="
SAS_URL = (
    "https://labstorage.blob.core.windows.net/logs/run.txt"
    f"?sv=2024-11-04&se=2026-01-01T00%3A00%3A00Z&sr=b&sp=r&sig={SIGNATURE}"
)
OPERATION_URL = (
    "https://management.azure.com/subscriptions/x/providers/Microsoft.Compute/locations/y"
    f"/operations/z?api-version=2024-07-01&t=638&c=MIIabc&s={SIGNATURE}&h=abc"
)
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + "MIIEow" * 10 + "\n-----END RSA PRIVATE KEY-----"

CASES = [
    pytest.param(f"Authorization: Bearer {JWT}", JWT, id="bearer-jwt"),
    pytest.param(f"sent bearer {OPAQUE} to ARM", OPAQUE, id="bearer-opaque"),
    pytest.param(f"token was {JWT}", JWT, id="bare-jwt"),
    pytest.param(f"Basic {ACCOUNT_KEY}", ACCOUNT_KEY, id="basic"),
    pytest.param(
        f"X-ApiKeys: accessKey={TENABLE_ACCESS};secretKey={TENABLE_SECRET}",
        TENABLE_SECRET,
        id="tenable-header",
    ),
    pytest.param(f"key {TENABLE_ACCESS} is not valid", TENABLE_ACCESS, id="tenable-bare"),
    pytest.param(f"TENABLE_SECRET_KEY={TENABLE_SECRET}", TENABLE_SECRET, id="env-line"),
    pytest.param(f"secret {CLIENT_SECRET} expired", CLIENT_SECRET, id="client-secret-bare"),
    pytest.param(
        f"grant_type=client_credentials&client_secret={CLIENT_SECRET}&scope=x",
        CLIENT_SECRET,
        id="client-secret-form",
    ),
    pytest.param(json.dumps({"client_secret": "s3cr3t v"}), "s3cr3t v", id="json-text"),
    pytest.param(str({"password": "hunter2 x"}), "hunter2 x", id="python-dict-text"),
    pytest.param(f"GET {SAS_URL} failed", SIGNATURE, id="sas-url"),
    pytest.param(f"polling {OPERATION_URL}", SIGNATURE, id="azure-operation-url"),
    pytest.param(
        f"AccountName=lab;AccountKey={ACCOUNT_KEY};EndpointSuffix=core.windows.net",
        ACCOUNT_KEY,
        id="connection-string",
    ),
    pytest.param("https://bob:pa55word@example.test/x", "pa55word", id="url-password"),
    pytest.param(f"key: {PEM}", "MIIEow", id="private-key"),
]


def test_redact_by_key_and_value() -> None:
    data = {
        "confirm_token": "abc",
        "Tenable-Secret-Key": "s",
        "nested": [{"Authorization": "Bearer xyz"}, "header accessKey=AK1;secretKey=SK1"],
        "note": "token eyJhbGciOi.eyJzdWIiOi.sig here",
        "count": 3,
        "pair": ("Bearer abc", 1),
    }
    out = redact(data)
    assert out["confirm_token"] == REDACTED
    assert out["Tenable-Secret-Key"] == REDACTED
    assert out["nested"][0]["Authorization"] == REDACTED
    assert "AK1" not in out["nested"][1] and "SK1" not in out["nested"][1]
    assert "eyJ" not in out["note"]
    assert out["count"] == 3
    assert out["pair"] == [REDACTED, 1]


@pytest.mark.parametrize(("text", "secret"), CASES)
def test_realistic_secrets_are_redacted(text: str, secret: str) -> None:
    assert secret in text
    out = redact_text(text)
    assert secret not in out
    assert REDACTED in out


@pytest.mark.parametrize(("text", "secret"), CASES)
def test_no_secret_reaches_audit_log_or_model(tmp_path: Path, text: str, secret: str) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")

    def tool(note: str, nested: list[dict[str, str]]) -> None:
        raise UpstreamError(f"upstream said {note}", status_code=400)

    with pytest.raises(UpstreamError) as info:
        log.wrap("demo", tool)(text, [{"note": text}])
    entry = json.loads(log.path.read_text())
    for value in (entry["args"]["note"], entry["args"]["nested"][0]["note"]):
        assert secret not in value
    assert secret not in entry["error"]["message"]
    assert secret not in format_error(info.value)
    assert secret not in format_error(ValueError(text))
    assert secret not in str(info.value.to_dict())


def test_both_tenable_keys_go_and_labels_stay() -> None:
    out = redact_text(f"accessKey={TENABLE_ACCESS};secretKey={TENABLE_SECRET}")
    assert out == f"accessKey={REDACTED};secretKey={REDACTED}"
    assert redact_text(SAS_URL).endswith(f"&sp=r&sig={REDACTED}")


@pytest.mark.parametrize(
    "text",
    [
        "confirm_token is unknown, already used or expired.",
        "TENABLE_ACCESS_KEY / TENABLE_SECRET_KEY are not set in .env",
        "AADSTS65001: consent required for app 11111111-1111-1111-1111-111111111111",
        "DeviceProcessEvents | where SHA256 == '" + "ab12cd34" * 8 + "'",
        "https://management.azure.com/subscriptions/x?api-version=2024-07-01&$top=5",
        "no access to /subscriptions/x/resourceGroups/rg-lab-" + "ab12cd34" * 8 + "/providers/y",
        "The client '" + "ab12cd34" * 8 + "@example.com' does not have authorization",
        "KB5034441 installed on vm-web at 10.0.0.4",
    ],
)
def test_ordinary_text_is_untouched(text: str) -> None:
    assert redact_text(text) == text


def test_other_objects_are_redacted_as_text() -> None:
    class Odd:
        def __str__(self) -> str:
            return f"Bearer {OPAQUE}"

    out: Any = redact({"a": Odd(), "b": {TENABLE_ACCESS}, "c": None, "d": True, "e": 1.5})
    assert out == {"a": REDACTED, "b": [REDACTED], "c": None, "d": True, "e": 1.5}


@respx.mock
async def test_retry_log_hides_url_signature(caplog: pytest.LogCaptureFixture) -> None:
    async def headers() -> dict[str, str]:
        return {}

    async def nosleep(_: float) -> None:
        return None

    respx.get(url__startswith="https://management.azure.com/").mock(
        side_effect=[httpx.Response(503), httpx.Response(200, json={})]
    )
    client = ApiClient("arm", "https://management.azure.com", headers, sleep=nosleep)
    with caplog.at_level(logging.WARNING, logger="vulnops_mcp"):
        await client.get(OPERATION_URL)
    await client.aclose()
    assert "retrying" in caplog.text
    assert SIGNATURE not in caplog.text


def test_httpx_request_urls_are_not_logged(settings: Any) -> None:
    build_server(settings)
    assert not logging.getLogger("httpx").isEnabledFor(logging.INFO)
