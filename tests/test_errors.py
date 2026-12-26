import pytest

from vulnops_mcp import errors
from vulnops_mcp.errors import VulnOpsError

ALL = [
    errors.AuthError,
    errors.PermissionDeniedError,
    errors.NotFoundError,
    errors.RateLimitedError,
    errors.UpstreamError,
    errors.SafetyRefusalError,
]
SERVICES = ["arm", "defender", "log_analytics", "sentinel", "tenable", "safety", "config", None]


@pytest.mark.parametrize("service", SERVICES)
@pytest.mark.parametrize("cls", [VulnOpsError, *ALL])
def test_every_error_has_a_hint(cls: type[VulnOpsError], service: str | None) -> None:
    exc = cls("boom", service=service)
    assert exc.hint.strip()
    assert exc.to_dict()["hint"] == exc.hint


def test_auth_hint_depends_on_the_service() -> None:
    assert "az login" in errors.AuthError("x", service="arm").hint
    tenable = errors.AuthError("x", service="tenable").hint
    assert "TENABLE_ACCESS_KEY" in tenable
    assert "not `az login`" in tenable


def test_permission_hint_covers_snapshots() -> None:
    hint = errors.PermissionDeniedError("x", status_code=403, service="arm").hint
    assert "Microsoft.Compute/snapshots/write" in hint


@pytest.mark.parametrize(
    ("status", "words"),
    [(None, "network"), (400, "rejected"), (409, "running operation"), (503, "its side")],
)
def test_upstream_hint_depends_on_status(status: int | None, words: str) -> None:
    assert words in errors.UpstreamError("x", status_code=status).hint


def test_explicit_hint_wins() -> None:
    assert errors.NotFoundError("x", service="arm", hint="do this").hint == "do this"
