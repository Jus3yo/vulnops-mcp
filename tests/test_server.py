from pathlib import Path

import pytest

from vulnops_mcp.config import Settings
from vulnops_mcp.server import build_server
from vulnops_mcp.tools.meta import server_info


async def test_server_registers_meta_tool(settings: Settings) -> None:
    server = build_server(settings)
    tools = await server.list_tools()
    names = {t.name for t in tools}
    assert {"vulnops_server_info", "vulnops_whoami"} <= names


def test_server_info_payload(settings: Settings) -> None:
    info = server_info(settings)
    assert info["writes_enabled"] is False
    assert info["allowed_resource_groups"] == ["rg-lab"]
    assert info["auth"].startswith("azure-cli")


async def test_call_server_info_tool(settings: Settings) -> None:
    server = build_server(settings)
    result = await server.call_tool("vulnops_server_info", {})
    assert "vulnops-mcp" in str(result)


async def test_whoami_tool_uses_cli_provider(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.fakes import FakeTokens
    from vulnops_mcp.connectivity import ServiceCheck, WhoAmI
    from vulnops_mcp.tools import meta

    fake = FakeTokens()

    async def fake_run(s: Settings, tokens: FakeTokens) -> WhoAmI:
        return WhoAmI(
            signed_in_as={},
            overall="ok",
            services={"arm": ServiceCheck(service="arm", status="ok")},
        )

    monkeypatch.setattr(meta, "run_whoami", fake_run)
    result = await build_server(settings, token_factory=lambda: fake).call_tool(
        "vulnops_whoami", {}
    )
    assert '"overall"' in str(result) or "overall" in str(result)
    assert fake.closed


def test_invalid_settings_exit_names_the_setting_not_its_value(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from vulnops_mcp import __main__
    from vulnops_mcp.config import get_settings

    monkeypatch.chdir(tmp_path)  # no .env here
    monkeypatch.setenv("VULNOPS_ALLOW_WRITES", "pasted-by-mistake")
    monkeypatch.setattr("sys.argv", ["vulnops-mcp"])
    get_settings.cache_clear()
    with pytest.raises(SystemExit) as info:
        __main__.main()
    get_settings.cache_clear()
    assert "VULNOPS_ALLOW_WRITES" in str(info.value)
    assert "pasted-by-mistake" not in str(info.value)
