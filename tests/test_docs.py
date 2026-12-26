"""The docs list exactly the tools and settings the code has."""

import re
from pathlib import Path

import pytest

from vulnops_mcp.config import Settings
from vulnops_mcp.server import build_server

ROOT = Path(__file__).resolve().parents[1]
TOOL_NAME = re.compile(r"`((?:azure|tenable|defender|sentinel|vulnops)_[a-z_]+)`")


def _documented(path: Path) -> dict[str, bool]:
    """Tool name -> is a write, from the ``| `tool` | R/W |`` table rows."""
    out: dict[str, bool] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.split("|")]
        if len(cells) > 3 and cells[2] in ("R", "W"):
            out.update({name: cells[2] == "W" for name in TOOL_NAME.findall(cells[1])})
    return out


@pytest.mark.parametrize("doc", ["README.md", "docs/SolutionDesign.md"])
async def test_docs_list_every_tool(doc: str, settings: Settings) -> None:
    server = build_server(settings.model_copy(update={"vulnops_allow_writes": True}))
    registered = {
        t.name: not (t.annotations and t.annotations.read_only_hint)
        for t in await server.list_tools()
    }
    assert _documented(ROOT / doc) == registered


@pytest.mark.parametrize("doc", ["README.md", ".env.example"])
def test_docs_list_every_setting(doc: str) -> None:
    text = (ROOT / doc).read_text(encoding="utf-8")
    # AZURE_SUBSCRIPTION_ID is an alias of AZURE_SUBSCRIPTION_IDS.
    names = {n.upper() for n in Settings.model_fields} - {"AZURE_SUBSCRIPTION_ID"}
    assert {n for n in names if not re.search(rf"\b{n}\b", text)} == set()
