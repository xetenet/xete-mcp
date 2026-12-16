"""The operator summary is one text, and the install links run uvx xete-mcp.

Run: PYTHONPATH=src python -m pytest test_install_summary.py -q
"""
from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

REPO = Path(__file__).resolve().parent
MARKER = re.compile(
    r"<!-- install-summary:start -->\n(.*)\n<!-- install-summary:end -->",
    re.S,
)


def _summary(path: Path) -> str:
    found = MARKER.findall(path.read_text(encoding="utf-8"))
    assert found, path
    return found[0]


def test_the_summary_is_five_lines_and_the_same_everywhere():
    summary = _summary(REPO / "INSTALL.md")
    lines = summary.split("\n")
    assert len(lines) == 5
    assert _summary(REPO / "README.md") == summary
    for name in ("gemini-extension.json", "glama.json"):
        assert json.loads((REPO / name).read_text(encoding="utf-8"))["description"] == summary
    registry = json.loads((REPO / "server.json").read_text(encoding="utf-8"))["description"]
    assert registry != summary
    assert 1 <= len(registry) <= 100
    manifest = json.loads((REPO / "mcpb" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["description"] == summary
    assert manifest["long_description"] == summary
    assert manifest["version"] == "0.1.8"
    assert manifest["server"]["type"] == "uv"
    assert manifest["server"]["entry_point"] == "src/server.py"
    assert manifest["server"]["mcp_config"]["command"] == "uv"
    pyproject = (REPO / "mcpb" / "pyproject.toml").read_text(encoding="utf-8")
    assert "xete-mcp==0.1.8" in pyproject


def test_the_summary_quotes_the_spend_cap_defaults():
    from xete_mcp.spendguard import (
        DEFAULT_FLOOR_LAMPORTS,
        DEFAULT_MAX_LAMPORTS,
        DEFAULT_WINDOW_LAMPORTS,
        DEFAULT_WINDOW_SECONDS,
    )

    summary = _summary(REPO / "INSTALL.md")
    assert str(DEFAULT_MAX_LAMPORTS) in summary
    assert str(DEFAULT_WINDOW_LAMPORTS) in summary
    assert str(DEFAULT_FLOOR_LAMPORTS) in summary
    assert DEFAULT_WINDOW_SECONDS == 86400
    assert "24 hours" in summary
    assert "0.01 SOL" in summary and "0.05 SOL" in summary and "0.002 SOL" in summary
    assert DEFAULT_MAX_LAMPORTS == 10_000_000
    assert DEFAULT_WINDOW_LAMPORTS == 50_000_000
    assert DEFAULT_FLOOR_LAMPORTS == 2_000_000


def test_install_links_launch_uvx_and_carry_no_secret():
    install = (REPO / "INSTALL.md").read_text(encoding="utf-8")
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    blob = install + "\n" + readme
    assert "server.smithery.ai" not in blob
    assert "claude mcp add --transport stdio xete -- uvx xete-mcp" in install

    cursor = "https://cursor.com/install-mcp?name=xete&config=eyJjb21tYW5kIjoidXZ4IiwiYXJncyI6WyJ4ZXRlLW1jcCJdfQ%3D%3D"
    assert cursor in install and cursor in readme
    config = json.loads(base64.b64decode(parse_qs(urlparse(cursor).query)["config"][0]))
    assert config == {"command": "uvx", "args": ["xete-mcp"]}

    vscode = "https://vscode.dev/redirect/mcp/install?name=xete&config=%7B%22command%22%3A%22uvx%22%2C%22args%22%3A%5B%22xete-mcp%22%5D%7D"
    assert vscode in install and vscode in readme
    raw = unquote(parse_qs(urlparse(vscode).query)["config"][0])
    assert json.loads(raw) == {"command": "uvx", "args": ["xete-mcp"]}

    for forbidden in ("api-key", "keypair", "BEGIN ", "XETE_SOL_KEYPAIR"):
        assert forbidden not in cursor and forbidden not in vscode
