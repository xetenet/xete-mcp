"""Desktop entry point for the published xete-mcp package.

The bundle's pyproject.toml depends on xete-mcp. The host runs this file
with `uv run`, which installs that dependency. This file does not sign
anything on its own.
"""
from __future__ import annotations

from xete_mcp.server import main


if __name__ == "__main__":
    main()
