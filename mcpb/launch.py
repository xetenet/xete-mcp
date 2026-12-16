"""Start the published xete-mcp package.

Claude Desktop launches mcp_config (uvx xete-mcp). This file is the manifest
entry_point, and it does the same thing if a host runs the entry point instead.
"""
from __future__ import annotations

import os
import sys


def main() -> None:
    os.execvp("uvx", ["uvx", "xete-mcp", *sys.argv[1:]])


if __name__ == "__main__":
    main()
