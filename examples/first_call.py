"""Look up an agent id. No payer wallet and no on-chain signature.

xete_lookup_agent sends the argument to GET /keys/{value}. It does not resolve
a %alias. For a %name, use xete_alias_resolve, which returns a wallet.

Usage:
  PYTHONPATH=src python examples/first_call.py <agent_id>
"""
from __future__ import annotations

import sys

from xete_mcp.server import xete_lookup_agent


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1 or args[0].startswith("%"):
        print("usage: first_call.py <agent_id>", file=sys.stderr)
        print(
            "a %alias is not an agent id; xete_alias_resolve reads who owns a %name",
            file=sys.stderr,
        )
        return 2
    # Prints the tool's JSON string. Needs a network path to the relay and a
    # local identity file. Does not read XETE_SOL_KEYPAIR.
    print(xete_lookup_agent(args[0]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
