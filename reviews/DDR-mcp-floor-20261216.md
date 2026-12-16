# DDR: mcp 1.21.1 is the lowest release that loads this server
Commit scope: pyproject.toml
## Claim
`mcp>=1.21.1,<2` is the lowest floor at which a clean install of this package imports, registers all 15 tools with annotations and an output schema, and can run the suite. The upper bound stays `<2`.
## Assumptions (verified / inherited / assumed)
- A1. The server uses `FastMCP.tool(title=..., annotations=ToolAnnotations(...))` and a string return wrapped as an output schema. Verified in `src/xete_mcp/server.py`.
- A2. `title=` arrived on `FastMCP.tool` in mcp 1.10.0. Verified by reading the 1.9.4 and 1.10.0 wheels.
- A3. mcp 1.21.0 still imports `pydantic._internal._typing_extra.eval_type_backport`. mcp 1.21.1 does not. Verified in the wheels.
- A4. A clean install of the other dependencies resolves pydantic 2.14, which has dropped that name, and solana 0.36+ requires pydantic>=2.13.4. Verified by installing mcp==1.21.0 in a fresh virtualenv.
## Doubts raised (who raised: clean-venv installs, not this writing session)
1. Maybe 1.10.0 is enough because that is when `title=` appeared.
2. Maybe 1.21.1 imports but drops annotations or the output schema.
3. Maybe the 1.21.0 failure is only a bad pydantic pin I chose, not what pip resolves.
## Reconciliation (per doubt: refuted-with-evidence | fixed | risk-accepted-by-John Hedrick)
1. Refuted-with-evidence. mcp 1.9.4 with pydantic 2.11 (old enough for that release to import) raises `TypeError: FastMCP.tool() got an unexpected keyword argument 'title'` at `server.py` line 323. A clean install of mcp 1.9.4 today pulls pydantic 2.14 and fails earlier: `ImportError: cannot import name 'eval_type_backport'`. Either way 1.9.4 does not start.
2. Refuted-with-evidence. On mcp 1.21.1, `list_tools()` returned 15 tools, each with all four annotation booleans and a non-empty `outputSchema.properties.result.description`.
3. Refuted-with-evidence. The 1.21.0 virtualenv was `pip install mcp==1.21.0` plus the package's other dependencies, with no extra pydantic pin. Import of mcp itself raised `ImportError: cannot import name 'eval_type_backport' from 'pydantic._internal._typing_extra'`.
## Security gates
No instruction, key, nonce, or handler body changed. The dependency floor only rejects mcp releases that cannot load this module.

- On-chain and client-crypto gates: N/A.
- Server-surface gates: N/A.
- Dependencies: the floor is the empirical minimum above. No new package was added.
## Verdict: SHIP
