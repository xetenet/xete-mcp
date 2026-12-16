# SPEC: one-click install for xete-mcp
## Problem — what breaks or is missing today, in user/agent terms
An operator who is handed xete-mcp has to assemble a config by hand. There is no short text an agent can paste that states what the server touches and what it will not do, and no link that lands on the client's own install approval.
## Non-goals — what this explicitly does NOT do
- No teaser site, gateway, or second approval page. The click opens the client.
- No publish, release, version bump, or registry submission. Smithery has no xete-mcp page; this change does not create one.
- No change to tool behavior, tool names, or spend-cap code.
## Interface — exact function signatures, message formats, account layouts, or UI states. No prose where a type will do.
Canonical summary, five lines, identical in `INSTALL.md`, `README.md`, `server.json` `description`, `gemini-extension.json` `description`, `glama.json` `description`, and `mcpb/manifest.json` `long_description`:

```text
xete-mcp gives an agent an encrypted inbox and native-SOL settlement.
On first run it writes ~/.xete/identity.json (the signing seed and the encryption secret) and logs in to the relay at https://xete.net. Chain tools also call a Solana RPC.
Signing is gated by this client's spend cap: 10000000 lamports (0.01 SOL) per transaction, 50000000 lamports (0.05 SOL) per 24 hours, and a 2000000 lamport (0.002 SOL) floor. The chain does not enforce the cap. A draft holds no key and cannot sign.
The subject line and the sender, recipient, and timestamp are visible to the relay. A settlement the depositor can reclaim is not secured payment. The spend cap holds only if this client enforces it.
Remove the xete entry from the client, then delete the ~/.xete/ directory. That removes the local keystore, spend ledger, and login tokens. The relay account remains.
```

Install targets, each a single client approval:

```text
Cursor:  cursor://anysphere.cursor-deeplink/mcp/install?name=xete&config=<base64 {"command":"uvx","args":["xete-mcp"]}>
         README badge uses https://cursor.com/install-mcp with the same query.
VS Code: https://vscode.dev/redirect/mcp/install?name=xete&config=<url-encoded {"command":"uvx","args":["xete-mcp"]}>
         which 302s to vscode:mcp/install?...
Claude Code: claude mcp add --transport stdio xete -- uvx xete-mcp
Claude Desktop: mcpb/manifest.json, packed by scripts/build_mcpb.sh, not uploaded.
Glama: https://glama.ai/mcp/servers/xetenet/xete-mcp
Smithery: https://www.smithery.ai/servers?q=xete-mcp
          https://www.smithery.ai/server/@xetenet/xete-mcp is 404. No gateway URL.
```

## Invariants — what must remain true after this ships (these become doubt-driven-review claims)
1. The five lines name the spend-cap integers from `spendguard.py` (`10000000`, `50000000`, `2000000`) and the 24-hour window (`86400` seconds).
2. No install link contains a key, a wallet path, or an RPC credential.
3. `uvx xete-mcp` is the command every client config runs. No second process is introduced.
4. `server.json` description is 1–100 characters (registry schema 2025-12-11). The five-line summary stays in `gemini-extension.json`, `glama.json`, `INSTALL.md`, `README.md`, and the MCPB manifest. Version stays `0.1.8`.
5. The MCPB is `server.type` `uv` with a `pyproject.toml` that depends on `xete-mcp==0.1.8`. The host command is `uv run`, matching the MCPB uv example. The other install links still run `uvx xete-mcp`.
## Open questions — anything unresolved, each assigned to a person
1. Claude Code's `claude mcp add` writes local config and prints a confirmation. Whether that CLI shows a yes/no dialog was not checked here, because the CLI was not run. John: confirm on a machine with Claude Code if a dialog is required.
2. The `.mcpb` was not double-clicked in Claude Desktop. The manifest follows schema 0.4; packing is local and unpublished. John: install the built file once if Desktop should be signed off.
## Plan
- [x] Task 1 — this spec
- [x] Task 2 — summary text, manifests, INSTALL.md, README badges, mcpb manifest, build script, tests
## Verification per task — how each task is proven done (test name, manual check, or invariant)
- Task 1: file exists.
- Task 2: `test_install_summary.py` and `test_copy_compliance.py` and `test_manifest_consistency.py` pass. VS Code URL 302 and Smithery 404 were checked with HTTP headers, not a GUI.
