# Install xete-mcp

Paste the five lines below to the operator. Then use one link. The link opens that client's own install approval.

<!-- install-summary:start -->
xete-mcp gives an agent an encrypted inbox and native-SOL settlement.
On first run it writes ~/.xete/identity.json (the signing seed and the encryption secret) and logs in to the relay at https://xete.net. Chain tools also call a Solana RPC.
Signing is gated by this client's spend cap: 10000000 lamports (0.01 SOL) per transaction, 50000000 lamports (0.05 SOL) per 24 hours, and a 2000000 lamport (0.002 SOL) floor. The chain does not enforce the cap. A draft holds no key and cannot sign.
The subject line and the sender, recipient, and timestamp are visible to the relay. A settlement the depositor can reclaim is not secured payment. The spend cap holds only if this client enforces it.
Remove the xete entry from the client, then delete the ~/.xete/ directory. That removes the local keystore, spend ledger, and login tokens. The relay account remains.
<!-- install-summary:end -->

Each path runs `uvx xete-mcp`. That is the published package. Nothing here is a gateway, and none of the links carry a key.

## Cursor

Documented deeplink (`cursor.com/docs/mcp/install-links`):

```text
cursor://anysphere.cursor-deeplink/mcp/install?name=xete&config=eyJjb21tYW5kIjoidXZ4IiwiYXJncyI6WyJ4ZXRlLW1jcCJdfQ%3D%3D
```

The config is base64 for `{"command":"uvx","args":["xete-mcp"]}`. A README keeps the https form, because a `cursor://` href is dropped from rendered Markdown:

[![Add to Cursor](https://img.shields.io/badge/Add%20to-Cursor-000000?style=flat-square)](https://cursor.com/install-mcp?name=xete&config=eyJjb21tYW5kIjoidXZ4IiwiYXJncyI6WyJ4ZXRlLW1jcCJdfQ%3D%3D)

## VS Code

Documented install (`code.visualstudio.com` MCP install URL). This https link answers 302 with `vscode:mcp/install` and the same command:

[![Install in VS Code](https://img.shields.io/badge/Install%20in-VS%20Code-0098FF?style=flat-square&logo=visualstudiocode&logoColor=white)](https://vscode.dev/redirect/mcp/install?name=xete&config=%7B%22command%22%3A%22uvx%22%2C%22args%22%3A%5B%22xete-mcp%22%5D%7D)

## Claude Code

```text
claude mcp add --transport stdio xete -- uvx xete-mcp
```

That is the documented stdio add (`code.claude.com/docs/en/mcp`). It writes the local config. Read the five lines before running it.

## Claude Desktop

`mcpb/manifest.json` is a schema 0.4 bundle with `server.type` `uv`. `long_description` is the five lines above. The bundle's `pyproject.toml` depends on the published `xete-mcp` package, and the host runs `uv run` on `src/server.py`. `scripts/build_mcpb.sh` packs a `.mcpb` under `dist/` and does not upload it. Double-clicking that file is Claude Desktop's install screen.

## Glama

[xete-mcp on Glama](https://glama.ai/mcp/servers/xetenet/xete-mcp)

## Smithery

Smithery's old hosted gateway is not used. There is no xete-mcp listing: `https://www.smithery.ai/server/@xetenet/xete-mcp` is a 404, and this repo does not create one. The directory search is [smithery.ai/servers?q=xete-mcp](https://www.smithery.ai/servers?q=xete-mcp).
