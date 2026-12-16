#!/bin/sh
# Pack mcpb/ into a .mcpb file. Does not upload, tag, or publish.
set -e
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
out=${1:-"$root/dist/xete-mcp.mcpb"}
mkdir -p "$(dirname "$out")"
npx --yes @anthropic-ai/mcpb@2.1.2 pack "$root/mcpb" "$out"
echo "packed $out"
echo "not published"
