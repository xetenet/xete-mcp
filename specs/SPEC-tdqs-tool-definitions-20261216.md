# SPEC: TDQS tool definitions for the xete MCP server

## Problem — what breaks or is missing today, in user/agent terms

Glama scores this server from `tools/list` using TDQS 1.2 (https://tdqs.dev/spec). The server score is `0.6 * mean + 0.4 * min`, so the weakest tool dominates. The four original tools scored 3.7–4.5 in August because `limit` had no description, usage guidance was thin, and parameter semantics were weak. The eleven alias and settlement tools published since then have 100–350 word descriptions, no per-parameter descriptions, and no MCP annotations. An agent cannot tell sibling tools apart without reading a security essay, and the essay repeats checks the schema should carry.

## Non-goals — what this explicitly does NOT do

- No change to tool names, argument names, defaults, return JSON, or any branch that signs, spends, resolves, or refuses.
- No version bump, tag, PyPI publish, or MCP registry publish.
- No new on-chain capability. Token-2022, Metaplex Core, and basket trades stay unimplemented; the text says so.
- No claim that a one-endpoint `%alias` read is a two-endpoint corroboration, or that the spend cap covers a path that does not call it.

## Interface — exact function signatures, message formats, account layouts, or UI states. No prose where a type will do.

Tool names stay:

```text
xete_my_identity, xete_lookup_agent, xete_send_message, xete_check_inbox,
xete_alias_quote, xete_alias_resolve, xete_alias_reverse, xete_alias_claim,
xete_resolve, xete_settle_create, xete_settle_claim, xete_settle_reclaim,
xete_settle_status, xete_draft_settlement_tx, xete_verify_settlement_tx
```

Each tool's MCP definition gains:

```python
# description: one sentence of verb + resource, then
# "Use when ...; don't use when ... — use <sibling>."
# annotations: mcp.types.ToolAnnotations
#   readOnlyHint: bool
#   destructiveHint: bool
#   idempotentHint: bool
#   openWorldHint: bool  # true for all 15; each may call the relay or an RPC
# every input property: description with type, format, default, bounds, example
# outputSchema.result.description: the JSON object inside the string return
```

Return type stays `str` (`json.dumps` of the same objects). FastMCP wraps that string as output schema property `result`. The property's description is the documented return shape. Functions are not changed to return dicts, because existing tests `json.loads` the string and `call_tool` would validate a different object.

Annotation values, taken from the function bodies (not from the old docstrings):

```text
tool                         ro  dest idem  why
xete_my_identity             F   F    T     writes identity.json, token cache, POST /keys/register
xete_lookup_agent            F   F    T     _get_client can write identity and register the key; lookup itself is GET
xete_send_message            F   T    F     POST ciphertext; invoice path signs a debit
xete_check_inbox             F   F    T     _get_client write; GET /rx; does not mark read
xete_alias_quote             T   F    T     GET /alias/quote only
xete_alias_resolve           T   F    T     one RPC account read
xete_alias_reverse           T   F    T     permit GET, then one chain confirm
xete_alias_claim             F   T    F     signs and submits; lamports can leave
xete_resolve                 T   F    T     read only; .sol is unverified
xete_settle_create           F   T    F     signs deposit; optional encrypted notify
xete_settle_claim            F   T    F     signs claim; closes escrow
xete_settle_reclaim          F   T    F     signs reclaim; closes escrow
xete_settle_status           T   F    T     account read; no identity load
xete_draft_settlement_tx     T   F    F     no key and no submit; new salt each call
xete_verify_settlement_tx    T   F    T     local decode; RPC only to resolve a %name
```

`destructiveHint` is true only where lamports can leave a wallet or an escrow account is closed. `openWorldHint` is true on every tool.

Parameter bounds are described, not enforced by JSON Schema `minimum`/`maximum`, so a value the function already accepts or refuses in its own JSON is not rejected earlier by FastMCP with a different error.

## Invariants — what must remain true after this ships (these become doubt-driven-review claims)

1. Calling any of the 15 functions with the same arguments returns the same JSON string as before this change (no key added, removed, or reordered by this diff).
2. FastMCP `list_tools` reports all four annotation booleans on every tool, a non-empty description on every input property, and a non-empty `outputSchema.properties.result.description`.
3. No tool description pairs a price word with send/message/relay except the existing allow-listed sentence "not a message fee".
4. No description says a `%alias` owner read is two-endpoint corroboration, or that Token-2022, Metaplex Core, or basket trades are settled or verified.
5. `xete_alias_resolve` stays a single-endpoint read. `xete_settle_create`, `xete_draft_settlement_tx`, and `xete_verify_settlement_tx` still refuse a `%name` that two endpoints do not agree on.

## Add-ons (same branch) — honest limits, verified against the code

These sentences are required in the tool description where the tool actually does the thing, and in the README.

1. Subject and parties. `encrypt()` is called with the message body only (`client.send_multi`). `subject` is a separate JSON field, sent only when non-empty. The POST also carries `recipients[].to` and `timestamp`, on an authenticated request, so the relay sees sender, recipient, timestamp, and subject.
2. Reclaim. `settlement.reclaim` is depositor-only and spends no claim ticket. Until `claim` closes the escrow, the depositor can take the funds back. A deposit is not secured payment for the recipient.
3. Verifier vs claim. `draft._verify_draft` decodes the deposit (tag 0), including `unlock == 0`. It does not decode a claim instruction (tag 1) and does not prove a later claim succeeds. Say that it does not check claim conditions, and do not hide the unlock check.
4. Spend caps. `spendguard.authorize` runs in this process before `xete_send_message` (invoice path), `xete_alias_claim`, and `xete_settle_create` sign. Nothing on chain reads `XETE_SPEND_*`. `xete_draft_settlement_tx` does not sign, so the cap does not cover a signature added outside this client.
5. Lookup. `xete_lookup_agent` calls `lookup_encryption_key`, which GETs `/keys/{argument}` and does not call `resolve_recipient`. The parameter name stays `agent_id_or_alias`. The description must say it is an agent id, not a %alias, and point at `xete_alias_resolve`. A relay 404 is reported as `found: false` with the status in `reason`, not as an HTTP status to the MCP client.

## Open questions — anything unresolved, each assigned to a person

1. `xete_lookup_agent` and `xete_check_inbox` call `_get_client()`, which can create `identity.json` and POST the encryption key. Marked `readOnlyHint=false` for that write, even though the lookup and the inbox GET do not themselves send or sign. John: say if those two should be `readOnlyHint=true` with the bootstrap write disclosed only on `xete_my_identity`.
2. FastMCP names the string return property `result`. Replacing it with a structured object would change `call_tool` validation. Left as a documented JSON shape on `result.description`. John: accept this, or schedule a later change that returns dicts and updates every `json.loads` caller.

## Plan
- [x] Task 1 — land this spec
- [x] Task 2 — messaging tool definitions (`xete_my_identity`, `xete_lookup_agent`, `xete_send_message`, `xete_check_inbox`)
- [x] Task 3 — alias and `xete_resolve` definitions
- [x] Task 4 — settlement definitions, including the native-SOL limitation
- [x] Task 5 — README section for the prose removed from the docstrings; `examples/first_call.py`
- [x] Task 6 — `test_tool_definitions.py` for annotations, parameter descriptions, and return-shape text
- [x] Task 7 — DDR with a fresh-context pass before the protected-path commits
- [x] Task 8 — honest limits (subject, reclaim, claim conditions, client-only spend cap) and lookup is an agent id; Glama badge. Verified against `send_multi`, `reclaim`, `_verify_draft`, `spendguard.authorize`, and `lookup_encryption_key` before the sentences were written.

## Verification per task — how each task is proven done (test name, manual check, or invariant)

- Task 1: file exists and names the 15 tools and the annotation table.
- Tasks 2–4: `test_tool_definitions.py` matches the annotation table; `test_copy_compliance.py` stays green; a direct call of `xete_check_inbox` is still a `str`.
- Task 5: README states Token-2022, Metaplex Core, and basket trades are not implemented; `examples/first_call.py` calls `xete_lookup_agent` and does not read `XETE_SOL_KEYPAIR`.
- Task 6: `PYTHONPATH=src python -m pytest test_tool_definitions.py test_copy_compliance.py -q` passes, then the full suite.
- Task 7: `reviews/DDR-tdqs-tool-definitions-20261216.md` has `Verdict: SHIP`, no `OPEN-GATE`, and is not `self-review-only`.
