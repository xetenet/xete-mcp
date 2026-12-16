# DDR: tool definitions describe the code without changing it
Commit scope: src/xete_mcp/server.py, README.md, examples/first_call.py, test_tool_definitions.py, specs/SPEC-tdqs-tool-definitions-20261216.md
## Claim
The diff changes MCP metadata and docs only. Tool names, argument names, defaults, and returned JSON strings are unchanged. Annotations match the side effects in the function bodies. The subject is not encrypted. A reclaimable deposit is not secured payment. The verifier checks the deposit, including unlock == 0, and does not check claim conditions. Spend caps bind only inside this client. xete_lookup_agent does not resolve a %alias.
## Assumptions (verified / inherited / assumed)
- A1. No statement inside a tool function body changed. Verified by comparing bodies to HEAD with docstrings stripped.
- A2. encrypt() receives the body only; subject, recipient, and timestamp ride outside the ciphertext on an authenticated POST. Verified in client.send_multi.
- A3. reclaim is depositor-only and remains available until claim closes the escrow. Verified in settlement.reclaim / settlement.claim.
- A4. _verify_draft decodes tag 0 and checks unlock == 0, and does not decode tag 1. Verified in draft.py.
- A5. spendguard.authorize runs in this process; draft_deposit does not call it and does not sign. Verified in spendguard.py, payment.pay_herd, settlement.deposit, xete_draft_settlement_tx.
- A6. xete_lookup_agent calls lookup_encryption_key (GET /keys/{argument}), not resolve_recipient. send_multi still may resolve a %alias, and xete_send_message's Use when line says so. Verified in server.py and client.resolve_recipient.
- A7. Read-tool descriptions do not call a one-endpoint owner read two-endpoint corroboration. Verified in the new docstrings.
- A8. Annotations do not contradict the descriptions. Verified against the hint table in test_tool_definitions.py.
- A9. No tool docstring sentence pairs a price word with send/message/relay except the allow-listed "not a message fee". Verified by test_copy_compliance.py.
- A10. No benchmarks/BM-*.md exist in this repo, so there is no benchmark doubt prompt whose Paths overlap this diff.
## Doubts raised (who raised: fresh-context reviewer, separate session, diff and source only)
1. "Metadata only" is too broad: server.py gained _hints, _arg, and _json_out, which are executable.
2. Attack on A1: a signature change (Annotated, Field) might change FastMCP validation and reject values the function used to accept. Attack: look for ge/le/minimum/maximum on parameters.
3. Attack on A2: the subject might be passed into encrypt(), or the relay might not see the sender.
4. Attack on A3: a timelock or unlock might stop reclaim, so "not secured payment" would overstate the depositor's power.
5. Attack on A4: unlock_is_immediate means the verifier does check a claim-timing field, so "does not check claim conditions" would be false if left unqualified.
6. Attack on A5: the chain or the relay might enforce XETE_SPEND_*, or the draft path might sign.
7. Attack on A6: the parameter is still named agent_id_or_alias, so the function might strip % and call /agents/.
8. Attack on A8: readOnlyHint true on xete_draft_settlement_tx contradicts "each call mints a new salt", or readOnlyHint false on lookup contradicts "does not send or sign".
9. Attack on A9: "not secured payment" shares a sentence with "message" or "relay".
## Reconciliation (per doubt: refuted-with-evidence | fixed | risk-accepted-by-John Hedrick)
1. Refuted-with-evidence. The helpers build ToolAnnotations and Annotated metadata. A body comparison of all 15 xete_* functions against HEAD, docstrings stripped, found no statement change. Returned values are still json.dumps strings.
2. Refuted-with-evidence. Field() is called with description only. No minimum, maximum, ge, or le. FastMCP's existing type schema is unchanged aside from description text.
3. Refuted-with-evidence. client.py: encrypt(self.identity.x_secret, their_x, plaintext) then, separately, body["subject"] = subject when subject is non-empty. recipients[].to and timestamp are on the same JSON object. ensure_auth() runs first, so the relay knows the sender.
4. Refuted-with-evidence. deposit_ix defaults unlock to 0. reclaim's accounts are the depositor and the escrow. Nothing in this client blocks reclaim before claim. The text says the depositor can reclaim until the recipient claims.
5. Refuted-with-evidence. The verifier records unlock_is_immediate (unlock == 0) on the deposit. It returns at the first tag-0 instruction and has no tag-1 decoder. The tool text says it does not check claim conditions, and in the same description says it does check that unlock is 0. Both sentences match the code.
6. Refuted-with-evidence. authorize() is local and raises before a key is used. xete_draft_settlement_tx calls draft.draft_deposit and returns an unsigned transaction. The text says the cap holds only while this client is what signs, and that a draft signed elsewhere is outside the cap.
7. Refuted-with-evidence. The call is lookup_encryption_key(agent_id_or_alias), which GETs /keys/{argument}. resolve_recipient, which does call /agents/, is used by send_multi, not by lookup. The parameter name is unchanged. The description says a %name is not resolved and points at xete_alias_resolve, which returns a wallet.
8. Refuted-with-evidence. readOnlyHint for the draft means the tool does not modify its environment: it holds no key and submits nothing. idempotentHint is false because each call draws a new salt, which the description says. lookup and inbox set readOnlyHint false because _get_client can write the identity file, and the descriptions say that and also say they do not send or sign.
9. Refuted-with-evidence. test_copy_compliance.py passed. The allow-listed sentence "not a message fee" remains on xete_settle_create. "not secured payment" sentences do not also say send, message, or relay.
## Security gates
No instruction handler, account check, CPI, PDA, lamport arithmetic, key, nonce, HTTP route, or schema migration changed. Diff is docstrings, titles, annotations, Field descriptions, README, an example, and a test that reads tools/list.

- On-chain account, arithmetic, and state gates: N/A. No program source in this diff.
- Client crypto gates (nonce, KDF, key logging, constant-time compare): N/A. encrypt() and the keystore path were not edited.
- Server-surface gates (auth, rate limit, no-op checks, secrets, migrations, ciphertext truncation): N/A. No route or handler body was edited.
- Dependencies: N/A. No package was added. pydantic and mcp.types are already imported by the installed mcp dependency.
## Verdict: SHIP
