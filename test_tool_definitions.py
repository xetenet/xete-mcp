"""Schema and annotations for the 15 MCP tools.

Glama scores tools/list. These tests lock the definition shape without calling the
network or changing what the functions return.

Run: PYTHONPATH=src python -m pytest test_tool_definitions.py -q
"""
from __future__ import annotations

import ast
import asyncio
import inspect
from pathlib import Path

REPO = Path(__file__).resolve().parent

# read_only, destructive, idempotent. open_world is true for every tool.
EXPECTED = {
    "xete_my_identity": (False, False, True),
    "xete_lookup_agent": (False, False, True),
    "xete_send_message": (False, True, False),
    "xete_check_inbox": (False, False, True),
    "xete_alias_quote": (True, False, True),
    "xete_alias_resolve": (True, False, True),
    "xete_alias_reverse": (True, False, True),
    "xete_alias_claim": (False, True, False),
    "xete_resolve": (True, False, True),
    "xete_settle_create": (False, True, False),
    "xete_settle_claim": (False, True, False),
    "xete_settle_reclaim": (False, True, False),
    "xete_settle_status": (True, False, True),
    "xete_draft_settlement_tx": (True, False, False),
    "xete_verify_settlement_tx": (True, False, True),
}

# Phrases the description must carry because the code does this and not the nicer thing.
REQUIRED_PHRASES = {
    "xete_send_message": (
        "subject is plaintext by default",
        "agent ids of keypair identities",
        "enforces its spend cap",
        "or a %alias",
    ),
    "xete_check_inbox": ("subject is plaintext by default",),
    "xete_lookup_agent": ("xete_alias_resolve",),
    "xete_settle_create": (
        "reclaimable by the depositor",
        "not a message fee",
        "enforces its spend cap",
    ),
    "xete_settle_reclaim": ("reclaimable by the depositor",),
    "xete_settle_status": ("reclaimable by the depositor",),
    "xete_draft_settlement_tx": (
        "reclaim the deposit until the recipient claims",
        "checks the deposit amount",
    ),
    "xete_verify_settlement_tx": (
        "unlock is 0",
        "not supported yet",
        "Token-2022",
        "Metaplex Core",
        "basket trades",
        "reclaim the deposit until the recipient claims",
    ),
    "xete_alias_claim": ("enforces its spend cap",),
    "xete_my_identity": ("enforces that cap before it signs",),
}


def _tools():
    from xete_mcp.server import mcp

    return {t.name: t for t in asyncio.run(mcp.list_tools())}


def test_fifteen_tools_keep_their_names():
    tools = _tools()
    assert set(tools) == set(EXPECTED)


def test_annotations_match_the_code():
    tools = _tools()
    for name, (read_only, destructive, idempotent) in EXPECTED.items():
        ann = tools[name].annotations
        assert ann is not None, name
        assert ann.readOnlyHint is read_only, name
        assert ann.destructiveHint is destructive, name
        assert ann.idempotentHint is idempotent, name
        assert ann.openWorldHint is True, name
        assert tools[name].title and tools[name].title != name
        assert len(tools[name].title) > len(name)


def test_every_parameter_is_described_and_the_return_shape_is_not_generic():
    tools = _tools()
    for name, tool in tools.items():
        props = tool.inputSchema.get("properties") or {}
        for pname, schema in props.items():
            text = schema.get("description") or ""
            assert text.strip(), f"{name}.{pname} has no description"
            assert "Example:" in text, f"{name}.{pname} has no example"
        out = tool.outputSchema or {}
        result = (out.get("properties") or {}).get("result") or {}
        desc = result.get("description") or ""
        assert desc.strip(), name
        assert "JSON text" in desc, name
        assert desc.strip().lower() != "result"
        body = tool.description or ""
        assert "Use when" in body and "don't use when" in body, name


def test_honest_limits_are_in_the_descriptions():
    tools = _tools()
    for name, phrases in REQUIRED_PHRASES.items():
        body = tools[name].description or ""
        for phrase in phrases:
            assert phrase in body, f"{name} missing {phrase!r}"


def test_lookup_parameter_says_agent_id_not_alias():
    tool = _tools()["xete_lookup_agent"]
    desc = tool.inputSchema["properties"]["agent_id_or_alias"]["description"]
    assert "Not a %alias" in desc
    assert "xete_alias_resolve" in desc
    assert "%xete" in desc
    assert "404" in desc
    # The argument name is part of the published contract.
    assert "agent_id_or_alias" in tool.inputSchema["properties"]


def test_lookup_does_not_resolve_aliases():
    """The parameter docs are a claim about this function. Lock the call it makes."""
    from xete_mcp.server import xete_lookup_agent

    src = inspect.getsource(xete_lookup_agent)
    assert "lookup_encryption_key" in src
    assert "resolve_recipient" not in src


def test_readme_states_how_it_works_and_the_glama_badge():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    for phrase in (
        "https://glama.ai/mcp/servers/xetenet/xete-mcp/badges/score.svg",
        "https://glama.ai/mcp/servers/xetenet/xete-mcp",
        "## How it works",
        "agent ids of keypair identities",
        "The subject is plaintext by default.",
        "reclaimable by the depositor by design",
        "checks the unsigned deposit",
        "This client enforces the spend cap before it signs.",
        "10000000 lamports (0.01 SOL)",
        "not supported yet",
        "Token-2022",
        "Metaplex Core",
        "basket trades",
    ):
        assert phrase in readme, phrase


def test_tool_functions_still_annotated_as_returning_str():
    """A structured return model would change json.loads callers. Keep the string."""
    from xete_mcp import server

    for name in EXPECTED:
        fn = getattr(server, name)
        ann = inspect.signature(fn, eval_str=True).return_annotation
        origin = getattr(ann, "__origin__", None)
        args = getattr(ann, "__args__", ())
        assert origin is not None and args and args[0] is str, name


def test_first_call_example_rejects_an_alias_without_lookup():
    import importlib.util

    path = REPO / "examples" / "first_call.py"
    spec = importlib.util.spec_from_file_location("first_call", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main(["%xete"]) == 2
    assert mod.main([]) == 2


def test_descriptions_stay_shorter_than_the_essays_they_replaced():
    tools = _tools()
    tree = ast.parse((REPO / "src" / "xete_mcp" / "server.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or node.name not in EXPECTED:
            continue
        doc = ast.get_docstring(node) or ""
        words = doc.split()
        assert len(words) <= 160, f"{node.name} is {len(words)} words"
        assert tools[node.name].description == doc
