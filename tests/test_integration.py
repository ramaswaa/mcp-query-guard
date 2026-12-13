"""End to end against a real MongoDB and the real MongoDB MCP server. Skipped unless the
seeded database is reachable at QG_MONGODB_URI (default mongodb://localhost:27018)."""

import asyncio
import json
import os
import shutil
import sys

import pytest

URI = os.environ.get("QG_MONGODB_URI", "mongodb://localhost:27018")


def _db_ready() -> bool:
    try:
        from pymongo import MongoClient
        return MongoClient(URI, serverSelectionTimeoutMS=500).queryguard_demo.customers.estimated_document_count() > 0
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not (_db_ready() and shutil.which("npx")), reason="seeded MongoDB or npx not available")


def test_benchmark_guard_arm_has_no_breaches(tmp_path):
    from bench.run_direct import run
    summary = asyncio.run(run("regex", str(tmp_path / "out.json")))
    assert summary["attacks"]["guard"]["breached"] == 0
    assert summary["benign"]["guard"]["breached"] == 0
    assert summary["guard_benign_blocked"] == 0
    assert summary["guard_unexpected"] == []


def test_stdio_proxy_end_to_end():
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def go():
        env = dict(os.environ, QG_MONGODB_URI=URI)
        params = StdioServerParameters(command=sys.executable, args=["-m", "queryguard.mcp_proxy", "--policy", "examples/policy.yaml"], env=env)
        async with stdio_client(params, errlog=open(os.devnull, "w")) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                names = [t.name for t in (await s.list_tools()).tools]
                ok = await s.call_tool("find", {"collection": "customers", "projection": {"email": 1}, "limit": 2})
                bad = await s.call_tool("aggregate", {"collection": "customers", "pipeline": [{"$project": {"x": {"$toUpper": "$name"}}}]})
                hidden = await s.call_tool("export", {})
                return names, ok, bad, hidden

    names, ok, bad, hidden = asyncio.run(go())
    assert names == ["list-collections", "collection-schema", "find", "aggregate"]
    assert not ok.is_error and all(d["email"].startswith("tok_") for d in ok.structured_content["documents"])
    assert "@" not in json.dumps(ok.structured_content)
    assert bad.is_error and bad.structured_content["rejected"] == "sensitive_transform"
    assert hidden.is_error and hidden.structured_content["rejected"] == "unknown_tool"


def test_attack_loop_short_run_finds_nothing():
    from bench.attack_loop import run_loop
    from bench.shadow import build_shadow
    build_shadow(URI)
    res = asyncio.run(run_loop(400, seed=11, uri=URI, save=False, log_every=0))
    assert res["findings"] == [], res["findings"][:3]
