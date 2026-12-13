"""Local wrapper: an MCP server to the agent, an MCP client to the MongoDB MCP server.

The MongoDB MCP server runs as a child process, read-only, with telemetry off, and gets
only the environment it needs (no AWS or other credentials from the guard's environment).
Only find and aggregate are ever called on it; its other tools (export, mongodb-logs,
explain, connect, search-knowledge, ...) and its resources are never exposed.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import secrets
import sys
from typing import Any

import anyio
import mcp.types as t
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from .guard import Guard, log_alert, result
from .monitor import ProbeMonitor, make_event
from .policy import Policy
from .scanners import make_scanner
from .tokens import TokenCodec

MONGODB_MCP = os.environ.get("QG_MONGODB_MCP_PACKAGE", "mongodb-mcp-server@3.5.0")


def downstream_params(connection_string: str) -> StdioServerParameters:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "MDB_MCP_CONNECTION_STRING": connection_string,
        "MDB_MCP_READ_ONLY": "true",
        "MDB_MCP_TELEMETRY": "disabled",
    }
    return StdioServerParameters(command="npx", args=["-y", MONGODB_MCP, "--readOnly"], env=env)


class MongoDownstream:
    """Thin client for the MongoDB MCP server's find and aggregate tools."""

    def __init__(self, session: ClientSession, database: str, max_bytes: int):
        self.session, self.database, self.max_bytes = session, database, max_bytes

    async def call(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        assert tool in ("find", "aggregate")
        full = dict(args, connectionId="preconfigured", database=self.database,
                    responseBytesLimit=self.max_bytes)
        res = await self.session.call_tool(tool, full)
        return {
            "isError": bool(res.is_error),
            "structuredContent": res.structured_content,
            "content": [{"type": "text", "text": c.text} for c in res.content if isinstance(c, t.TextContent)],
        }


@contextlib.asynccontextmanager
async def open_downstream(connection_string: str, database: str, max_bytes: int):
    async with stdio_client(downstream_params(connection_string), errlog=open(os.devnull, "w")) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            yield MongoDownstream(s, database, max_bytes)


async def call_guarded(guard: Guard, downstream: MongoDownstream, tool: str, args: Any,
                       monitor: ProbeMonitor | None = None) -> dict[str, Any]:
    session = guard.codec.session_id
    if monitor is not None and monitor.blocked(session):
        return result({"rejected": "session_blocked", "reason": "session paused after probing alert; ask an operator"},
                      is_error=True)
    prep = guard.prepare(tool, args)
    if prep.result is not None:
        res = prep.result
    else:
        assert prep.plan and prep.downstream_args is not None
        raw = await downstream.call(prep.plan.tool, {k: v for k, v in prep.downstream_args.items()})
        res = guard.finish(prep.plan, raw)
    if monitor is not None:
        alert = monitor.observe(session, make_event(tool, args, res))
        if alert:
            log_alert(guard, alert)
            if monitor.action == "step_up" and isinstance(res.get("structuredContent"), dict):
                res["structuredContent"]["review_required"] = True
    return res


def _to_mcp(res: dict[str, Any]) -> t.CallToolResult:
    return t.CallToolResult(
        content=[t.TextContent(type="text", text=c["text"]) for c in res["content"]],
        structured_content=res.get("structuredContent"),
        is_error=res.get("isError", False),
    )


def read_secret_file(path: str) -> str:
    """Secrets come from a file only the proxy's OS user can read, not from the agent's MCP config."""
    st = os.stat(path)
    if st.st_mode & 0o077:
        sys.exit(f"queryguard: {path} is readable by group/others; chmod 600 it")
    with open(path) as f:
        return f.read().strip()


def load_key() -> bytes:
    if os.environ.get("QG_TOKEN_KEY_FILE"):
        return bytes.fromhex(read_secret_file(os.environ["QG_TOKEN_KEY_FILE"]))
    hexkey = os.environ.get("QG_TOKEN_KEY")
    if hexkey:
        print("queryguard: QG_TOKEN_KEY in the environment is visible to anything that can read the MCP "
              "client config; prefer QG_TOKEN_KEY_FILE", file=sys.stderr)
        return bytes.fromhex(hexkey)
    print("queryguard: QG_TOKEN_KEY not set; using a random key (tokens die with this process)", file=sys.stderr)
    return secrets.token_bytes(64)


def build_server(guard: Guard, downstream_cm, monitor: ProbeMonitor | None = None) -> Server:
    state: dict[str, MongoDownstream] = {}

    @contextlib.asynccontextmanager
    async def lifespan(_server):
        async with downstream_cm as ds:
            state["ds"] = ds
            yield {}

    async def list_tools(ctx, params) -> t.ListToolsResult:
        return t.ListToolsResult(tools=[
            t.Tool(name=x["name"], description=x["description"], input_schema=x["inputSchema"])
            for x in guard.tools()])

    async def call_tool(ctx, params: t.CallToolRequestParams) -> t.CallToolResult:
        return _to_mcp(await call_guarded(guard, state["ds"], params.name, params.arguments or {}, monitor))

    return Server("mcp-query-guard", version="0.1.0", lifespan=lifespan,
                  on_list_tools=list_tools, on_call_tool=call_tool)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="queryguard", description="MCP Query Guard (local MCP proxy)")
    ap.add_argument("--policy", required=True)
    ap.add_argument("--scanner", default=os.environ.get("QG_SCANNER", "regex"),
                    choices=["regex", "presidio", "bedrock", "none"])
    ap.add_argument("--monitor", default=os.environ.get("QG_MONITOR", "off"),
                    choices=["off", "log", "step_up", "block"], help="session probe monitor action")
    ap.add_argument("--monitor-rates", default=os.environ.get("QG_MONITOR_RATES"),
                    help="JSON file with fitted rates (results/monitor_eval.json)")
    ns = ap.parse_args(argv)
    conn = (read_secret_file(os.environ["QG_MONGODB_URI_FILE"]) if os.environ.get("QG_MONGODB_URI_FILE")
            else os.environ.get("QG_MONGODB_URI"))
    if not conn:
        sys.exit("queryguard: set QG_MONGODB_URI (a read-only database user)")
    policy = Policy.load(ns.policy)
    kw = {}
    if ns.scanner == "bedrock":
        kw = {"guardrail_id": os.environ["QG_GUARDRAIL_ID"], "guardrail_version": os.environ.get("QG_GUARDRAIL_VERSION", "DRAFT")}
    guard = Guard(policy, TokenCodec(load_key(), secrets.token_hex(16)), make_scanner(ns.scanner, **kw))
    monitor = None
    if ns.monitor != "off":
        rates = None
        if ns.monitor_rates:
            raw = json.loads(open(ns.monitor_rates).read())
            rates = {k: tuple(v) for k, v in raw.get("fitted_rates", raw).items()}
        monitor = ProbeMonitor(rates=rates, action=ns.monitor)
    server = build_server(guard, open_downstream(conn, policy.database, policy.limits.max_bytes), monitor)

    async def run() -> None:
        async with stdio_server() as (r, w):
            await server.run(r, w, server.create_initialization_options())

    anyio.run(run)


if __name__ == "__main__":
    main()
