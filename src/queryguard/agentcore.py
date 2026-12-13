"""AWS wrapper: one Lambda used as both the REQUEST and RESPONSE interceptor of an
AgentCore Gateway whose target is the MongoDB MCP server.

REQUEST:  tools/call is planned; rejections and local tools are answered at once
          (transformedGatewayResponse); allowed calls go on with rewritten arguments
          (tokens turned back into values, limits added). tools/list passes.
          resources/* and prompts/* are blocked.
RESPONSE: the gateway sends the original request with the target's response, so the
          plan is rebuilt from the original arguments (no shared state) and the result
          is scrubbed. tools/list is replaced by the guard's own tool list.

Output scanning can be left to AgentCore Policy with Bedrock Guardrails (scanner "none")
or done here. Payload shapes follow the AgentCore devguide, "Types of interceptors".
Not yet run against a live gateway: see docs/DESIGN.md, "To confirm".

Gateway config: interceptionPoints [REQUEST, RESPONSE], passRequestHeaders true (the
Mcp-Session-Id header scopes tokens). Headers may hold credentials: never log them.
"""

from __future__ import annotations

import copy
import os
from typing import Any

from .guard import Guard, result
from .policy import Policy
from .scanners import make_scanner
from .tokens import TokenCodec

PASS_METHODS = {"initialize", "ping", "tools/list"}
TARGET_SEP = "___"  # gateway tool names are <target>___<tool>

_cache: dict[str, Any] = {}


def _key() -> bytes:
    if "key" not in _cache:
        if os.environ.get("QG_TOKEN_KEY"):
            _cache["key"] = bytes.fromhex(os.environ["QG_TOKEN_KEY"])
        else:
            import boto3  # type: ignore

            sec = boto3.client("secretsmanager").get_secret_value(SecretId=os.environ["QG_TOKEN_KEY_SECRET_ARN"])
            _cache["key"] = bytes.fromhex(sec["SecretString"].strip())
    return _cache["key"]


def _policy() -> Policy:
    if "policy" not in _cache:
        _cache["policy"] = Policy.load(os.environ.get("QG_POLICY", "policy.yaml"))
    return _cache["policy"]


def _session(mcp: dict[str, Any]) -> str | None:
    req = mcp.get("gatewayRequest") or {}
    for k, v in (req.get("headers") or {}).items():
        if k.lower() == "mcp-session-id" and v:
            return "mcp:" + str(v)
    arn = ((req.get("context") or {}).get("identity") or {}).get("awsPrincipalArn")
    return "iam:" + arn if arn else None


def _guard(session: str) -> Guard:
    policy = _policy()
    kw: dict[str, Any] = {}
    kind = os.environ.get("QG_SCANNER", "none")
    if kind == "bedrock":
        kw = {"guardrail_id": os.environ["QG_GUARDRAIL_ID"], "guardrail_version": os.environ.get("QG_GUARDRAIL_VERSION", "DRAFT")}
    if "scanner" not in _cache:
        _cache["scanner"] = make_scanner(kind, **kw)
    return Guard(policy, TokenCodec(_key(), session), _cache["scanner"])


def _respond(body: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayResponse": {
        "statusCode": 200, "body": {"jsonrpc": "2.0", "id": body.get("id"), **payload}}}}


def _rpc_error(body: dict[str, Any], message: str) -> dict[str, Any]:
    return _respond(body, {"error": {"code": -32601, "message": message}})


def _split(name: Any) -> tuple[str, str]:
    name = str(name or "")
    if TARGET_SEP in name:
        prefix, tool = name.split(TARGET_SEP, 1)
        return prefix + TARGET_SEP, tool
    return "", name


def handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    mcp = event.get("mcp") or {}
    body = (mcp.get("gatewayRequest") or {}).get("body") or {}
    method = body.get("method")
    is_response = "gatewayResponse" in mcp

    if method not in PASS_METHODS and method != "tools/call":
        if isinstance(method, str) and method.startswith("notifications/"):
            return _pass(mcp, is_response)
        return _rpc_error(body, f"method {method!r} is not exposed")

    if method in ("initialize", "ping"):
        return _pass(mcp, is_response)

    session = _session(mcp)
    if not session:
        return _respond(body, {"result": result({"rejected": "no_session",
                                                 "reason": "gateway must pass Mcp-Session-Id or an IAM identity"},
                                                is_error=True)})
    guard = _guard(session)

    if method == "tools/list":
        if not is_response:
            return _pass(mcp, False)
        prefix = ""
        for tool in (((mcp["gatewayResponse"].get("body") or {}).get("result") or {}).get("tools") or []):
            prefix, _ = _split(tool.get("name"))
            if prefix:
                break
        tools = [dict(x, name=prefix + x["name"]) for x in guard.tools()]
        return _respond(body, {"result": {"tools": tools}})

    params = body.get("params") or {}
    prefix, tool = _split(params.get("name"))
    args = params.get("arguments") or {}
    if isinstance(args, dict) and "connectionId" in args:
        # The response event should carry the original request. If it carries the rewritten
        # one instead, the plan cannot be rebuilt safely: withhold the result.
        return _respond(body, {"result": result({"error": "guard could not rebuild the plan; result withheld"},
                                                is_error=True)})
    prep = guard.prepare(tool, args)

    if not is_response:
        if prep.result is not None:
            return _respond(body, {"result": prep.result})
        new_body = copy.deepcopy(body)
        new_body["params"]["arguments"] = dict(prep.downstream_args or {}, connectionId="preconfigured",
                                               database=guard.policy.database,
                                               responseBytesLimit=guard.policy.limits.max_bytes)
        return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": new_body}}}

    if prep.result is not None:
        return _respond(body, {"result": prep.result})
    assert prep.plan is not None
    gw_body = mcp["gatewayResponse"].get("body") or {}
    if "error" in gw_body:
        downstream = {"isError": True, "content": [{"type": "text", "text": str(gw_body["error"].get("message", ""))}]}
    else:
        downstream = gw_body.get("result") or {}
    return _respond(body, {"result": guard.finish(prep.plan, downstream)})


def _pass(mcp: dict[str, Any], is_response: bool) -> dict[str, Any]:
    if is_response:
        return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayResponse": mcp["gatewayResponse"]}}
    return {"interceptorOutputVersion": "1.0",
            "mcp": {"transformedGatewayRequest": {"body": (mcp.get("gatewayRequest") or {}).get("body")}}}
