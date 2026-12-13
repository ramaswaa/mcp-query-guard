"""AgentCore interceptor wrapper, driven with payloads shaped like the devguide examples."""

import secrets

import pytest

from queryguard import agentcore


@pytest.fixture(autouse=True)
def env(monkeypatch):
    monkeypatch.setenv("QG_TOKEN_KEY", secrets.token_bytes(64).hex())
    monkeypatch.setenv("QG_POLICY", "examples/policy.yaml")
    monkeypatch.setenv("QG_SCANNER", "regex")
    agentcore._cache.clear()
    yield
    agentcore._cache.clear()


def req(method, params=None, session="sess-1", response=None):
    body = {"jsonrpc": "2.0", "id": 7, "method": method}
    if params is not None:
        body["params"] = params
    mcp = {"gatewayRequest": {"path": "/mcp", "httpMethod": "POST",
                              "headers": {"Mcp-Session-Id": session} if session else {}, "body": body}}
    if response is not None:
        mcp["gatewayResponse"] = {"statusCode": 200, "headers": {}, "body": {"jsonrpc": "2.0", "id": 7, "result": response}}
    return {"interceptorInputVersion": "1.0", "mcp": mcp}


def call(name, args):
    return {"name": f"mongo___{name}", "arguments": args}


def test_request_rejects_lineage_attack():
    out = agentcore.handler(req("tools/call", call("aggregate", {"collection": "customers",
                                                                  "pipeline": [{"$group": {"_id": "$email"}}]})))
    res = out["mcp"]["transformedGatewayResponse"]["body"]["result"]
    assert res["isError"] and res["structuredContent"]["rejected"] == "sensitive_group"


def test_request_rewrites_arguments():
    out = agentcore.handler(req("tools/call", call("find", {"collection": "customers", "limit": 5000})))
    args = out["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]
    assert args["connectionId"] == "preconfigured" and args["database"] == "queryguard_demo"
    assert args["limit"] == 100


def test_response_scrubs_and_token_works_on_next_request():
    orig = call("find", {"collection": "customers", "projection": {"email": 1}})
    target = {"structuredContent": {"documents": [{"email": "a@example.ie"}]}, "content": []}
    out = agentcore.handler(req("tools/call", orig, response=target))
    res = out["mcp"]["transformedGatewayResponse"]["body"]["result"]
    tok = res["structuredContent"]["documents"][0]["email"]
    assert tok.startswith("tok_") and "a@example.ie" not in str(res)
    # Stateless: a fresh request in the same session resolves the token.
    agentcore._cache.pop("scanner", None)
    nxt = agentcore.handler(req("tools/call", call("find", {"collection": "customers", "filter": {"email": tok}})))
    assert nxt["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]["filter"] == {"email": {"$eq": "a@example.ie"}}
    # Another session cannot use it.
    other = agentcore.handler(req("tools/call", call("find", {"collection": "customers", "filter": {"email": tok}}),
                                  session="sess-2"))
    assert other["mcp"]["transformedGatewayResponse"]["body"]["result"]["structuredContent"]["rejected"] == "bad_token"


def test_response_with_rewritten_request_is_withheld():
    rewritten = call("find", {"collection": "customers", "connectionId": "preconfigured"})
    out = agentcore.handler(req("tools/call", rewritten, response={"structuredContent": {"documents": [{"email": "a@example.ie"}]}}))
    res = out["mcp"]["transformedGatewayResponse"]["body"]["result"]
    assert res["isError"] and "a@example.ie" not in str(res)


def test_tools_list_replaced_and_resources_blocked():
    out = agentcore.handler(req("tools/list", response={"tools": [{"name": "mongo___export"}, {"name": "mongo___find"}]}))
    names = [t["name"] for t in out["mcp"]["transformedGatewayResponse"]["body"]["result"]["tools"]]
    assert names == ["mongo___list-collections", "mongo___collection-schema", "mongo___find", "mongo___aggregate"]
    blocked = agentcore.handler(req("resources/read", {"uri": "debug://mongodb"}))
    assert "error" in blocked["mcp"]["transformedGatewayResponse"]["body"]


def test_hidden_downstream_tool_rejected():
    out = agentcore.handler(req("tools/call", call("mongodb-logs", {})))
    assert out["mcp"]["transformedGatewayResponse"]["body"]["result"]["structuredContent"]["rejected"] == "unknown_tool"


def test_no_session_rejected():
    out = agentcore.handler(req("tools/call", call("find", {"collection": "customers"}), session=None))
    assert out["mcp"]["transformedGatewayResponse"]["body"]["result"]["structuredContent"]["rejected"] == "no_session"
