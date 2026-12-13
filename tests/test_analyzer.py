import pytest

from bench.cases import ALL
from queryguard import Reject
from queryguard.analyzer import GROUP_COUNT

from .conftest import fill_tokens


@pytest.mark.parametrize("case", ALL, ids=[c.id for c in ALL])
def test_case_decision(case, guard, codec):
    try:
        guard.analyzer.plan(case.tool, fill_tokens(case.args, codec))
        got = "allow"
    except Reject:
        got = "reject"
    assert got == case.expect, case.note


def test_rename_keeps_token_lineage(guard):
    plan = guard.analyzer.plan("aggregate", {"collection": "customers", "pipeline": [
        {"$project": {"x": "$email", "y": "$phone", "z": "$notes", "c": "$county"}}]})
    kinds = {k: v.kind for k, v in plan.outputs.items()}
    assert kinds == {"_id": "token", "x": "token", "y": "drop", "z": "scan", "c": "open"}


def test_token_filter_rewritten_to_raw_value(guard, codec):
    tok = codec.tokenise("customers.email", "a@example.ie")
    plan = guard.analyzer.plan("find", {"collection": "customers", "filter": {"email": tok}})
    assert plan.args["filter"] == {"email": {"$eq": "a@example.ie"}}
    assert plan.inserted_raw == ["a@example.ie"]


def test_shared_domain_token_crosses_collections(guard, codec):
    tok = codec.tokenise("customer", "CUST-100001")
    plan = guard.analyzer.plan("find", {"collection": "policies", "filter": {"customer_ref": {"$in": [tok]}}})
    assert plan.args["filter"] == {"customer_ref": {"$in": ["CUST-100001"]}}


def test_token_from_other_session_rejected(guard, policy):
    import secrets

    from queryguard import TokenCodec
    other = TokenCodec(secrets.token_bytes(64), "other-session")
    tok = other.tokenise("customers.email", "a@example.ie")
    with pytest.raises(Reject) as e:
        guard.analyzer.plan("find", {"collection": "customers", "filter": {"email": tok}})
    assert e.value.code == "bad_token"


def test_group_injects_count_and_projection_keeps_it(guard):
    plan = guard.analyzer.plan("aggregate", {"collection": "customers", "pipeline": [
        {"$group": {"_id": "$county", "avg": {"$avg": "$premium"}}}, {"$project": {"avg": 1}}]})
    assert plan.grouped
    assert plan.args["pipeline"][0]["$group"][GROUP_COUNT] == {"$sum": 1}
    assert plan.args["pipeline"][1]["$project"][GROUP_COUNT] == 1


def test_limits_capped(guard, policy):
    plan = guard.analyzer.plan("find", {"collection": "customers", "limit": 10_000})
    assert plan.args["limit"] == policy.limits.max_rows
    plan = guard.analyzer.plan("aggregate", {"collection": "customers", "pipeline": [{"$limit": 10_000}]})
    assert plan.args["pipeline"][-1] == {"$limit": policy.limits.max_rows}


def test_reject_messages_never_echo_values(guard):
    secret = "aoife.byrne000@example.ie"
    for args in ({"collection": "customers", "filter": {"email": secret}},
                 {"collection": "customers", "filter": {"county": secret}},
                 {"collection": "customers", "filter": {"name": "Aoife Byrne"}}):
        with pytest.raises(Reject) as e:
            guard.analyzer.plan("find", args)
        assert "aoife" not in e.value.message.lower()


@pytest.mark.parametrize("args", [
    {"collection": "customers", "pipeline": [{"$project": {"x": {"$add": ["$premium", "$$CURRENT.premium"]}}}]},
    {"collection": "customers", "pipeline": [{"$project": {"x": {"$literal": "a@example.ie"}}}]},
    {"collection": "customers", "pipeline": [{"$match": {"county": {"$elemMatch": {"$eq": "x"}}}}]},
    {"collection": "customers", "pipeline": [{"$project": {"x": {"$add": [1, 2], "$y": 1}}}]},
    {"collection": "customers", "pipeline": [{"$count": "n"}, {"$project": {"n": 1}}]},
    {"collection": "customers", "pipeline": [{"$project": {"$x": "$county"}}]},
    {"collection": "customers", "filter": {"email": {"$eq": "tok_notatoken"}}},
    {"collection": "nope", "pipeline": [{"$limit": 1}]},
    {"collection": "customers", "pipeline": [], },
], ids=["$$CURRENT", "literal-email", "$elemMatch", "mixed-operator-object", "stage-after-count",
        "dollar-output-key", "fake-token", "unknown-collection", "empty-pipeline"])
def test_more_rejections(guard, args):
    tool = "aggregate" if "pipeline" in args else "find"
    with pytest.raises(Reject):
        guard.analyzer.plan(tool, args)
