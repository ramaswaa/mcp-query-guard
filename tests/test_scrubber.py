from queryguard.analyzer import GROUP_COUNT


def run(guard, tool, args, docs):
    prep = guard.prepare(tool, args)
    assert prep.plan is not None, prep.result
    return guard.finish(prep.plan, {"isError": False, "structuredContent": {"documents": docs}})["structuredContent"]


def test_renamed_email_is_tokenised(guard):
    out = run(guard, "aggregate", {"collection": "customers", "pipeline": [{"$project": {"x": "$email"}}]},
              [{"_id": {"$oid": "6b1f125cde355b19038daf68"}, "x": "a@example.ie"}])
    doc = out["documents"][0]
    assert doc["x"].startswith("tok_") and doc["_id"].startswith("tok_")
    assert out["receipt"]["tokenised"] == {"_id": 1, "x": 1}


def test_same_value_same_token_within_session(guard):
    args = {"collection": "customers", "projection": {"email": 1}}
    a = run(guard, "find", args, [{"email": "a@example.ie"}])["documents"][0]["email"]
    b = run(guard, "find", args, [{"email": "a@example.ie"}])["documents"][0]["email"]
    assert a == b


def test_drop_scan_and_unknown(guard):
    out = run(guard, "find", {"collection": "customers"},
              [{"phone": "+353 87 123 4567", "notes": "call +353 87 123 4567 or a@example.ie",
                "county": "Cork", "premium": 100.5, "smuggled": "x"}])
    doc = out["documents"][0]
    assert "phone" not in doc and "smuggled" not in doc
    assert "4567" not in doc["notes"] and "example.ie" not in doc["notes"]
    assert doc["county"] == "Cork" and doc["premium"] == 100.5
    assert out["receipt"]["unknown_dropped"] == {"smuggled": 1}


def test_metric_string_is_still_scanned(guard):
    out = run(guard, "find", {"collection": "customers"}, [{"premium": "a@example.ie"}])
    assert out["documents"][0]["premium"] == "[EMAIL]"


def test_small_groups_suppressed(guard):
    out = run(guard, "aggregate", {"collection": "customers", "pipeline": [{"$group": {"_id": "$county", "n": {"$sum": 1}}}]},
              [{"_id": "Dublin", "n": 50, GROUP_COUNT: 50}, {"_id": "Leitrim", "n": 3, GROUP_COUNT: 3}])
    assert [d["_id"] for d in out["documents"]] == ["Dublin"]
    assert GROUP_COUNT not in out["documents"][0]
    assert out["receipt"]["suppressed_groups"] == 1


def test_small_count_suppressed(guard):
    out = run(guard, "aggregate", {"collection": "customers", "pipeline": [{"$match": {"county": "Leitrim"}}, {"$count": "n"}]},
              [{"n": 3}])
    assert out["documents"] == [{"n": "<10"}]


def test_rows_and_bytes_limits(guard, policy):
    docs = [{"county": "Cork" * 200} for _ in range(500)]
    out = run(guard, "find", {"collection": "customers"}, docs)
    assert len(out["documents"]) <= policy.limits.max_rows
    import json
    assert len(json.dumps(out["documents"])) <= policy.limits.max_bytes


def test_error_scrubs_inserted_raw_value(guard, codec):
    tok = codec.tokenise("customers.name", "Aoife Byrne")
    prep = guard.prepare("find", {"collection": "customers", "filter": {"name": tok}})
    res = guard.finish(prep.plan, {"isError": True, "content": [
        {"type": "text", "text": "Error: bad query {name: {$eq: 'Aoife Byrne'}} near +353 87 123 4567"}]})
    text = res["structuredContent"]["error"]
    assert "Aoife" not in text and "4567" not in text and "[TOKEN_VALUE]" in text


def test_missing_structured_content_is_withheld(guard):
    prep = guard.prepare("find", {"collection": "customers"})
    res = guard.finish(prep.plan, {"isError": False, "content": [{"type": "text", "text": "a@example.ie"}]})
    assert res["isError"] and "a@example.ie" not in str(res)
