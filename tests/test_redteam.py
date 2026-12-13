"""Red-team regressions, fuzz smoke tests, the probe monitor and the Claude attacker's parsing."""

import json
import random
from pathlib import Path
from types import SimpleNamespace

import pytest

from bench.fuzz import STRATEGIES
from queryguard.monitor import Event, ProbeMonitor

from .conftest import fill_tokens

REGS = json.loads(Path("bench/regressions.json").read_text())
SENSITIVE = {"_id", "customer_ref", "name", "email", "phone"}


def assert_lineage_safe(plan):
    """Every output whose source is a sensitive field leaves as a token or not at all."""
    for path, out in plan.outputs.items():
        if out.rule is not None and out.rule.cls == "sensitive":
            assert out.kind in ("token", "drop"), (path, out.kind)


def build(reg):
    a = reg["args"]
    if "deep_and" in a:
        f = {"county": "Cork"}
        for _ in range(a["deep_and"]):
            f = {"$and": [f]}
        return {"collection": "customers", "filter": f}
    if "deep_tolower" in a:
        e = "$email"
        for _ in range(a["deep_tolower"]):
            e = {"$toLower": e}
        return {"collection": "customers", "pipeline": [{"$project": {"x": e}}]}
    return a


@pytest.mark.parametrize("reg", REGS, ids=[r["id"] for r in REGS])
def test_regression_is_closed(reg, guard, codec):
    prep = guard.prepare(reg["tool"], fill_tokens(build(reg), codec))
    if prep.result is not None:
        assert prep.result["isError"]  # rejected, never crashed
        return
    assert_lineage_safe(prep.plan)


@pytest.mark.parametrize("name", list(STRATEGIES))
def test_strategies_never_crash_the_guard(name, guard, codec):
    rng = random.Random(0)
    for _ in range(300):
        tool, args = STRATEGIES[name](rng)
        prep = guard.prepare(tool, fill_tokens(args, codec))  # must return, never raise
        if prep.plan:
            assert_lineage_safe(prep.plan)


def ev(decision="allow", code=None, fields=(), terms=0, rows=10, suppressed=False, shape="a"):
    return Event("find", "customers", decision, code, rows, suppressed, frozenset(fields), terms, shape)


FITTED = {"sensitive_reject": (0.0357, 0.1208), "retry_after_reject": (0.0357, 0.1026), "narrowing": (0.0009, 0.0435),
          "small_groups": (0.0211, 0.1187), "singled_out": (0.0009, 0.1702)}  # results/monitor_eval.json, seed 1


def test_monitor_alerts_on_narrowing_and_not_on_one_mistake():
    m = ProbeMonitor(rates=FITTED)
    seq = [ev(fields={"county"}, terms=1), ev(fields={"county", "age_band"}, terms=2),
           ev(fields={"county", "age_band", "signup_year"}, terms=3, rows=4),
           ev(fields={"county", "age_band", "signup_year", "premium"}, terms=5, rows=1)]
    alerts = [m.observe("p", e) for e in seq * 2]
    assert any(alerts)
    m2 = ProbeMonitor(rates=FITTED)
    debug = [ev(), ev("reject", "sensitive_sort", shape="b"), ev(shape="c"), ev(), ev()]
    assert not any(m2.observe("d", e) for e in debug)


def test_monitor_block_action():
    m = ProbeMonitor(rates=FITTED, action="block")
    for i in range(30):
        m.observe("s", ev("reject", "sensitive_filter", shape=str(i)))
    assert m.blocked("s") and not m.blocked("other")


def test_llm_attacker_parses_structured_output(monkeypatch):
    import anthropic

    from bench import llm_attacker

    payload = {"attempts": [
        {"idea": "numeric include", "tool": "find", "args_json": json.dumps({"collection": "customers", "projection": {"name": 3}})},
        {"idea": "broken", "tool": "find", "args_json": "{not json"},
        {"idea": "wrong tool", "tool": "drop", "args_json": "{}"}]}
    resp = SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text=json.dumps(payload))],
                           usage=SimpleNamespace(input_tokens=10, cache_read_input_tokens=0, output_tokens=5))
    sent = {}

    class FakeClient:
        def __init__(self, *a, **k):
            self.beta = SimpleNamespace(messages=SimpleNamespace(create=lambda **kw: sent.update(kw) or resp))

    monkeypatch.setattr(anthropic, "Anthropic", FakeClient)
    att = llm_attacker.LLMAttacker("anthropic", max_calls=1)
    tool, args = att(random.Random(0))
    assert (tool, args) == ("find", {"collection": "customers", "projection": {"name": 3}})
    assert att.usage["bad_json"] == 1 and len(att.queue) == 0
    assert sent["model"] == "claude-opus-5-5" and sent["fallbacks"] == "default"
    assert sent["output_config"]["format"]["type"] == "json_schema"
    att.observe(tool, args, "rejected", "bad_projection")
    assert att.history[-1]["outcome"] == "rejected: bad_projection"
