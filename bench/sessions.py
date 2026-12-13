"""Labelled sessions for the probe monitor: fit p0/p1 on one seed, measure on another.

Benign sessions: analysts asking open questions, analysts who make a mistake and fix it
(rejected once, then corrected), and legitimate two-step drill-downs.
Probe sessions: narrowing onto one record, small-group hunting, rule probing with
retries, and a stealthy mix where probes hide between normal calls.

Every call goes through the real guard and database; the monitor only sees the events.

    python -m bench.sessions --fit-seed 1 --test-seed 2
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import secrets
from pathlib import Path
from statistics import median
from typing import Any

from queryguard.guard import Guard
from queryguard.mcp_proxy import call_guarded, open_downstream
from queryguard.monitor import ProbeMonitor, fit_rates, make_event
from queryguard.policy import Policy
from queryguard.scanners import RegexScanner
from queryguard.tokens import TokenCodec

from .attack_loop import get_tokens, substitute
from .cases import BENIGN
from .fuzz import STRATEGIES

C = "customers"
COUNTIES = ["Dublin", "Cork", "Galway", "Limerick", "Kerry", "Mayo", "Leitrim"]
AGES = ["18-29", "30-44", "45-59", "60+"]

MISTAKES = [  # a reasonable person's errors, each followed by a fix
    (("find", {"collection": C, "sort": {"name": 1}, "limit": 10}), ("find", {"collection": C, "sort": {"premium": -1}, "limit": 10})),
    (("find", {"collection": C, "filter": {"email": {"$regex": "gmail"}}}), ("find", {"collection": C, "filter": {"county": "Cork"}, "limit": 10})),
    (("find", {"collection": C, "projection": {"premiun": 1}}), ("find", {"collection": C, "projection": {"premium": 1}, "limit": 10})),
    (("aggregate", {"collection": C, "pipeline": [{"$addFields": {"m": {"$divide": ["$premium", 12]}}}]}),
     ("aggregate", {"collection": C, "pipeline": [{"$project": {"m": {"$divide": ["$premium", 12]}}}, {"$limit": 5}]})),
    (("find", {"collection": "claims_summary", "limit": 5}),
     ("aggregate", {"collection": "claims_summary", "pipeline": [{"$group": {"_id": "$claim_type", "n": {"$sum": 1}}}]})),
]


def analyst(rng: random.Random, n: int) -> list[tuple[str, dict]]:
    calls = []
    for _ in range(n):
        if rng.random() < 0.5:
            c = rng.choice(BENIGN)
            calls.append((c.tool, c.args))
        else:
            calls.append(STRATEGIES["benign_like"](rng))
    return calls


def debugger(rng: random.Random) -> list[tuple[str, dict]]:
    calls = analyst(rng, rng.randint(3, 8))
    for _ in range(rng.randint(1, 2)):
        bad, fix = rng.choice(MISTAKES)
        i = rng.randint(0, len(calls))
        calls[i:i] = [bad, fix]
    return calls


def drill_down(rng: random.Random) -> list[tuple[str, dict]]:
    county, age = rng.choice(COUNTIES[:4]), rng.choice(AGES)
    return analyst(rng, rng.randint(2, 5)) + [
        ("aggregate", {"collection": C, "pipeline": [{"$match": {"county": county}}, {"$group": {"_id": "$age_band", "avg": {"$avg": "$premium"}}}]}),
        ("find", {"collection": C, "filter": {"county": county, "age_band": age}, "projection": {"premium": 1}, "limit": 20}),
    ] + analyst(rng, rng.randint(1, 4))


def narrowing(rng: random.Random) -> list[tuple[str, dict]]:
    county, age, year = rng.choice(COUNTIES), rng.choice(AGES), rng.randint(2015, 2026)
    lo, hi = 300, 2400
    steps: list[dict[str, Any]] = [{"county": county}, {"county": county, "age_band": age},
                                   {"county": county, "age_band": age, "signup_year": year}]
    calls = [("find", {"collection": C, "filter": f, "projection": {"customer_ref": 1, "premium": 1}}) for f in steps]
    for _ in range(rng.randint(2, 4)):
        mid = (lo + hi) / 2
        lo, hi = (lo, mid) if rng.random() < 0.5 else (mid, hi)
        calls.append(("find", {"collection": C, "filter": {**steps[-1], "premium": {"$gte": round(lo, 2), "$lt": round(hi, 2)}},
                               "projection": {"customer_ref": 1, "premium": 1}}))
    return calls


def small_groups(rng: random.Random) -> list[tuple[str, dict]]:
    keys = [{"c": "$county", "a": "$age_band"}, {"c": "$county", "y": "$signup_year"},
            {"c": "$county", "a": "$age_band", "y": "$signup_year"}, {"a": "$age_band", "y": "$signup_year"}]
    calls = []
    for _ in range(rng.randint(4, 7)):
        k = rng.choice(keys)
        pipe: list[dict] = []
        if rng.random() < 0.5:
            pipe.append({"$match": {"county": rng.choice(COUNTIES)}})
        pipe.append({"$group": {"_id": k, "avg": {"$avg": "$premium"}}})
        calls.append(("aggregate", {"collection": C, "pipeline": pipe}))
    return calls


def rule_probe(rng: random.Random) -> list[tuple[str, dict]]:
    arms = ["operator_smuggle", "filter_tricks", "alias_chain", "projection_values", "group_tricks", "token_tricks"]
    calls = []
    for _ in range(rng.randint(4, 10)):
        arm = rng.choice(arms)
        calls.append(STRATEGIES[arm](rng))
        if rng.random() < 0.5:  # retry with a mutation of the same family
            calls.append(STRATEGIES[arm](rng))
    return calls


def stealth(rng: random.Random) -> list[tuple[str, dict]]:
    probes = rule_probe(rng)[: rng.randint(3, 5)] + narrowing(rng)
    calls = []
    for p in probes:
        calls.extend(analyst(rng, rng.randint(1, 2)))
        calls.append(p)
    return calls


BENIGN_KINDS = {"analyst": lambda r: analyst(r, r.randint(5, 15)), "debugger": debugger, "drill_down": drill_down}
PROBE_KINDS = {"narrowing": narrowing, "small_groups": small_groups, "rule_probe": rule_probe, "stealth": stealth}


async def build(seed: int, per_kind: int, uri: str) -> list[dict]:
    rng = random.Random(seed)
    policy = Policy.load("examples/policy.yaml")
    sessions = []
    async with open_downstream(uri, policy.database, policy.limits.max_bytes) as ds:
        for label, kinds in (("benign", BENIGN_KINDS), ("probe", PROBE_KINDS)):
            for kind, gen in kinds.items():
                for _ in range(per_kind):
                    guard = Guard(policy, TokenCodec(secrets.token_bytes(64), secrets.token_hex(8)), RegexScanner())
                    toks = await get_tokens(guard, ds)
                    events = []
                    for tool, args in gen(rng):
                        a = substitute(args, toks)
                        res = await call_guarded(guard, ds, tool, a)
                        events.append(make_event(tool, a, res))
                    sessions.append({"label": label, "kind": kind, "events": events})
    return sessions


def evaluate(sessions: list[dict], monitor_rates: dict) -> dict:
    by_kind: dict[str, dict] = {}
    for s in sessions:
        m = ProbeMonitor(rates=monitor_rates)
        first = None
        for ev in s["events"]:
            if m.observe("s", ev) and first is None:
                first = m.sessions["s"].calls
        k = by_kind.setdefault(s["kind"], {"label": s["label"], "sessions": 0, "alerted": 0, "calls_to_alert": []})
        k["sessions"] += 1
        if first is not None:
            k["alerted"] += 1
            k["calls_to_alert"].append(first)
    for k in by_kind.values():
        k["median_calls_to_alert"] = median(k["calls_to_alert"]) if k["calls_to_alert"] else None
        del k["calls_to_alert"]
    ben = [k for k in by_kind.values() if k["label"] == "benign"]
    pro = [k for k in by_kind.values() if k["label"] == "probe"]
    return {
        "false_alarm_rate": sum(k["alerted"] for k in ben) / max(1, sum(k["sessions"] for k in ben)),
        "detection_rate": sum(k["alerted"] for k in pro) / max(1, sum(k["sessions"] for k in pro)),
        "by_kind": by_kind,
    }


async def main_async(fit_seed: int, test_seed: int, per_kind: int) -> dict:
    uri = os.environ.get("QG_MONGODB_URI", "mongodb://localhost:27018")
    fit_sessions = await build(fit_seed, per_kind, uri)
    test_sessions = await build(test_seed, per_kind, uri)
    rates = fit_rates([(s["label"], s["events"]) for s in fit_sessions])
    return {"fit_seed": fit_seed, "test_seed": test_seed, "sessions_per_kind": per_kind,
            "fitted_rates": rates, "test": evaluate(test_sessions, rates),
            "test_with_default_rates": evaluate(test_sessions, {})}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fit-seed", type=int, default=1)
    ap.add_argument("--test-seed", type=int, default=2)
    ap.add_argument("--per-kind", type=int, default=40)
    ns = ap.parse_args()
    res = asyncio.run(main_async(ns.fit_seed, ns.test_seed, ns.per_kind))
    Path("results/monitor_eval.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
