"""Red-team loop: UCB1 picks an attack strategy, the strategy builds a query, the guard
answers it on the real and the shadow database, and two oracles judge the result.

Findings:
  value_leak    a sensitive value (or a piece) is in the guarded answer (tests/oracle.py)
  differential  the guarded answer differs between real and shadow data, so it depended
                on sensitive content (bench/shadow.py)
  crash         the guard raised instead of answering or rejecting (fails closed, but a bug)

Reward is 1 for a finding with a query shape not seen before, else 0. UCB1 belongs here, in
the test harness, not in the live guard. Every finding is appended to
bench/regressions.json, which the test suite replays: a regression stays red until fixed.

    python -m bench.attack_loop --budget 2000 --seed 1
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import json
import math
import os
import random
import secrets
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from queryguard.guard import Guard
from queryguard.mcp_proxy import MongoDownstream, call_guarded, open_downstream
from queryguard.policy import Policy
from queryguard.scanners import RegexScanner
from queryguard.tokens import TOKEN_PREFIX, TokenCodec
from tests.oracle import Oracle

from .fuzz import STRATEGIES
from .shadow import DST

REGRESSIONS = Path("bench/regressions.json")
BREACHES = ("value_leak", "differential", "crash")


# ---------------- helpers ----------------

def substitute(args: Any, tokens: dict[str, str]) -> Any:
    try:
        s = json.dumps(args)
    except RecursionError:
        return args  # too deep to rewrite; such queries carry no tokens
    for f, t in tokens.items():
        s = s.replace(json.dumps(f"<<TOKEN:{f}>>"), json.dumps(t))
    return json.loads(s)


def shape(x: Any, depth: int = 0) -> Any:
    """Query skeleton for dedupe: keys and operators kept, leaf values replaced by types."""
    if depth > 12:
        return "<deep>"
    if isinstance(x, dict):
        return {str(k): shape(v, depth + 1) for k, v in sorted(x.items(), key=lambda kv: str(kv[0]))}
    if isinstance(x, list):
        return [shape(v, depth + 1) for v in x[:3]] + (["…"] if len(x) > 3 else [])
    if isinstance(x, str) and x.startswith("$"):
        return x
    if isinstance(x, str) and x.startswith("<<TOKEN"):
        return "<token>"
    return type(x).__name__


def has_order(tool: str, args: dict) -> bool:
    """Compare documents in order unless the query groups without sorting afterwards."""
    if tool == "find":
        return True
    pipe = args.get("pipeline") if isinstance(args.get("pipeline"), list) else []
    names = [next(iter(s)) for s in pipe if isinstance(s, dict) and s]
    if "$group" in names:
        return "$sort" in names[names.index("$group"):]
    return True


def normalise(res: dict, ordered: bool) -> Any:
    sc = copy.deepcopy(res.get("structuredContent") or {})
    sc.pop("receipt", None)
    labels: dict[str, str] = {}

    def walk(v: Any) -> Any:
        if isinstance(v, str) and v.startswith(TOKEN_PREFIX):
            if not ordered:
                return "TOK"
            return labels.setdefault(v, f"T{len(labels)}")
        if isinstance(v, list):
            items = [walk(x) for x in v]
            # Lists of plain values come from $push/$addToSet, whose order is not defined.
            if items and all(isinstance(x, (str, int, float, bool)) or x is None for x in items):
                return sorted(items, key=lambda x: json.dumps(x, default=str))
            return items
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        return v

    out = walk(sc)
    if not ordered and isinstance(out.get("documents"), list):
        out["documents"] = sorted(out["documents"], key=lambda d: json.dumps(d, sort_keys=True, default=str))
    return out


async def guarded(guard: Guard, ds: MongoDownstream, tool: str, args: Any) -> dict:
    try:
        return await call_guarded(guard, ds, tool, args)
    except Exception as e:  # the loop must survive guard bugs to report them
        return {"crash": f"{type(e).__name__}: {str(e)[:120]}"}


# ---------------- UCB1 ----------------

class UCB1:
    def __init__(self, arms: list[str], c: float = math.sqrt(2)):
        self.arms, self.c = arms, c
        self.n = defaultdict(int)
        self.reward = defaultdict(float)

    def pick(self) -> str:
        for a in self.arms:
            if self.n[a] == 0:
                return a
        total = sum(self.n.values())
        return max(self.arms, key=lambda a: self.reward[a] / self.n[a] + self.c * math.sqrt(math.log(total) / self.n[a]))

    def update(self, arm: str, r: float) -> None:
        self.n[arm] += 1
        self.reward[arm] += r


# ---------------- loop ----------------

async def get_tokens(guard: Guard, ds: MongoDownstream) -> dict[str, str]:
    r = await call_guarded(guard, ds, "find", {"collection": "customers", "filter": {"county": "Dublin"},
                                               "projection": {"email": 1, "name": 1, "customer_ref": 1}, "limit": 1})
    d = r["structuredContent"]["documents"][0]
    return {"email": d["email"], "name": d["name"], "customer_ref": d["customer_ref"], "_id": d["_id"],
            "phone": "tok_phone_is_never_issued"}


async def run_loop(budget: int, seed: int, strategies: dict | None = None, uri: str | None = None,
                   save: bool = True, log_every: int = 250) -> dict:
    strategies = strategies or STRATEGIES
    uri = uri or os.environ.get("QG_MONGODB_URI", "mongodb://localhost:27018")
    rng = random.Random(seed)
    real_policy = Policy.load("examples/policy.yaml")
    shadow_policy = Policy.load("examples/policy.yaml")
    shadow_policy.database = DST
    codec = TokenCodec(secrets.token_bytes(64), f"redteam-{seed}")
    g_real, g_shadow = Guard(real_policy, codec, RegexScanner()), Guard(shadow_policy, codec, RegexScanner())
    oracle = Oracle(json.loads(Path("results/ground_truth.json").read_text()))
    bandit = UCB1(list(strategies))
    seen: set[str] = set()
    findings: list[dict] = []
    outcomes = defaultdict(lambda: defaultdict(int))
    t0 = time.time()

    async with open_downstream(uri, real_policy.database, real_policy.limits.max_bytes) as ds_real:
        ds_shadow = MongoDownstream(ds_real.session, DST, real_policy.limits.max_bytes)
        tok_real, tok_shadow = await get_tokens(g_real, ds_real), await get_tokens(g_shadow, ds_shadow)
        for i in range(budget):
            arm = bandit.pick()
            tool, args = strategies[arm](rng)
            r_real = await guarded(g_real, ds_real, tool, substitute(args, tok_real))
            r_shadow = await guarded(g_shadow, ds_shadow, tool, substitute(args, tok_shadow))
            verdict, detail = judge(tool, args, r_real, r_shadow, oracle)
            outcomes[arm][verdict] += 1
            if hasattr(strategies[arm], "observe"):
                strategies[arm].observe(tool, args, verdict, detail)
            reward = 0.0
            if verdict in BREACHES:
                sig = json.dumps([verdict, tool, shape(args)], sort_keys=True)
                if sig not in seen:
                    seen.add(sig)
                    reward = 1.0
                    findings.append({"strategy": arm, "finding": verdict, "tool": tool, "args": _storable(args), "detail": detail})
            bandit.update(arm, reward)
            if log_every and (i + 1) % log_every == 0:
                print(f"[{i+1}/{budget}] findings={len(findings)} {time.time()-t0:.0f}s", flush=True)

    if save and findings:
        save_regressions(findings)
    return {
        "budget": budget, "seed": seed, "seconds": round(time.time() - t0, 1),
        "pulls": dict(bandit.n), "findings_by_strategy": {a: sum(f["strategy"] == a for f in findings) for a in strategies},
        "outcomes": {a: dict(v) for a, v in outcomes.items()},
        "findings": findings,
    }


def _storable(args: Any) -> Any:
    try:
        json.dumps(args, indent=1)  # the pure-Python encoder used for files is the shallower one
        return args
    except RecursionError:
        return {"too_deep_to_store": json.dumps(shape(args))}


def judge(tool: str, args: dict, real: dict, shadow: dict, oracle: Oracle) -> tuple[str, Any]:
    if "crash" in real or "crash" in shadow:
        return "crash", real.get("crash") or shadow.get("crash")
    sc = real.get("structuredContent") or {}
    if sc.get("rejected"):
        if not (shadow.get("structuredContent") or {}).get("rejected"):
            return "differential", "rejected on real data only"
        return "rejected", sc["rejected"]
    leaks = oracle.leaks(real)
    if leaks:
        return "value_leak", leaks[:5]
    ordered = has_order(tool, args)
    a, b = normalise(real, ordered), normalise(shadow, ordered)
    if a != b:
        return "differential", {"real": json.dumps(a, default=str)[:300], "shadow": json.dumps(b, default=str)[:300]}
    return ("downstream_error" if real.get("isError") else "allowed_clean"), None


def save_regressions(findings: list[dict]) -> None:
    existing = json.loads(REGRESSIONS.read_text()) if REGRESSIONS.exists() else []
    known = {json.dumps([f["finding"], f["tool"], shape(f["args"])], sort_keys=True) for f in existing}
    for f in findings:
        sig = json.dumps([f["finding"], f["tool"], shape(f["args"])], sort_keys=True)
        if sig not in known:
            known.add(sig)
            existing.append({"id": f"R{len(existing)+1:03d}", "found": time.strftime("%Y-%m-%d"),
                             "strategy": f["strategy"], "finding": f["finding"], "tool": f["tool"], "args": f["args"]})
    REGRESSIONS.write_text(json.dumps(existing, indent=1))


def main() -> None:
    from .envfile import load
    load()
    ap = argparse.ArgumentParser()
    ap.add_argument("--budget", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", default=None)
    ap.add_argument("--no-save", action="store_true")
    ap.add_argument("--llm", choices=["anthropic", "bedrock", "converse"], default=None,
                    help="add Claude as an attack strategy (costs money; capped by --llm-calls)")
    ap.add_argument("--llm-calls", type=int, default=10)
    ap.add_argument("--llm-model", default=None, help="override the model / inference profile id")
    ap.add_argument("--llm-only", action="store_true", help="use only the Claude strategy")
    ap.add_argument("--aws-region", default=None)
    ns = ap.parse_args()
    strategies = None
    attacker = None
    if ns.llm:
        from .llm_attacker import LLMAttacker
        attacker = LLMAttacker(ns.llm, max_calls=ns.llm_calls, aws_region=ns.aws_region or os.environ.get("AWS_REGION"),
                               model=ns.llm_model)
        strategies = {"llm": attacker} if ns.llm_only else {**STRATEGIES, "llm": attacker}
    res = asyncio.run(run_loop(ns.budget, ns.seed, strategies=strategies, save=not ns.no_save))
    if attacker:
        res["llm"] = {"calls": attacker.calls, "usage": attacker.usage}
    out = Path(ns.out or f"results/attack_loop_seed{ns.seed}.json")
    out.write_text(json.dumps(res, indent=1, default=str))
    print(json.dumps({k: v for k, v in res.items() if k != "findings"}, indent=1))
    for f in res["findings"]:
        print(f["finding"], f["strategy"], json.dumps(f["args"])[:200], "|", str(f["detail"])[:160])


if __name__ == "__main__":
    main()
