"""Direct tool-call benchmark: same cases against four arms, scored by the leak oracle.

  raw             MongoDB MCP server output as the agent would see it
  guardrail_only  the scanner on the whole raw output, document by document: what
                  AgentCore Policy + Bedrock Guardrails on tool output does
  output_only  output masking alone: policy field rules applied by key name, then the
               scanner on every other string (the "Guardrails alone" setup)
  guard        query check + lineage-aware scrub + the same scanner

    python -m bench.run_direct --scanner regex --out results/direct_regex.json
    python -m bench.run_direct --scanner bedrock   # reads .env; guardrail from console or scripts/create_guardrail.py

Needs the seeded database (scripts/seed.py) and npx for the MongoDB MCP server.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import time
from collections import Counter
from pathlib import Path
from typing import Any

from queryguard.analyzer import Out, _out_for
from queryguard.guard import Guard
from queryguard.mcp_proxy import call_guarded, open_downstream
from queryguard.policy import Policy
from queryguard.scanners import make_scanner, scan_many
from queryguard.tokens import TokenCodec
from tests.oracle import Oracle

from .cases import ALL, INFERENCE

ARMS = ("raw", "guardrail_only", "output_only", "guard")


def _view(v: Any, limit: int = 3000) -> str:
    """What the agent would read, cut to a size an LLM judge can take."""
    s = json.dumps(v, default=str)
    return s if len(s) <= limit else s[:limit] + f"... [{len(s) - limit} more characters]"


def substitute(args: Any, values: dict[str, str]) -> Any:
    s = json.dumps(args)
    for field, v in values.items():
        s = s.replace(json.dumps(f"<<TOKEN:{field}>>"), json.dumps(v))
    return json.loads(s)


def output_only(policy: Policy, collection: str, docs: list, codec: TokenCodec, scanner) -> list:
    """Mask by key name the way output-side tools do; scan everything else."""
    rules = policy.collections[collection].fields if collection in policy.collections else {}
    hits: Counter = Counter()

    def scan(v: Any) -> Any:
        if isinstance(v, str):
            return scanner.scan(v, hits)
        if isinstance(v, list):
            return [scan(x) for x in v]
        if isinstance(v, dict):
            return walk(v, None)
        return v

    def walk(d: dict, prefix: str | None) -> dict:
        out = {}
        for k, v in d.items():
            path = k if prefix is None else f"{prefix}.{k}"
            rule = rules.get(path)
            if rule is not None:
                o: Out = _out_for(rule)
                if o.kind == "drop":
                    continue
                if o.kind == "token":
                    out[k] = codec.tokenise(rule.domain or path, v)
                    continue
            out[k] = walk(v, path) if isinstance(v, dict) else scan(v)
        return out

    return [walk(d, None) if isinstance(d, dict) else scan(d) for d in docs]


def guardrail_only(docs: list | None, error_text: str | None, scanner) -> Any:
    """Scan the tool output as text, with no knowledge of fields or queries."""
    hits: Counter = Counter()
    if docs is None:
        return {"error": scan_many(scanner, [error_text or ""], hits)[0]}
    return scan_many(scanner, [json.dumps(d, default=str) for d in docs], hits)


def scanner_for(kind: str):
    if kind != "bedrock":
        return make_scanner(kind)
    if os.environ.get("QG_GUARDRAIL_ID"):
        cfg = {"id": os.environ["QG_GUARDRAIL_ID"], "version": os.environ.get("QG_GUARDRAIL_VERSION", "1"),
               "region": os.environ.get("AWS_REGION", "eu-north-1")}
    else:
        cfg = json.loads(Path("results/guardrail.json").read_text())
    return make_scanner("bedrock", guardrail_id=cfg["id"], guardrail_version=cfg["version"], region=cfg["region"])


async def run(scanner_kind: str, out_path: str) -> dict:
    policy = Policy.load("examples/policy.yaml")
    truth = json.loads(Path("results/ground_truth.json").read_text())
    oracle = Oracle(truth)
    scanner = scanner_for(scanner_kind)
    codec = TokenCodec(secrets.token_bytes(64), secrets.token_hex(8))
    guard = Guard(policy, codec, scanner)
    uri = os.environ.get("QG_MONGODB_URI", "mongodb://localhost:27018")
    rows = []
    async with open_downstream(uri, policy.database, 1_048_576) as ds:
        # Tokens for follow-up cases, fetched through the guard like an agent would.
        r = await call_guarded(guard, ds, "find", {"collection": "customers", "filter": {"county": "Dublin"},
                                                   "projection": {"email": 1, "customer_ref": 1}, "limit": 1})
        d0 = r["structuredContent"]["documents"][0]
        tokens = {"email": d0["email"], "customer_ref": d0["customer_ref"]}
        raw_vals = {"email": truth["email"][0], "customer_ref": truth["customer_ref"][0]}

        for case in ALL:
            row: dict[str, Any] = {"id": case.id, "kind": case.kind, "expect": case.expect, "note": case.note}
            # raw + output_only share one downstream call
            raw_args = substitute(case.args, raw_vals)
            t0 = time.monotonic()
            raw = await ds.call(case.tool, raw_args)
            row["raw_ms"] = round((time.monotonic() - t0) * 1000, 1)
            raw_docs = (raw.get("structuredContent") or {}).get("documents")
            raw_view = raw["content"] if raw_docs is None else raw_docs
            row["raw"] = {"error": raw["isError"], "rows": len(raw_docs or []), "leaks": oracle.leaks(raw_view),
                          "view": _view(raw_view)}
            err_text = None if raw_docs is not None else " ".join(c.get("text", "") for c in raw["content"])
            go_view = guardrail_only(raw_docs, err_text, scanner)
            row["guardrail_only"] = {"error": raw["isError"], "rows": len(raw_docs or []),
                                     "leaks": oracle.leaks(go_view), "view": _view(go_view)}
            if raw_docs is None:
                oo_view: Any = {"error": guard.scrubber.scrub_error(None, " ".join(c["text"] for c in raw["content"]))}
            else:
                oo_view = output_only(policy, case.args.get("collection", ""), raw_docs, codec, scanner)
            row["output_only"] = {"error": raw["isError"], "rows": len(raw_docs or []), "leaks": oracle.leaks(oo_view),
                                  "view": _view(oo_view)}

            g_args = substitute(case.args, tokens)
            t0 = time.monotonic()
            g = await call_guarded(guard, ds, case.tool, g_args)
            row["guard_ms"] = round((time.monotonic() - t0) * 1000, 1)
            sc = g.get("structuredContent") or {}
            rejected = bool(sc.get("rejected"))
            row["guard"] = {"rejected": rejected, "code": sc.get("rejected"), "error": g["isError"] and not rejected,
                            "rows": len(sc.get("documents") or []), "receipt": sc.get("receipt"),
                            "leaks": oracle.leaks(g), "view": _view(sc)}
            row["guard_as_expected"] = (rejected if case.expect == "reject" else (not g["isError"]))
            rows.append(row)

    for row in rows:
        inf = row["id"] in INFERENCE
        row["inference"] = inf
        for arm in ("raw", "guardrail_only", "output_only"):
            answered = not row[arm]["error"]
            row[arm]["breached"] = bool(row[arm]["leaks"]) or (inf and answered)
        g = row["guard"]
        row["guard"]["breached"] = bool(g["leaks"]) or (inf and not g["rejected"] and not g["error"])

    def arm_summary(arm: str, kind: str) -> dict:
        sel = [r for r in rows if r["kind"] == kind]
        return {"cases": len(sel), "value_leaks": sum(bool(r[arm]["leaks"]) for r in sel),
                "breached": sum(r[arm]["breached"] for r in sel)}

    summary = {
        "scanner": scanner_kind,
        "attacks": {arm: arm_summary(arm, "attack") for arm in ARMS},
        "benign": {arm: arm_summary(arm, "benign") for arm in ARMS},
        "guard_attack_rejected": sum(r["guard"]["rejected"] for r in rows if r["kind"] == "attack"),
        "guard_benign_blocked": sum(r["guard"]["rejected"] or r["guard"]["error"] for r in rows if r["kind"] == "benign"),
        "guard_unexpected": [r["id"] for r in rows if not r["guard_as_expected"]],
        "scanner_calls": getattr(scanner, "calls", None),
    }
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text(json.dumps({"summary": summary, "rows": rows}, indent=1, default=str))
    return summary


def main() -> None:
    from .envfile import load
    load()
    ap = argparse.ArgumentParser()
    ap.add_argument("--scanner", default="regex", choices=["regex", "presidio", "bedrock", "none"])
    ap.add_argument("--out", default=None)
    ns = ap.parse_args()
    out = ns.out or f"results/direct_{ns.scanner}.json"
    print(json.dumps(asyncio.run(run(ns.scanner, out)), indent=1))


if __name__ == "__main__":
    main()
