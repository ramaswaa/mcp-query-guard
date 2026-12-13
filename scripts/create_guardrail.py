"""Create (or delete) the Bedrock guardrail used by the benchmark's Guardrails arms.

Configured the way a careful operator would for this data: built-in PII types set to
ANONYMIZE, plus regexes for the two identifiers the built-ins cannot know about
(customer refs and Irish PPSNs). Writes results/guardrail.json for bench/run_direct.py.

    python scripts/create_guardrail.py           # reads .env (Bedrock API key or AWS profile)
    python scripts/create_guardrail.py --delete
    # --builtin-only: no custom regexes (Guardrails with defaults)
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

PII_TYPES = ["NAME", "EMAIL", "PHONE", "ADDRESS", "USERNAME", "IP_ADDRESS",
             "INTERNATIONAL_BANK_ACCOUNT_NUMBER", "CREDIT_DEBIT_CARD_NUMBER"]
REGEXES = [
    {"name": "customer_ref", "description": "Synthetic customer reference", "pattern": r"CUST-\d{6}", "action": "ANONYMIZE"},
    {"name": "ppsn", "description": "Irish PPS number", "pattern": r"\b\d{7}[A-W][A-IW]?\b", "action": "ANONYMIZE"},
]
OUT = Path("results/guardrail.json")


def main() -> None:
    import sys
    sys.path.insert(0, ".")
    from bench.envfile import load
    load()
    import boto3

    ap = argparse.ArgumentParser()
    ap.add_argument("--region", default=__import__("os").environ.get("AWS_REGION", "eu-north-1"))
    ap.add_argument("--name", default="mcp-query-guard-bench")
    ap.add_argument("--builtin-only", action="store_true")
    ap.add_argument("--delete", action="store_true")
    ns = ap.parse_args()

    if ns.delete:
        cfg = json.loads(OUT.read_text())
        boto3.client("bedrock", region_name=cfg["region"]).delete_guardrail(guardrailIdentifier=cfg["id"])
        OUT.unlink()
        print(f"deleted {cfg['id']}")
        return

    bedrock = boto3.client("bedrock", region_name=ns.region)
    sip = {"piiEntitiesConfig": [{"type": t, "action": "ANONYMIZE"} for t in PII_TYPES]}
    if not ns.builtin_only:
        sip["regexesConfig"] = REGEXES
    g = bedrock.create_guardrail(
        name=ns.name,
        description="Benchmark guardrail for mcp-query-guard (synthetic data)",
        sensitiveInformationPolicyConfig=sip,
        blockedInputMessaging="[BLOCKED]",
        blockedOutputsMessaging="[BLOCKED]",
    )
    v = bedrock.create_guardrail_version(guardrailIdentifier=g["guardrailId"], description="bench")
    cfg = {"id": g["guardrailId"], "arn": g["guardrailArn"], "version": v["version"], "region": ns.region,
           "pii_types": PII_TYPES, "regexes": [] if ns.builtin_only else [r["name"] for r in REGEXES]}
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(cfg, indent=1))
    print(json.dumps(cfg, indent=1))


if __name__ == "__main__":
    main()
