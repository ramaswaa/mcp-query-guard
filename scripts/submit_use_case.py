"""Submit Anthropic's one-time use-case form for Bedrock (PutUseCaseForModelAccess), then check status.

Needed once per AWS account for Claude models older than Opus 4.7 (Haiku 4.5, Sonnet 4.6, Opus 4.6).
The answers are a statement made in the account owner's name; fill them in yourself.

    python scripts/submit_use_case.py --company "..." --website "https://..." \
        --users internal --industry "Technology" --use-case "..."
    python scripts/submit_use_case.py --status
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, ".")
from bench.envfile import load  # noqa: E402

USERS = {"internal": "0", "external": "1", "both": "2"}
CHECK = ["anthropic.claude-opus-4-6-v1", "anthropic.claude-haiku-4-5-20251001-v1:0"]


def main() -> None:
    load()
    import boto3

    ap = argparse.ArgumentParser()
    ap.add_argument("--company")
    ap.add_argument("--website")
    ap.add_argument("--users", choices=list(USERS), default="internal")
    ap.add_argument("--industry")
    ap.add_argument("--other-industry", default="")
    ap.add_argument("--use-case")
    ap.add_argument("--status", action="store_true")
    ns = ap.parse_args()
    b = boto3.client("bedrock", region_name=os.environ.get("AWS_REGION", "eu-north-1"))

    if not ns.status:
        missing = [k for k in ("company", "website", "industry", "use_case") if not getattr(ns, k)]
        if missing:
            ap.error(f"missing: {', '.join('--' + m.replace('_', '-') for m in missing)}")
        form = {"companyName": ns.company[:128], "companyWebsite": ns.website[:128],
                "intendedUsers": USERS[ns.users], "industryOption": ns.industry[:128],
                "otherIndustryOption": ns.other_industry[:128], "useCases": ns.use_case[:8192]}
        b.put_use_case_for_model_access(formData=json.dumps(form))
        print("submitted")

    for m in CHECK:
        try:
            r = b.get_foundation_model_availability(modelId=m)
            print(m, r.get("agreementAvailability"), r.get("authorizationStatus"), r.get("entitlementAvailability"))
        except Exception as e:  # older botocore or no permission
            print(m, type(e).__name__, str(e)[:150])


if __name__ == "__main__":
    main()
