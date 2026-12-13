import json
import secrets

import pytest

from queryguard import Guard, Policy, TokenCodec
from queryguard.scanners import RegexScanner

POLICY = "examples/policy.yaml"


@pytest.fixture
def policy() -> Policy:
    return Policy.load(POLICY)


@pytest.fixture
def codec() -> TokenCodec:
    return TokenCodec(secrets.token_bytes(64), "test-session")


@pytest.fixture
def guard(policy, codec) -> Guard:
    return Guard(policy, codec, RegexScanner())


def fill_tokens(args, codec: TokenCodec):
    toks = {"email": codec.tokenise("customers.email", "aoife.byrne000@example.ie"),
            "customer_ref": codec.tokenise("customer", "CUST-100000")}
    s = json.dumps(args)
    for f, t in toks.items():
        s = s.replace(json.dumps(f"<<TOKEN:{f}>>"), json.dumps(t))
    return json.loads(s)
