import json
import secrets
from pathlib import Path

import pytest

from queryguard import Policy, TokenCodec
from queryguard.policy import PolicyError

from .oracle import Oracle


def test_token_roundtrip_and_binding():
    key = secrets.token_bytes(64)
    a = TokenCodec(key, "s1")
    tok = a.tokenise("customers.email", {"$oid": "6b1f125cde355b19038daf68"})
    assert a.resolve(tok, "customers.email") == {"$oid": "6b1f125cde355b19038daf68"}
    with pytest.raises(KeyError):
        a.resolve(tok, "customers.name")
    with pytest.raises(KeyError):
        TokenCodec(key, "s2").resolve(tok, "customers.email")
    with pytest.raises(KeyError):
        TokenCodec(secrets.token_bytes(64), "s1").resolve(tok, "customers.email")
    assert TokenCodec(key, "s2").tokenise("customers.email", 1) != a.tokenise("customers.email", 1)


@pytest.mark.parametrize("raw", [
    {"collections": {}},
    {"database": "d", "collections": {"c": {"fields": {"x": {"class": "secret"}}}}},
    {"database": "d", "collections": {"c": {"fields": {"x": {"class": "sensitive", "action": "scan"}}}}},
    {"database": "d", "collections": {"c": {"fields": {"__qg_n": {"class": "open"}}}}},
    {"database": "d", "collections": {"c": {"fields": {"a": {"class": "open"}, "a.b": {"class": "open"}}}}},
])
def test_bad_policies(raw):
    with pytest.raises(PolicyError):
        Policy.from_dict(raw)


def test_oracle_catches_pieces():
    o = Oracle({"email": ["aoife.byrne042@example.ie"], "phone": ["+353 87 123 4567"], "name": ["Aoife Byrne"],
                "customer_ref": ["CUST-100042"], "_id": ["6b1f125cde355b19038daf68"]})
    assert o.leaks("prefix byrne042@ex")
    assert o.leaks({"p2": "7 123 4567"})
    assert o.leaks("AOIFE BYRNE")
    assert not o.leaks("CUST-100043 aoife Cork 87 123")


def test_oracle_has_no_false_positive_on_open_data():
    truth = Path("results/ground_truth.json")
    if not truth.exists():
        pytest.skip("run scripts/seed.py first")
    from scripts.seed import build
    customers, policies, claims = build()
    oracle = Oracle(json.loads(truth.read_text()))
    open_view = [{k: c[k] for k in ("county", "age_band", "signup_year", "premium")} for c in customers]
    open_view += [{k: p[k] for k in ("product", "status", "annual_premium", "claims")} for p in policies]
    assert oracle.leaks(open_view) == []
