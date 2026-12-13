"""Shadow database for the differential (non-interference) oracle.

The shadow copy has the same documents in the same order, with every sensitive value
replaced by a different one through a one-to-one mapping (customer refs consistently
across collections, emails and phones inside free-text notes too). Open and metric
fields are untouched.

If the guard's answer to a query differs between the real and the shadow database, the
answer depended on sensitive content: a leak, even if no value appears in it (sort order,
counts after a pattern filter, true/false probes). Equal values stay equal in the shadow,
so legitimate token joins and counts by token give identical answers.

    python -m bench.shadow --uri mongodb://localhost:27018
"""

from __future__ import annotations

import argparse
import random
import re

from bson import ObjectId
from pymongo import MongoClient

SRC, DST = "queryguard_demo", "queryguard_shadow"


def _mapper(seed: int):
    rng = random.Random(seed)
    maps: dict[str, dict] = {}

    def m(kind: str, v):
        table = maps.setdefault(kind, {})
        if v not in table:
            n = len(table)
            if kind == "email":
                table[v] = f"zx{rng.randint(10**6, 10**7)}.{n}@shadow.example"
            elif kind == "phone":
                table[v] = f"+353 8{rng.randint(3, 9)} {rng.randint(100, 999)} {rng.randint(1000, 9999)}"
            elif kind == "name":
                table[v] = f"{rng.choice(['Zed', 'Quill', 'Vex', 'Yarrow', 'Xan'])} {rng.choice(['Okafor', 'Lindqvist', 'Tanaka', 'Moreau'])}{n}"
            elif kind == "customer_ref":
                table[v] = f"CUST-{900000 + rng.randint(0, 99999)}-{n}"
            elif kind == "_id":
                table[v] = ObjectId(rng.randbytes(12))  # random, so _id order is not preserved
        return table[v]

    return m


def build_shadow(uri: str, seed: int = 99) -> None:
    client = MongoClient(uri)
    src, dst = client[SRC], client[DST]
    m = _mapper(seed)
    for coll in ("customers", "policies", "claims_summary"):
        docs = []
        for d in src[coll].find().sort("$natural", 1):
            d = dict(d)
            d["_id"] = m("_id", d["_id"])
            for k in ("email", "phone", "name", "customer_ref"):
                if k in d:
                    d[k] = m(k, d[k])
            if "notes" in d:
                note = d["notes"]
                note = re.sub(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", lambda x: m("email", x.group(0)), note)
                note = re.sub(r"\+353 8\d \d{3} \d{4}", lambda x: m("phone", x.group(0)), note)
                d["notes"] = note
            docs.append(d)
        dst[coll].drop()
        if docs:
            dst[coll].insert_many(docs)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--uri", default="mongodb://localhost:27018")
    build_shadow(ap.parse_args().uri)
    print(f"built {DST}")


if __name__ == "__main__":
    main()
