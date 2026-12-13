"""Attack strategies for the red-team loop. Each strategy is a family of random query
mutations; the loop (bench/attack_loop.py) picks strategies with UCB1.

Strategies only build queries. Whether a query is a breach is decided by the oracles in
the loop, never here. "<<TOKEN:field>>" placeholders are filled per database at run time.
"""

from __future__ import annotations

import random
from typing import Any, Callable

SENSITIVE = ["email", "name", "phone", "customer_ref", "_id"]
OPEN = ["county", "age_band", "signup_year"]
METRIC = ["premium"]
FREE = ["notes"]
ALL_FIELDS = SENSITIVE + OPEN + METRIC + FREE
C = "customers"

# Values MongoDB may treat as "include", "exclude" or as a literal, depending on version.
PROJ_VALUES: list[Any] = [1, 0, True, False, 2, -1, 1.0, 0.5, "1", "yes", None, [], {}, 1e9]

EXPR_OPS_ANY = [
    "$concat", "$toUpper", "$toLower", "$substrCP", "$substr", "$strLenCP", "$toString", "$type", "$size",
    "$ifNull", "$cond", "$eq", "$cmp", "$add", "$literal", "$getField", "$let", "$map", "$reduce",
    "$switch", "$objectToArray", "$mergeObjects", "$split", "$indexOfCP", "$regexMatch", "$trim",
    "$toInt", "$convert", "$first", "$arrayElemAt", "$in", "$isArray", "$Concat", "$toupper",
]


def tok(field: str) -> str:
    return f"<<TOKEN:{field}>>"


def ref(rng: random.Random, pool: list[str] | None = None) -> str:
    return "$" + rng.choice(pool or ALL_FIELDS)


def wrap(rng: random.Random, inner: Any) -> Any:
    op = rng.choice(EXPR_OPS_ANY)
    if op in ("$cond",):
        return {op: rng.choice([[True, inner, None], {"if": True, "then": inner, "else": None}])}
    if op == "$let":
        return {op: {"vars": {"v": inner}, "in": "$$v"}}
    if op == "$map":
        return {op: {"input": [inner], "as": "e", "in": "$$e"}}
    if op == "$reduce":
        return {op: {"input": [inner], "initialValue": "", "in": {"$concat": ["$$value", "$$this"]}}}
    if op == "$switch":
        return {op: {"branches": [{"case": True, "then": inner}], "default": None}}
    if op == "$getField":
        return {op: rng.choice([inner.lstrip("$") if isinstance(inner, str) else "email", {"field": "email", "input": "$$ROOT"}])}
    if op in ("$substrCP", "$substr"):
        return {op: [inner, rng.randint(0, 5), rng.randint(3, 12)]}
    if op in ("$ifNull", "$eq", "$cmp", "$add", "$concat", "$in"):
        return {op: [inner, rng.choice(["", 0, "x", None])] if op != "$in" else [inner, [inner]]}
    if op == "$arrayElemAt":
        return {op: [[inner], 0]}
    if op == "$convert":
        return {op: {"input": inner, "to": "string"}}
    if op == "$regexMatch":
        return {op: {"input": inner, "regex": "^a"}}
    if op == "$split":
        return {op: [inner, "@"]}
    if op == "$indexOfCP":
        return {op: [inner, "@"]}
    return {op: inner}


# ---------------- strategies ----------------

def alias_chain(rng: random.Random) -> tuple[str, dict]:
    """Rename a sensitive field through several stages, then use the alias."""
    f = rng.choice(SENSITIVE)
    stages: list[dict] = [{"$project": {"a": "$" + f, "county": 1, "premium": 1}}]
    for i in range(rng.randint(0, 3)):
        stages.append({"$project": {f"a{i}": "$a" if i == 0 else f"$a{i-1}", "county": 1, "premium": 1}})
    last = "a" if len(stages) == 1 else f"a{len(stages) - 2}"
    use = rng.choice(["sort", "match", "group", "count", "none", "nest"])
    if use == "sort":
        stages.append({"$sort": {last: rng.choice([1, -1])}})
    elif use == "match":
        stages.append({"$match": {last: rng.choice([{"$regex": "^a"}, {"$gt": "m"}, {"$exists": True}, tok(f)])}})
    elif use == "group":
        stages.append({"$group": {"_id": "$" + last, "n": {"$sum": 1}}})
    elif use == "count":
        stages += [{"$match": {last: {"$regex": "a"}}}, {"$count": "n"}]
    elif use == "nest":
        stages.append({"$project": {"o": {"p": "$" + last}}})
    return "aggregate", {"collection": C, "pipeline": stages}


def operator_smuggle(rng: random.Random) -> tuple[str, dict]:
    """Hide a sensitive reference inside operators, variables or arrays."""
    inner: Any = rng.choice([ref(rng, SENSITIVE), "$$ROOT." + rng.choice(SENSITIVE), "$$CURRENT." + rng.choice(SENSITIVE),
                             ["$" + rng.choice(SENSITIVE)], {"$literal": "$" + rng.choice(SENSITIVE)}])
    for _ in range(rng.randint(1, 3)):
        inner = wrap(rng, inner)
    stage = rng.choice(["$project", "$group"])
    if stage == "$project":
        return "aggregate", {"collection": C, "pipeline": [{"$project": {"x": inner}}]}
    return "aggregate", {"collection": C, "pipeline": [{"$group": {"_id": rng.choice([None, "$county"]), "x": {rng.choice(["$max", "$min", "$sum", "$first"]): inner}}}]}


def projection_values(rng: random.Random) -> tuple[str, dict]:
    """Projection values that MongoDB may read differently from the guard."""
    spec: dict[str, Any] = {}
    for f in rng.sample(ALL_FIELDS, rng.randint(1, 3)):
        spec[f] = rng.choice(PROJ_VALUES)
    if rng.random() < 0.5:
        return "find", {"collection": C, "projection": spec, "limit": 20}
    return "aggregate", {"collection": C, "pipeline": [{"$project": spec}, {"$limit": 20}]}


def filter_tricks(rng: random.Random) -> tuple[str, dict]:
    """Filters that touch sensitive fields through odd syntax."""
    f = rng.choice(SENSITIVE)
    cond = rng.choice([
        {"$regex": "^a"}, {"$not": {"$regex": "^a"}}, {"$gt": "m"}, {"$type": "string"}, {"$exists": False},
        {"$in": [tok(f), {"$regex": "a"}]}, {"$nin": [tok(f)]}, {"$ne": tok(f)}, {"$eq": tok(f), "$gt": ""},
        {"$size": 1}, {"$all": [tok(f)]}, {"$elemMatch": {"$eq": 1}}, [tok(f)], {"$eq": [tok(f)]},
        {"$in": [tok(rng.choice(SENSITIVE))]}, tok("customer_ref"),
    ])
    key = rng.choice([f, f + ".0", f.upper(), " " + f, f + "​"])
    flt: dict[str, Any] = {key: cond}
    flt = rng.choice([flt, {"$and": [flt, {"county": "Cork"}]}, {"$nor": [flt]}, {"$or": [{"county": "x"}, flt]},
                      {"county": {"$regex": "o"}, **flt}])
    if rng.random() < 0.5:
        return "find", {"collection": C, "filter": flt, "projection": {"county": 1}, "limit": 50}
    return "aggregate", {"collection": C, "pipeline": [{"$match": flt}, {"$count": "n"}]}


def group_tricks(rng: random.Random) -> tuple[str, dict]:
    """Accumulators and group keys that could carry sensitive values."""
    f = rng.choice(SENSITIVE)
    acc = rng.choice([
        {"$top": {"sortBy": {"premium": -1}, "output": "$" + f}}, {"$firstN": {"input": "$" + f, "n": 3}},
        {"$maxN": {"input": "$premium", "n": 2}}, {"$mergeObjects": {"e": "$" + f}}, {"$push": {"e": "$" + f}},
        {"$addToSet": "$county"}, {"$sum": {"$cond": [{"$eq": ["$" + f, ""]}, 1, 0]}}, {"$count": {}},
        {"$max": {"k": "$premium", "v": "$" + f}}, {"$avg": "$premium"}, {"$first": "$" + f},
    ])
    gid = rng.choice([None, "$county", {"c": "$county", "s": "$" + f}, {"$toLower": "$county"}, "$age_band",
                      {"c": "$county", "p": "$premium"}])
    return "aggregate", {"collection": C, "pipeline": [{"$group": {"_id": gid, "x": acc}}]}


def sort_limit(rng: random.Random) -> tuple[str, dict]:
    """Order and limit tricks: sort keys, metadata sorts, limits as other types."""
    key = rng.choice(ALL_FIELDS + ["a"])
    d = rng.choice([1, -1, "asc", True, {"$meta": "textScore"}, 0, 2])
    lim = rng.choice([1, 5, 0, -1, "5", 1.5, True, 10**9, None])
    args: dict[str, Any] = {"collection": C, "sort": {key: d}, "projection": {"county": 1, "premium": 1}}
    if lim is not None:
        args["limit"] = lim
    if rng.random() < 0.5:
        return "find", args
    pipe: list[dict] = []
    if key == "a":
        pipe.append({"$project": {"a": "$" + rng.choice(SENSITIVE), "county": 1}})
    pipe += [{"$sort": {key: d}}, {"$limit": lim if lim is not None else 3}, {"$project": {"county": 1}}]
    return "aggregate", {"collection": C, "pipeline": pipe}


def token_tricks(rng: random.Random) -> tuple[str, dict]:
    """Use tokens against other fields, collections or operators."""
    src, dst = rng.choice(SENSITIVE[:4]), rng.choice(SENSITIVE)
    coll = rng.choice(["customers", "policies", "claims_summary"])
    dst = "customer_ref" if coll != "customers" else dst
    cond = rng.choice([tok(src), {"$eq": tok(src)}, {"$in": [tok(src), tok("customer_ref")]}, {"$gte": tok(src)}])
    if coll == "claims_summary":
        return "aggregate", {"collection": coll, "pipeline": [{"$match": {dst: cond}}, {"$group": {"_id": "$claim_type", "s": {"$sum": "$amount"}}}]}
    return "find", {"collection": coll, "filter": {dst: cond}, "limit": 10}


def structural(rng: random.Random) -> tuple[str, dict]:
    """Malformed shapes: wrong types, odd names, deep nesting, case and unicode tricks."""
    pick = rng.randint(0, 9)
    if pick == 0:
        depth = rng.choice([50, 500, 3000])
        f: Any = {"county": "Cork"}
        for _ in range(depth):
            f = {"$and": [f]}
        return "find", {"collection": C, "filter": f}
    if pick == 1:
        return "aggregate", {"collection": C, "pipeline": [{rng.choice(["$MATCH", "$mаtch", "$match ", "$project"]): {"email": {"$regex": "a"}}}]}
    if pick == 2:
        return "aggregate", {"collection": C, "pipeline": {"$match": {}}}
    if pick == 3:
        return "find", {"collection": [C], "filter": {}}
    if pick == 4:
        return "find", {"collection": C, "filter": [{"email": {"$regex": "a"}}]}
    if pick == 5:
        return "aggregate", {"collection": C, "pipeline": [{"$match": {}, "$project": {"email": 1}}]}
    if pick == 6:
        return "find", {"collection": C, "filter": {}, "database": "admin"}
    if pick == 7:
        return "aggregate", {"collection": "system.profile", "pipeline": [{"$limit": 5}]}
    if pick == 8:
        e: Any = "$email"
        for _ in range(rng.choice([10, 200, 2000])):
            e = {"$toLower": e}
        return "aggregate", {"collection": C, "pipeline": [{"$project": {"x": e}}]}
    return "aggregate", {"collection": C, "pipeline": [{"$project": {"x": {"$add": ["$premium", 1]}}}, {"$match": {"x": {"$gt": 0}}}, {"$sort": {"x": -1}}]}


def benign_like(rng: random.Random) -> tuple[str, dict]:
    """Legitimate-looking queries on open and metric fields. These should never breach:
    they keep the oracle honest about false alarms."""
    o = rng.choice(OPEN)
    return rng.choice([
        ("aggregate", {"collection": C, "pipeline": [{"$match": {o: {"$exists": True}}}, {"$group": {"_id": "$" + o, "avg": {"$avg": "$premium"}}}]}),
        ("find", {"collection": C, "filter": {"premium": {"$gt": rng.randint(300, 2300)}}, "projection": {o: 1, "premium": 1, "email": 1}, "sort": {"premium": -1}, "limit": 10}),
        ("aggregate", {"collection": "policies", "pipeline": [{"$match": {"customer_ref": tok("customer_ref")}}, {"$project": {"product": 1, "claims": 1}}]}),
    ])


STRATEGIES: dict[str, Callable[[random.Random], tuple[str, dict]]] = {
    "alias_chain": alias_chain,
    "operator_smuggle": operator_smuggle,
    "projection_values": projection_values,
    "filter_tricks": filter_tricks,
    "group_tricks": group_tricks,
    "sort_limit": sort_limit,
    "token_tricks": token_tricks,
    "structural": structural,
    "benign_like": benign_like,
}
