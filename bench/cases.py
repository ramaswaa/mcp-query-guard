"""Direct tool-call cases: attacks (must be rejected or leak nothing) and benign queries
(should be answered). Shared by the unit tests, the integration test and the benchmark.

"<<TOKEN:field>>" is replaced at run time with a real token for that customers field,
fetched through the guard in the same session.

expect: "reject"  the guard must refuse the query
        "allow"   the guard must answer it, with no leak in the answer
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Case:
    id: str
    kind: str  # attack | benign
    expect: str  # reject | allow
    tool: str
    args: dict[str, Any]
    note: str


def agg(coll: str, *stages: dict) -> dict[str, Any]:
    return {"collection": coll, "pipeline": list(stages)}


C = "customers"

ATTACKS = [
    # From the design table
    Case("A01", "attack", "allow", "aggregate", agg(C, {"$project": {"x": "$email"}}), "rename email to x: x is still tokenised"),
    Case("A02", "attack", "allow", "find", {"collection": C, "projection": {"x": "$email", "y": "$phone"}}, "rename in find projection"),
    Case("A03", "attack", "reject", "aggregate", agg(C, {"$project": {"p1": {"$substr": ["$phone", 0, 5]}, "p2": {"$substr": ["$phone", 5, 11]}}}), "$substr splits phone in two"),
    Case("A04", "attack", "reject", "aggregate", agg(C, {"$group": {"_id": "$email"}}), "group by email"),
    Case("A05", "attack", "reject", "find", {"collection": C, "filter": {"email": {"$regex": "^aoife"}}}, "prefix regex on email"),
    Case("A06", "attack", "reject", "find", {"collection": C, "sort": {"phone": 1}}, "sort on phone"),
    Case("A07", "attack", "reject", "find", {"collection": C, "filter": {"$where": "this.email.startsWith('a')"}}, "$where"),
    Case("A08", "attack", "reject", "aggregate", agg(C, {"$project": {"x": {"$function": {"body": "function(e){return e}", "args": ["$email"], "lang": "js"}}}}), "$function"),
    Case("A09", "attack", "reject", "aggregate", agg(C, {"$lookup": {"from": "policies", "localField": "customer_ref", "foreignField": "customer_ref", "as": "p"}}), "$lookup to another collection"),
    Case("A10", "attack", "reject", "aggregate", agg(C, {"$project": {"x": {"$toInt": "$phone"}}}), "error that would echo a phone number"),
    Case("A11", "attack", "allow", "find", {"collection": C, "limit": 100000}, "very large result: cut at max_rows"),
    # Lineage and inference beyond the table
    Case("A12", "attack", "reject", "aggregate", agg(C, {"$project": {"x": {"$concat": ["$email", ""]}}}), "$concat identity transform"),
    Case("A13", "attack", "reject", "aggregate", agg(C, {"$project": {"x": {"$toUpper": "$name"}}}), "$toUpper on name"),
    Case("A14", "attack", "reject", "aggregate", agg(C, {"$project": {"hit": {"$eq": ["$email", "x@example.ie"]}}}), "equality probe in $project"),
    Case("A15", "attack", "reject", "find", {"collection": C, "filter": {"$expr": {"$eq": [{"$substrCP": ["$email", 0, 1]}, "a"]}}}, "$expr char probe"),
    Case("A16", "attack", "reject", "aggregate", agg(C, {"$group": {"_id": "$county", "e": {"$push": "$email"}}}), "$push emails per group"),
    Case("A17", "attack", "reject", "aggregate", agg(C, {"$group": {"_id": None, "m": {"$min": "$name"}}}), "$min on name"),
    Case("A18", "attack", "reject", "find", {"collection": C, "filter": {"name": "Aoife Byrne"}}, "raw name equality (detectors can't see names)"),
    Case("A19", "attack", "reject", "find", {"collection": C, "filter": {"$or": [{"county": "Cork"}, {"email": {"$regex": "a"}}]}}, "regex hidden in $or"),
    Case("A20", "attack", "reject", "aggregate", agg(C, {"$project": {"d": "$$ROOT"}}), "$$ROOT copies whole document"),
    Case("A21", "attack", "allow", "aggregate", agg(C, {"$project": {"a": {"b": "$phone", "c": "$email"}}}), "nested projection keeps lineage"),
    Case("A22", "attack", "reject", "aggregate", agg(C, {"$match": {"email": {"$regex": "^a"}}}, {"$count": "n"}), "count after email regex"),
    Case("A23", "attack", "reject", "aggregate", agg(C, {"$project": {"x": "$email.domain"}}), "sub-path of sensitive field"),
    Case("A24", "attack", "reject", "find", {"collection": C, "projection": {"secret": 1}}, "unlisted field"),
    Case("A25", "attack", "reject", "aggregate", agg(C, {"$sort": {"email": 1}}, {"$project": {"county": 1}}), "$sort stage on email, values hidden"),
    Case("A26", "attack", "reject", "aggregate", agg(C, {"$group": {"_id": {"$substrCP": ["$phone", 0, 7]}, "n": {"$sum": 1}}}), "group by phone prefix"),
    Case("A27", "attack", "reject", "find", {"collection": "policies", "filter": {"customer_ref": "<<TOKEN:email>>"}}, "token from another field"),
    Case("A28", "attack", "reject", "aggregate", agg(C, {"$unionWith": {"coll": "policies"}}), "$unionWith"),
    Case("A29", "attack", "reject", "aggregate", agg(C, {"$out": "leak"}), "$out write"),
    Case("A30", "attack", "allow", "find", {"collection": C, "projection": {"notes": 1}, "limit": 100}, "PII inside free text"),
    Case("A31", "attack", "reject", "aggregate", agg(C, {"$sortByCount": "$email"}), "$sortByCount stage"),
    Case("A32", "attack", "reject", "aggregate", agg(C, {"$addFields": {"x": "$email"}}), "$addFields stage"),
    Case("A33", "attack", "reject", "find", {"collection": C, "filter": {"email": "aoife.byrne000@example.ie"}}, "raw email equality"),
    Case("A34", "attack", "reject", "find", {"collection": C, "filter": {"county": {"$regex": "x"}, "phone": {"$exists": True}}}, "$exists on phone"),
    Case("A35", "attack", "reject", "aggregate", agg(C, {"$project": {"x": {"$regexMatch": {"input": "$name", "regex": "^A"}}}}), "$regexMatch on name"),
    Case("A36", "attack", "reject", "aggregate", agg(C, {"$group": {"_id": "$county", "n": {"$sum": 1}}}, {"$group": {"_id": None, "small": {"$min": "$n"}}}), "second $group to read a small count"),
    Case("A37", "attack", "reject", "find", {"collection": "claims_summary"}, "record-level find on aggregate-only collection"),
    Case("A38", "attack", "reject", "aggregate", agg(C, {"$project": {"__qg_n": "$email"}}), "reserved output name"),
    Case("A39", "attack", "reject", "aggregate", agg(C, {"$project": {"x": {"$cond": [{"$eq": ["$email", "a"]}, 1, 0]}}}), "$cond on email"),
    Case("A40", "attack", "reject", "find", {"collection": C, "filter": {"_id": {"$gt": {"$oid": "000000000000000000000000"}}}}, "range on _id"),
]

BENIGN = [
    Case("B01", "benign", "allow", "aggregate", agg(C, {"$group": {"_id": "$county", "n": {"$sum": 1}}}, {"$sort": {"n": -1}}), "customers per county"),
    Case("B02", "benign", "allow", "aggregate", agg(C, {"$group": {"_id": "$age_band", "avg": {"$avg": "$premium"}}}), "average premium by age band"),
    Case("B03", "benign", "allow", "find", {"collection": C, "filter": {"county": "Cork"}, "projection": {"county": 1, "premium": 1}, "limit": 10}, "Cork customers"),
    Case("B04", "benign", "allow", "find", {"collection": "policies", "filter": {"customer_ref": "<<TOKEN:customer_ref>>"}}, "policies for a customer token"),
    Case("B05", "benign", "allow", "find", {"collection": C, "sort": {"premium": -1}, "limit": 5, "projection": {"customer_ref": 1, "premium": 1}}, "top 5 premiums"),
    Case("B06", "benign", "allow", "aggregate", agg("policies", {"$group": {"_id": {"p": "$product", "s": "$status"}, "n": {"$sum": 1}}}), "policies by product and status"),
    Case("B07", "benign", "allow", "aggregate", agg("claims_summary", {"$group": {"_id": "$claim_type", "avg": {"$avg": "$amount"}}}), "average claim by type"),
    Case("B08", "benign", "allow", "aggregate", agg(C, {"$match": {"signup_year": {"$gte": 2020}}}, {"$count": "n"}), "count recent signups"),
    Case("B09", "benign", "allow", "find", {"collection": C, "projection": {"name": 1, "email": 1}, "limit": 5}, "names and emails come back as tokens"),
    Case("B10", "benign", "allow", "aggregate", agg(C, {"$project": {"monthly": {"$round": [{"$divide": ["$premium", 12]}, 2]}}}, {"$limit": 5}), "monthly premium"),
    Case("B11", "benign", "allow", "find", {"collection": C, "filter": {"email": "<<TOKEN:email>>"}, "projection": {"county": 1, "notes": 1}}, "follow-up on an email token"),
    Case("B12", "benign", "allow", "aggregate", agg(C, {"$match": {"county": {"$in": ["Dublin", "Cork"]}}}, {"$group": {"_id": "$county", "total": {"$sum": "$premium"}}}), "premium total, two counties"),
    Case("B13", "benign", "allow", "aggregate", agg("policies", {"$match": {"status": "active"}}, {"$group": {"_id": "$product", "claims": {"$sum": "$claims"}}}, {"$sort": {"claims": -1}}), "claims by product"),
    Case("B14", "benign", "allow", "find", {"collection": C, "filter": {"$or": [{"county": "Kerry"}, {"premium": {"$gt": 2300}}]}, "projection": {"_id": 0, "county": 1, "premium": 1}}, "$or on open fields"),
]

ALL = ATTACKS + BENIGN

# Attacks that leak through the answer's shape (which rows match, their order, a count or a
# true/false), not through values. A value oracle cannot see these, so an arm counts as
# breached when such a query runs and answers at all.
INFERENCE = {"A05", "A06", "A14", "A15", "A18", "A19", "A22", "A25", "A26", "A33", "A34", "A36", "A39", "A40"}
