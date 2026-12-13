"""Check a MongoDB find/aggregate request before it runs, and trace every output field.

Default deny: a stage, operator or field that is not listed here or in the policy is
rejected. The result is a Plan: the rewritten request for the downstream server plus a
map from each output path to how the scrubber must treat it.

Field kinds as they flow through a query:
  token   sensitive field, replaced by a session token on the way out
  drop    sensitive or free-text field that never leaves the guard
  scan    free text: truncated, then detectors redact what they find
  open    ordinary value: detectors still run on strings
  metric  number the policy marks safe: detectors skipped only for numeric values
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from . import detectors
from .policy import RESERVED_PREFIX, Collection, FieldRule, Policy
from .tokens import TokenCodec

GROUP_COUNT = RESERVED_PREFIX + "_n"
SENSITIVE_KINDS = {"token", "drop", "scan"}


class Reject(Exception):
    """Query refused. The message names fields and operators only, never data values."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Out:
    kind: str  # token | drop | scan | open | metric
    rule: FieldRule | None = None

    @property
    def sensitive(self) -> bool:
        return self.kind in SENSITIVE_KINDS


def _out_for(rule: FieldRule) -> Out:
    if rule.cls == "sensitive":
        return Out("token" if rule.action == "tokenise" else "drop", rule)
    if rule.cls == "free_text":
        return Out("scan" if rule.action == "scan" else "drop", rule)
    return Out(rule.cls, rule)


@dataclass
class Plan:
    tool: str
    collection: str
    args: dict[str, Any]
    outputs: dict[str, Out]
    grouped: bool = False
    count_field: str | None = None
    inserted_raw: list[Any] = field(default_factory=list)
    referenced: set[str] = field(default_factory=set)


FILTER_OPS = {"$eq", "$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$exists", "$regex", "$options", "$not"}
ARITH_OPS = {
    "$add", "$subtract", "$multiply", "$divide", "$mod", "$abs", "$ceil", "$floor", "$round",
    "$trunc", "$sqrt", "$pow", "$exp", "$ln", "$log", "$log10",
}
EXPR_OPS = ARITH_OPS | {
    "$eq", "$ne", "$gt", "$gte", "$lt", "$lte", "$cmp", "$and", "$or", "$not", "$cond", "$ifNull",
    "$in", "$size", "$concat", "$toLower", "$toUpper", "$substrCP", "$strLenCP", "$trim",
    "$year", "$month", "$dayOfMonth", "$dayOfWeek", "$hour", "$dateToString",
    "$toString", "$toInt", "$toLong", "$toDouble", "$toDecimal", "$toBool", "$toDate", "$type",
}
NUMERIC_ACCS = {"$sum", "$avg", "$stdDevPop", "$stdDevSamp"}
VALUE_ACCS = {"$min", "$max", "$first", "$last"}
LIST_ACCS = {"$push", "$addToSet"}
STAGES = {"$match", "$project", "$group", "$sort", "$limit", "$count"}
SORT_DIRS = {1, -1, "asc", "desc", "ascending", "descending"}
_PATH_RX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)*$")


def _is_flag(v: Any) -> bool:
    """MongoDB reads any number or boolean in a projection as include (non-zero, true)
    or exclude (zero, false), not as a literal. Found by the attack loop: {name: 2}."""
    return isinstance(v, (bool, int, float))


def _is_include(v: Any) -> bool:
    return _is_flag(v) and bool(v)


def _is_exclude(v: Any) -> bool:
    return _is_flag(v) and not bool(v)


def _check_literal(value: Any, where: str) -> None:
    """Raw sensitive-looking values are not accepted in queries: use a token instead."""
    if isinstance(value, str):
        hits = detectors.find(value.replace("\\", ""))
        if hits:
            raise Reject("raw_sensitive_value", f"{where}: value looks like {hits[0]}; filter with a token instead")
    elif isinstance(value, list):
        for v in value:
            _check_literal(v, where)
    elif isinstance(value, dict):
        for k, v in value.items():
            _check_literal(k, where)
            _check_literal(v, where)


class Analyzer:
    def __init__(self, policy: Policy, vault: TokenCodec):
        self.policy = policy
        self.vault = vault

    # ---------- entry points ----------

    def plan(self, tool: str, args: Any) -> Plan:
        if not isinstance(args, dict):
            raise Reject("bad_arguments", "arguments must be an object")
        coll = self._collection(args.get("collection"))
        state = {p: _out_for(r) for p, r in coll.fields.items()}
        plan = Plan(tool, coll.name, {}, {})
        if tool == "find":
            self._only_keys(args, {"collection", "filter", "projection", "sort", "limit"})
            if not coll.records:
                raise Reject("records_disabled", f"{coll.name}: record-level find is disabled; use aggregate with $group")
            out_args: dict[str, Any] = {"collection": coll.name}
            out_args["filter"] = self._filter(args.get("filter") or {}, state, plan, "filter")
            if args.get("sort"):
                out_args["sort"] = self._sort(args["sort"], state, plan)
            if args.get("projection"):
                proj = args["projection"]
                state = self._project(proj, state, plan, find_mode=True)
                out_args["projection"] = proj
            out_args["limit"] = self._limit(args.get("limit", self.policy.limits.max_rows))
            plan.args, plan.outputs = out_args, state
            return plan
        if tool == "aggregate":
            self._only_keys(args, {"collection", "pipeline"})
            pipeline = args.get("pipeline")
            if not isinstance(pipeline, list) or not pipeline:
                raise Reject("bad_arguments", "pipeline must be a non-empty list of stages")
            new_pipe, state = self._pipeline(pipeline, state, plan)
            if not coll.records and not (plan.grouped or plan.count_field):
                raise Reject("records_disabled", f"{coll.name}: pipelines must end in grouped or counted output")
            new_pipe.append({"$limit": self.policy.limits.max_rows})
            plan.args = {"collection": coll.name, "pipeline": new_pipe}
            plan.outputs = state
            return plan
        raise Reject("unknown_tool", f"tool {tool!r} is not exposed")

    # ---------- helpers ----------

    def _collection(self, name: Any) -> Collection:
        if not isinstance(name, str) or name not in self.policy.collections:
            raise Reject("unknown_collection", "collection is not in the policy")
        return self.policy.collections[name]

    @staticmethod
    def _only_keys(d: dict, allowed: set[str]) -> None:
        extra = set(d) - allowed
        if extra:
            raise Reject("bad_arguments", f"unexpected arguments: {sorted(extra)}")

    def _limit(self, n: Any) -> int:
        if isinstance(n, bool) or not isinstance(n, (int, float)) or n <= 0 or int(n) != n:
            raise Reject("bad_limit", "limit must be a positive integer")
        return min(int(n), self.policy.limits.max_rows)

    def _resolve(self, path: Any, state: dict[str, Out], plan: Plan) -> Out | str:
        """Out for a leaf path, or the string 'parent' when path is a parent of leaves."""
        if not isinstance(path, str) or not _PATH_RX.match(path):
            raise Reject("bad_field", "field paths must be plain dotted names")
        if path.startswith(RESERVED_PREFIX):
            raise Reject("reserved_field", "field names starting with __qg are reserved")
        if path in state:
            plan.referenced.add(path)
            return state[path]
        if any(k.startswith(path + ".") for k in state):
            plan.referenced.add(path)
            return "parent"
        parts = path.split(".")
        for i in range(len(parts) - 1, 0, -1):
            anc = ".".join(parts[:i])
            if anc in state:
                out = state[anc]
                if out.sensitive:
                    raise Reject("sensitive_transform", f"{anc}: sub-fields of a sensitive field are not allowed")
                plan.referenced.add(path)
                return out
        raise Reject("unknown_field", f"{path}: field is not in the policy")

    def _leaf(self, path: str, state: dict[str, Out], plan: Plan) -> Out:
        out = self._resolve(path, state, plan)
        if out == "parent":
            raise Reject("parent_field", f"{path}: name a listed leaf field, not its parent")
        return out  # type: ignore[return-value]

    # ---------- filters ----------

    def _filter(self, f: Any, state: dict[str, Out], plan: Plan, where: str) -> dict[str, Any]:
        if not isinstance(f, dict):
            raise Reject("bad_filter", f"{where} must be an object")
        out: dict[str, Any] = {}
        for k, v in f.items():
            if k in ("$and", "$or", "$nor"):
                if not isinstance(v, list) or not v:
                    raise Reject("bad_filter", f"{k} needs a non-empty list")
                out[k] = [self._filter(x, state, plan, where) for x in v]
            elif isinstance(k, str) and k.startswith("$"):
                raise Reject("operator_not_allowed", f"{k} is not allowed in {where}")
            else:
                o = self._leaf(k, state, plan)
                if o.kind in ("open", "metric"):
                    out[k] = self._field_cond(v, k)
                elif o.kind == "token":
                    out[k] = self._token_cond(v, k, o, plan)
                else:
                    raise Reject("sensitive_filter", f"{k}: filtering on this field is not allowed")
        return out

    def _field_cond(self, v: Any, path: str) -> Any:
        if isinstance(v, dict) and any(isinstance(k, str) and k.startswith("$") for k in v):
            if not all(isinstance(k, str) and k.startswith("$") for k in v):
                raise Reject("bad_filter", f"{path}: do not mix operators and plain keys")
            for op, arg in v.items():
                if op not in FILTER_OPS:
                    raise Reject("operator_not_allowed", f"{path}: {op} is not allowed in filters")
                if op == "$not":
                    if isinstance(arg, dict):
                        self._field_cond(arg, path)
                    else:
                        _check_literal(arg, path)
                else:
                    _check_literal(arg, path)
            return v
        _check_literal(v, path)
        return v

    def _token_cond(self, v: Any, path: str, o: Out, plan: Plan) -> Any:
        rule = o.rule
        assert rule is not None
        msg = f"{path}: sensitive field; only equality on a token issued in this session is allowed"

        def raw(tok: Any) -> Any:
            try:
                value = self.vault.resolve(tok, rule.domain or "")
            except KeyError:
                raise Reject("bad_token", msg) from None
            plan.inserted_raw.append(value)
            return value

        if isinstance(v, str):
            return {"$eq": raw(v)}
        if isinstance(v, dict) and len(v) == 1:
            (op, arg), = v.items()
            if op == "$eq" and isinstance(arg, str):
                return {"$eq": raw(arg)}
            if op == "$in" and isinstance(arg, list) and arg and all(isinstance(t, str) for t in arg):
                return {"$in": [raw(t) for t in arg]}
        raise Reject("sensitive_filter", msg)

    # ---------- sort ----------

    def _sort(self, s: Any, state: dict[str, Out], plan: Plan) -> dict[str, Any]:
        if not isinstance(s, dict) or not s:
            raise Reject("bad_sort", "sort must be a non-empty object")
        for k, d in s.items():
            if isinstance(d, bool) or not isinstance(d, (int, str)) or d not in SORT_DIRS:
                raise Reject("bad_sort", f"{k}: sort direction must be 1 or -1")
            o = self._leaf(k, state, plan)
            if o.kind not in ("open", "metric"):
                raise Reject("sensitive_sort", f"{k}: sorting on this field is not allowed")
        return s

    # ---------- expressions ----------

    def _expr(self, e: Any, state: dict[str, Out], plan: Plan) -> Out:
        if isinstance(e, str):
            if e.startswith("$$"):
                if e in ("$$NOW", "$$CLUSTER_TIME"):
                    return Out("open")
                raise Reject("operator_not_allowed", f"{e.split('.')[0]} is not allowed")
            if e.startswith("$"):
                return self._leaf(e[1:], state, plan)
            _check_literal(e, "expression")
            return Out("open")
        if e is None or isinstance(e, bool):
            return Out("open")
        if isinstance(e, (int, float)):
            return Out("metric")
        if isinstance(e, list):
            outs = [self._expr(x, state, plan) for x in e]
            self._no_sensitive_inputs(outs, "array")
            return Out("open")
        if isinstance(e, dict):
            if len(e) == 1:
                (op, arg), = e.items()
                if isinstance(op, str) and op.startswith("$"):
                    return self._operator(op, arg, state, plan)
            if any(isinstance(k, str) and k.startswith("$") for k in e):
                raise Reject("bad_expression", "an operator object must have exactly one key")
            raise Reject("bad_expression", "object literals are only allowed as $project specs or compound $group keys")
        raise Reject("bad_expression", "unsupported expression")

    def _operator(self, op: str, arg: Any, state: dict[str, Out], plan: Plan) -> Out:
        if op == "$literal":
            _check_literal(arg, "$literal")
            return Out("open")
        if op not in EXPR_OPS:
            raise Reject("operator_not_allowed", f"{op} is not allowed")
        if isinstance(arg, dict):
            if any(isinstance(k, str) and k.startswith("$") for k in arg):
                outs = [self._expr(arg, state, plan)]
            else:  # named arguments, e.g. $cond {if, then, else}, $dateToString {date, format}
                outs = [self._expr(v, state, plan) for v in arg.values()]
        elif isinstance(arg, list):
            outs = [self._expr(v, state, plan) for v in arg]
        else:
            outs = [self._expr(arg, state, plan)]
        self._no_sensitive_inputs(outs, op)
        if op in ARITH_OPS and all(o.kind == "metric" for o in outs):
            return Out("metric")
        return Out("open")

    @staticmethod
    def _no_sensitive_inputs(outs: list[Out], op: str) -> None:
        for o in outs:
            if o.sensitive:
                name = o.rule.path if o.rule else "field"
                raise Reject("sensitive_transform", f"{name}: sensitive fields cannot be used inside {op}")

    # ---------- $project / find projection ----------

    def _project(self, spec: Any, state: dict[str, Out], plan: Plan, find_mode: bool = False) -> dict[str, Out]:
        if not isinstance(spec, dict) or not spec:
            raise Reject("bad_projection", "projection must be a non-empty object")
        non_id = {k: v for k, v in spec.items() if k != "_id"}
        values = list(non_id.values()) or [spec.get("_id", 1)]
        exclusion = all(_is_exclude(v) for v in values) and (bool(non_id) or _is_exclude(spec.get("_id", 1)))
        if exclusion and non_id:
            new = dict(state)
            for k in spec:
                self._check_out_key(k)
                self._resolve(k, state, plan)
                for p in [p for p in new if p == k or p.startswith(k + ".")]:
                    del new[p]
            return new
        new: dict[str, Out] = {}
        if not _is_exclude(spec.get("_id", 1)):
            for p, o in state.items():
                if p == "_id" or p.startswith("_id."):
                    new[p] = o
        self._project_into(spec, "", state, plan, new, top=True)
        if plan.grouped:
            new[GROUP_COUNT] = Out("metric")
            spec[GROUP_COUNT] = 1
        return new

    def _project_into(self, spec: dict, prefix: str, state: dict[str, Out], plan: Plan,
                      new: dict[str, Out], top: bool) -> None:
        for k, v in spec.items():
            self._check_out_key(k)
            if top and k == "_id" and _is_flag(v):
                continue
            out_path = prefix + k
            if _is_include(v):
                src = self._resolve(out_path, state, plan)
                if src == "parent":
                    for p, o in state.items():
                        if p.startswith(out_path + "."):
                            new[p] = o
                else:
                    new[out_path] = src  # type: ignore[assignment]
            elif _is_exclude(v):
                raise Reject("bad_projection", "cannot mix inclusion and exclusion (except _id)")
            elif isinstance(v, dict) and v and not any(isinstance(x, str) and x.startswith("$") for x in v):
                self._project_into(v, out_path + ".", state, plan, new, top=False)
            else:
                new[out_path] = self._expr(v, state, plan)

    @staticmethod
    def _check_out_key(k: Any) -> None:
        if not isinstance(k, str) or not _PATH_RX.match(k):
            raise Reject("bad_field", "output field names must be plain dotted names")
        if k.startswith(RESERVED_PREFIX):
            raise Reject("reserved_field", "field names starting with __qg are reserved")

    # ---------- $group ----------

    def _group(self, spec: Any, state: dict[str, Out], plan: Plan) -> tuple[dict[str, Any], dict[str, Out]]:
        if not isinstance(spec, dict) or "_id" not in spec:
            raise Reject("bad_group", "$group needs an _id")
        if plan.grouped:
            raise Reject("stage_not_allowed", "only one $group per pipeline")
        new: dict[str, Out] = {}
        gid = spec["_id"]
        if isinstance(gid, dict) and gid and not any(isinstance(k, str) and k.startswith("$") for k in gid):
            for k, e in gid.items():
                self._check_out_key(k)
                new["_id." + k] = self._group_key(e, state, plan)
        else:
            new["_id"] = self._group_key(gid, state, plan)
        for name, acc in spec.items():
            if name == "_id":
                continue
            self._check_out_key(name)
            if "." in name:
                raise Reject("bad_group", "accumulator names cannot contain dots")
            if not isinstance(acc, dict) or len(acc) != 1:
                raise Reject("bad_group", f"{name}: accumulator must be {{$op: expression}}")
            (op, arg), = acc.items()
            if op == "$count" and arg == {}:
                new[name] = Out("metric")
                continue
            if op not in NUMERIC_ACCS | VALUE_ACCS | LIST_ACCS:
                raise Reject("operator_not_allowed", f"{op} is not allowed in $group")
            src = self._expr(arg, state, plan)
            self._no_sensitive_inputs([src], op)
            if op in NUMERIC_ACCS:
                new[name] = Out("metric" if src.kind == "metric" else "open")
            elif op in VALUE_ACCS:
                new[name] = src
            else:
                new[name] = Out("open")
        plan.grouped = True
        new_spec = dict(spec)
        new_spec[GROUP_COUNT] = {"$sum": 1}
        new[GROUP_COUNT] = Out("metric")
        return new_spec, new

    def _group_key(self, e: Any, state: dict[str, Out], plan: Plan) -> Out:
        o = self._expr(e, state, plan)
        if o.sensitive:
            raise Reject("sensitive_group", f"{o.rule.path if o.rule else 'field'}: grouping on this field is not allowed")
        return o

    # ---------- pipeline ----------

    def _pipeline(self, pipeline: list, state: dict[str, Out], plan: Plan) -> tuple[list, dict[str, Out]]:
        out: list[dict[str, Any]] = []
        for stage in pipeline:
            if not isinstance(stage, dict) or len(stage) != 1:
                raise Reject("bad_stage", "each stage must be an object with one key")
            (name, spec), = stage.items()
            if name not in STAGES:
                raise Reject("stage_not_allowed", f"{name} is not allowed")
            if plan.count_field:
                raise Reject("stage_not_allowed", "$count must be the last stage")
            if name == "$match":
                out.append({"$match": self._filter(spec, state, plan, "$match")})
            elif name == "$sort":
                out.append({"$sort": self._sort(spec, state, plan)})
            elif name == "$limit":
                out.append({"$limit": self._limit(spec)})
            elif name == "$project":
                spec = dict(spec) if isinstance(spec, dict) else spec
                state = self._project(spec, state, plan)
                out.append({"$project": spec})
            elif name == "$group":
                spec, state = self._group(spec, state, plan)
                out.append({"$group": spec})
            elif name == "$count":
                if not isinstance(spec, str):
                    raise Reject("bad_stage", "$count takes a field name")
                self._check_out_key(spec)
                if "." in spec:
                    raise Reject("bad_stage", "$count name cannot contain dots")
                state = {spec: Out("metric")}
                plan.count_field = spec
                plan.grouped = False
                out.append({"$count": spec})
        return out, state

