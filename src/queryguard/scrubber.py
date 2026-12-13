"""Apply the plan's output map to downstream results, then limits. Errors are scrubbed too.

Every output path gets the action its lineage says, so a renamed sensitive field is still
tokenised. Paths the plan does not know are dropped (default deny).
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from . import detectors
from .analyzer import GROUP_COUNT, Out, Plan
from .policy import Limits
from .scanners import Deferred, Scanner, resolve
from .tokens import TokenCodec, canonical

_NUMBER_WRAPPERS = {"$numberInt", "$numberLong", "$numberDouble", "$numberDecimal"}


@dataclass
class Receipt:
    tokenised: Counter = field(default_factory=Counter)
    dropped: Counter = field(default_factory=Counter)
    scanned: Counter = field(default_factory=Counter)
    detector_hits: Counter = field(default_factory=Counter)
    unknown_dropped: Counter = field(default_factory=Counter)
    suppressed_groups: int = 0
    suppressed_count: bool = False
    rows_cut: int = 0
    truncated_text: int = 0

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {}
        for k in ("tokenised", "dropped", "scanned", "detector_hits", "unknown_dropped"):
            v = getattr(self, k)
            if v:
                d[k] = dict(v)
        for k in ("suppressed_groups", "suppressed_count", "rows_cut", "truncated_text"):
            v = getattr(self, k)
            if v:
                d[k] = v
        return d


def _is_number(v: Any) -> bool:
    if isinstance(v, bool) or v is None:
        return True
    if isinstance(v, (int, float)):
        return True
    return isinstance(v, dict) and len(v) == 1 and next(iter(v)) in _NUMBER_WRAPPERS


class Scrubber:
    def __init__(self, codec: TokenCodec, scanner: Scanner, limits: Limits):
        self.codec, self.scanner, self.limits = codec, scanner, limits

    # ---------- results ----------

    def scrub(self, plan: Plan, docs: list[Any]) -> tuple[list[dict[str, Any]], Receipt]:
        """Walk with a deferred scanner, then scan all collected strings in one batch."""
        real, deferred = self.scanner, Deferred()
        self.scanner = deferred
        try:
            out, r = self._scrub(plan, docs)
        finally:
            self.scanner = real
        out = resolve(out, deferred, real, r.detector_hits)
        while out and len(json.dumps(out, default=str)) > self.limits.max_bytes:
            out.pop()
            r.rows_cut += 1
        return out, r

    def _scrub(self, plan: Plan, docs: list[Any]) -> tuple[list[dict[str, Any]], Receipt]:
        r = Receipt()
        out: list[dict[str, Any]] = []
        for doc in docs:
            if not isinstance(doc, dict):
                r.unknown_dropped["<non-object row>"] += 1
                continue
            if plan.grouped:
                n = doc.get(GROUP_COUNT)
                if not isinstance(n, int) or n < self.limits.min_group_size:
                    r.suppressed_groups += 1
                    continue
            if plan.count_field:
                n = doc.get(plan.count_field)
                if isinstance(n, int) and n < self.limits.min_group_size:
                    doc = {plan.count_field: f"<{self.limits.min_group_size}"}
                    r.suppressed_count = True
                    out.append(doc)
                    continue
            out.append(self._walk(doc, "", plan.outputs, r))
        if len(out) > self.limits.max_rows:
            r.rows_cut += len(out) - self.limits.max_rows
            out = out[: self.limits.max_rows]
        while out and len(json.dumps(out, default=str)) > self.limits.max_bytes:
            out.pop()
            r.rows_cut += 1
        return out, r

    def _walk(self, doc: dict, prefix: str, outputs: dict[str, Out], r: Receipt) -> dict[str, Any]:
        res: dict[str, Any] = {}
        for k, v in doc.items():
            path = prefix + str(k)
            if path == GROUP_COUNT:
                continue
            if path in outputs:
                kept, val = self._apply(path, outputs[path], v, r)
                if kept:
                    res[k] = val
            elif any(p.startswith(path + ".") for p in outputs):
                if isinstance(v, dict):
                    res[k] = self._walk(v, path + ".", outputs, r)
                elif isinstance(v, list):
                    res[k] = [self._walk(x, path + ".", outputs, r) if isinstance(x, dict) else None for x in v]
                else:
                    r.unknown_dropped[path] += 1
            else:
                r.unknown_dropped[path] += 1
        return res

    def _apply(self, path: str, o: Out, v: Any, r: Receipt) -> tuple[bool, Any]:
        if o.kind == "drop":
            r.dropped[path] += 1
            return False, None
        if o.kind == "token":
            assert o.rule is not None and o.rule.domain
            r.tokenised[path] += 1
            if isinstance(v, list):
                return True, [self.codec.tokenise(o.rule.domain, x) for x in v]
            return True, (None if v is None else self.codec.tokenise(o.rule.domain, v))
        if o.kind == "scan":
            r.scanned[path] += 1
            text = v if isinstance(v, str) else canonical(v)
            if len(text) > self.limits.max_text_chars:
                text = text[: self.limits.max_text_chars] + "…"
                r.truncated_text += 1
            return True, self.scanner.scan(text, r.detector_hits)
        if o.kind == "metric" and _is_number(v):
            return True, v
        return True, self._deep_scan(v, r)

    def _deep_scan(self, v: Any, r: Receipt) -> Any:
        if isinstance(v, str):
            return self.scanner.scan(v, r.detector_hits)
        if isinstance(v, list):
            return [self._deep_scan(x, r) for x in v]
        if isinstance(v, dict):
            return {self._deep_scan(k, r): self._deep_scan(x, r) for k, x in v.items()}
        return v

    # ---------- errors ----------

    def scrub_error(self, plan: Plan | None, text: str) -> str:
        """Errors can echo values: remove every raw value the guard put into the query,
        then run the scanner, then cut to a short length."""
        if plan is not None:
            for raw in plan.inserted_raw:
                for form in {str(raw), canonical(raw)} | (
                    {raw["$oid"]} if isinstance(raw, dict) and "$oid" in raw else set()
                ):
                    if form:
                        text = text.replace(form, "[TOKEN_VALUE]")
        # Regex always runs on errors, even when output scanning is delegated elsewhere.
        text = detectors.redact(text)
        text = self.scanner.scan(text, Counter())
        return text[:300]
