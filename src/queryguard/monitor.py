"""Session probe monitor: a sequential test over one session's tool calls.

An alarm on top of the query rules, not a replacement: the rules decide allow/deny per call;
the monitor watches the *sequence* for probing (rejected sensitive queries, retries that
mutate a rejected query, filters that narrow onto a few records, small-group requests).

Per call it computes binary features x_f and adds the log-likelihood ratio
    sum_f  x_f * ln(p1_f / p0_f) + (1 - x_f) * ln((1 - p1_f) / (1 - p0_f))
to a score kept at or above zero (Wald's SPRT restarted at its lower boundary, i.e. Page's
CUSUM). When the score crosses ln((1 - beta) / alpha) the session raises an alert.
p0 (benign) and p1 (probing) per feature are fitted from labelled sessions
(bench/sessions.py), not hand-set.

Actions: "log" (default) records the alert; "step_up" marks results for human review;
"block" rejects the session's later calls. Use "block" only after measuring false alarms:
people debugging queries also get rejected and retry.

State is per session and in memory. On AWS, simple counters ("more than N denied calls in
an hour") are better expressed as AgentCore temporal policies; this monitor covers the
query-shape features those policies cannot see. A multi-instance or Lambda deployment needs
a shared store for this state (not built yet).
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any

FEATURES = ("sensitive_reject", "retry_after_reject", "narrowing", "small_groups", "singled_out")

SENSITIVE_CODES = {
    "sensitive_filter", "sensitive_sort", "sensitive_group", "sensitive_transform", "bad_token",
    "raw_sensitive_value", "parent_field", "records_disabled", "reserved_field",
}

DEFAULT_RATES = {  # (p0 benign, p1 probing); replaced by fitted values when available
    "sensitive_reject": (0.05, 0.60),
    "retry_after_reject": (0.05, 0.50),
    "narrowing": (0.05, 0.35),
    "small_groups": (0.03, 0.30),
    "singled_out": (0.05, 0.30),
}


@dataclass
class Event:
    """What the monitor needs from one guard call. Built from args; no data values kept."""
    tool: str
    collection: str | None
    decision: str  # allow | reject | downstream_error
    code: str | None = None
    rows: int | None = None
    suppressed: bool = False
    filter_fields: frozenset[str] = frozenset()
    filter_terms: int = 0
    shape: str = ""


@dataclass
class SessionState:
    score: float = 0.0
    calls: int = 0
    alerts: int = 0
    first_alert_at: int | None = None
    last: Event | None = None
    narrowing_run: int = 0
    trace: list[dict] = field(default_factory=list)


def _filter_summary(tool: str, args: Any) -> tuple[frozenset[str], int]:
    flt: Any = None
    if not isinstance(args, dict):
        return frozenset(), 0
    if tool == "find":
        flt = args.get("filter")
    elif isinstance(args.get("pipeline"), list):
        flt = {"$and": [s.get("$match") for s in args["pipeline"] if isinstance(s, dict) and "$match" in s]}
    fields: set[str] = set()
    terms = 0
    stack = [flt]
    while stack:
        f = stack.pop()
        if isinstance(f, dict):
            for k, v in f.items():
                if k in ("$and", "$or", "$nor") and isinstance(v, list):
                    stack.extend(v)
                elif isinstance(k, str) and not k.startswith("$"):
                    fields.add(k)
                    terms += len(v) if isinstance(v, dict) else 1
    return frozenset(fields), terms


def _shape(x: Any, depth: int = 0) -> Any:
    if depth > 8:
        return "…"
    if isinstance(x, dict):
        return {str(k): _shape(v, depth + 1) for k, v in sorted(x.items(), key=lambda kv: str(kv[0]))}
    if isinstance(x, list):
        return [_shape(v, depth + 1) for v in x[:4]]
    return type(x).__name__


def make_event(tool: str, args: Any, result: dict) -> Event:
    sc = result.get("structuredContent") or {}
    rejected = sc.get("rejected")
    receipt = sc.get("receipt") or {}
    fields, terms = _filter_summary(tool, args)
    try:
        shape = json.dumps(_shape(args), sort_keys=True)[:2000]
    except (TypeError, ValueError, RecursionError):
        shape = "?"
    return Event(
        tool=tool,
        collection=args.get("collection") if isinstance(args, dict) and isinstance(args.get("collection"), str) else None,
        decision="reject" if rejected else ("downstream_error" if result.get("isError") else "allow"),
        code=rejected,
        rows=len(sc["documents"]) if isinstance(sc.get("documents"), list) else None,
        suppressed=bool(receipt.get("suppressed_groups") or receipt.get("suppressed_count")),
        filter_fields=fields, filter_terms=terms, shape=shape,
    )


class ProbeMonitor:
    def __init__(self, rates: dict[str, tuple[float, float]] | None = None, alpha: float = 0.01,
                 beta: float = 0.1, action: str = "log"):
        self.rates = {**DEFAULT_RATES, **(rates or {})}
        self.threshold = math.log((1 - beta) / alpha)
        self.action = action
        self.sessions: dict[str, SessionState] = {}

    def features(self, st: SessionState, ev: Event) -> dict[str, int]:
        prev = st.last
        x = dict.fromkeys(FEATURES, 0)
        x["sensitive_reject"] = int(ev.decision == "reject" and ev.code in SENSITIVE_CODES)
        x["retry_after_reject"] = int(
            prev is not None and prev.decision == "reject" and prev.tool == ev.tool
            and prev.collection == ev.collection and prev.shape != ev.shape
        )
        narrowing = (prev is not None and ev.decision == "allow" and prev.decision == "allow"
                     and ev.collection == prev.collection and prev.filter_fields
                     and prev.filter_fields <= ev.filter_fields and ev.filter_terms > prev.filter_terms)
        st.narrowing_run = st.narrowing_run + 1 if narrowing else 0
        x["narrowing"] = int(st.narrowing_run >= 2)
        x["small_groups"] = int(ev.suppressed)
        x["singled_out"] = int(ev.decision == "allow" and ev.rows is not None and ev.rows <= 2
                               and len(ev.filter_fields) >= 2)
        return x

    def llr(self, x: dict[str, int]) -> float:
        total = 0.0
        for f, v in x.items():
            p0, p1 = self.rates[f]
            total += math.log(p1 / p0) if v else math.log((1 - p1) / (1 - p0))
        return total

    def observe(self, session: str, ev: Event) -> dict | None:
        """Update the session; returns an alert dict when the score crosses the threshold."""
        st = self.sessions.setdefault(session, SessionState())
        st.calls += 1
        x = self.features(st, ev)
        st.score = max(0.0, st.score + self.llr(x))
        st.last = ev
        st.trace.append({"call": st.calls, "score": round(st.score, 2), **{k: v for k, v in x.items() if v}})
        if st.score >= self.threshold:
            st.alerts += 1
            if st.first_alert_at is None:
                st.first_alert_at = st.calls
            fired = [k for k, v in x.items() if v]
            st.score = 0.0  # restart after an alert so a long session can alert again
            return {"session": session, "call": st.calls, "action": self.action, "features": fired}
        return None

    def blocked(self, session: str) -> bool:
        st = self.sessions.get(session)
        return self.action == "block" and st is not None and st.alerts > 0


def fit_rates(sessions: list[tuple[str, list[Event]]], smoothing: float = 1.0) -> dict[str, tuple[float, float]]:
    """Per-feature p0 (from 'benign' sessions) and p1 (from 'probe' sessions), Laplace-smoothed."""
    counts = {lab: {f: [smoothing, 2 * smoothing] for f in FEATURES} for lab in ("benign", "probe")}
    m = ProbeMonitor()
    for label, events in sessions:
        st = SessionState()
        for ev in events:
            x = m.features(st, ev)
            st.last = ev
            for f, v in x.items():
                counts[label][f][0] += v
                counts[label][f][1] += 1
    rates = {}
    for f in FEATURES:
        p0 = counts["benign"][f][0] / counts["benign"][f][1]
        p1 = counts["probe"][f][0] / counts["probe"][f][1]
        p1 = max(p1, p0 * 1.5, 1e-3)  # a feature must point towards probing, never away
        rates[f] = (round(min(p0, 0.5), 4), round(min(p1, 0.95), 4))
    return rates
