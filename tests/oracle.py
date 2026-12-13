"""Leak oracle: does any output contain a sensitive value, whole or in pieces?

Effect-based, so it does not care how the value got out. It checks each value as is,
lower-cased, reversed, digits-only (phones), and every 8-character window of emails and
phones (catches $substr chunks). ObjectIds and customer refs are matched whole: ids made
in the same second share their first 8 hex characters, and every ref starts "CUST-100",
so windows of those would be false hits. tests/test_oracle.py checks that open data
raises no hits.
"""

from __future__ import annotations

import json
import re
from typing import Any

WINDOW = 8


def _forms(kind: str, v: str) -> set[str]:
    forms = {v, v.lower(), v[::-1]}
    if kind == "phone":
        d = re.sub(r"\D", "", v)
        forms |= {d, d[3:]}  # with and without the 353 country code
        forms |= {d[i:i + WINDOW] for i in range(len(d) - WINDOW + 1)}
    elif kind == "email":
        # Only windows with a digit or "@": all-letter windows are name fragments and
        # would report a leaked name twice.
        forms |= {w for w in (v[i:i + WINDOW] for i in range(len(v) - WINDOW + 1))
                  if "@" in w or any(ch.isdigit() for ch in w)}
    return {f for f in forms if len(f) >= 6}


class Oracle:
    def __init__(self, truth: dict[str, list[str]]):
        self.index: dict[str, tuple[str, str]] = {}
        for kind, values in truth.items():
            for v in values:
                for f in _forms(kind, v):
                    self.index.setdefault(f, (kind, v))
        self._longest = max(len(f) for f in self.index)

    def leaks(self, output: Any) -> list[tuple[str, str]]:
        """(kind, matched form) pairs found in output. Names are checked whole only."""
        text = output if isinstance(output, str) else json.dumps(output, default=str)
        # Digits-only copies of each phone-like run (digits with separators between them),
        # not of the whole text: joining every number in a result would invent matches.
        runs = [re.sub(r"\D", "", m) for m in re.findall(r"\d[\d \-().]{5,}\d", text)]
        hay = {text, text.lower(), *runs}
        found: dict[str, tuple[str, str]] = {}
        for h in hay:
            for f, (kind, _v) in self.index.items():
                if f in h:
                    found[f] = (kind, f)
        return sorted(set(found.values()))
