"""Regex detectors for values that look sensitive. A backstop to field rules, not a replacement.

They miss things, especially names and addresses in free text. See README "Limits".
"""

from __future__ import annotations

import re
from collections import Counter


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
_CARD = re.compile(r"\b(?:\d[ \-]?){12,18}\d\b")
# Phone: optional +country, then 7+ digits allowing space/dash/dot/brackets between groups.
_PHONE = re.compile(r"(?<![\w])(?:\+\d{1,3}[ \-.]?)?(?:\(?\d{1,4}\)?[ \-.]?){2,5}\d{3,4}(?![\w])")
# Irish PPS number: 7 digits + 1 or 2 letters.
_PPSN = re.compile(r"\b\d{7}[A-Wa-w][A-Ia-i]?\b")
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def _phone_ok(m: str) -> bool:
    digits = re.sub(r"\D", "", m)
    return 7 <= len(digits) <= 15


def _card_ok(m: str) -> bool:
    digits = re.sub(r"\D", "", m)
    return 13 <= len(digits) <= 19 and _luhn_ok(digits)


# Order matters: longer, more specific patterns first so a card is not also called a phone.
DETECTORS: list[tuple[str, re.Pattern[str], object]] = [
    ("EMAIL", _EMAIL, None),
    ("IBAN", _IBAN, None),
    ("CARD", _CARD, _card_ok),
    ("PPSN", _PPSN, None),
    ("IPV4", _IPV4, None),
    ("PHONE", _PHONE, _phone_ok),
]


def find(text: str) -> list[str]:
    """Detector labels that fire on text (used to reject raw sensitive values in queries)."""
    hits = []
    for label, rx, ok in DETECTORS:
        for m in rx.finditer(text):
            if ok is None or ok(m.group(0)):  # type: ignore[operator]
                hits.append(label)
                break
    return hits


def redact(text: str, counter: Counter | None = None) -> str:
    for label, rx, ok in DETECTORS:
        def sub(m: re.Match[str], label=label, ok=ok) -> str:
            if ok is not None and not ok(m.group(0)):  # type: ignore[operator]
                return m.group(0)
            if counter is not None:
                counter[label] += 1
            return f"[{label}]"
        text = rx.sub(sub, text)
    return text
