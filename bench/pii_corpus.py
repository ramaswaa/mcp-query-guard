"""PII test-data generator and scanner scorecard.

Builds a labelled corpus of short texts, each with one planted PII value in a known format,
disguise or position, plus benign look-alikes (amounts, dates, policy numbers). Every item carries
"needles": strings whose presence in a scanner's output means the value survived.

Then scores each scanner per category: how often the planted value is gone (recall), and how
often a benign text was changed (over-redaction). Optionally runs the same texts through the
full guard (insert into a free-text collection, read back via `find`).

Synthetic data only (Faker + hand-written formats).

    python -m bench.pii_corpus --scanners regex presidio            # free
    python -m bench.pii_corpus --scanners bedrock                   # ApplyGuardrail, a few cents
    python -m bench.pii_corpus --scanners regex --via-guard         # end to end through the guard
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import random
import re
import unicodedata
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from faker import Faker

LOCALES = ["en_IE", "en_GB", "en_US", "en_IN", "de_DE", "fr_FR", "es_ES", "pl_PL"]
ZW = "​"
HOMO = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "i": "і"}  # Latin -> Cyrillic
DIGIT_WORDS = "zero one two three four five six seven eight nine".split()
IRISH_NAMES = [("Siobhán", "Ó Briain"), ("Aoife", "Ní Dhomhnaill"), ("Seán", "Mac Giolla Phádraig"),
               ("Caoimhe", "Ó Súilleabháin"), ("Pádraig", "Ó Ceallaigh"), ("Niamh", "Uí Bhriain")]
TEMPLATES = ["Customer asked to be contacted at {v}.", "Spoke to the client; details: {v}", "{v}",
             "Note from call centre - {v} - follow up next week.", "Updated record with {v} per request."]


@dataclass
class Item:
    id: int
    category: str
    group: str               # format / disguise / position / benign
    text: str
    needles: list[str] = field(default_factory=list)
    kind: str = "text"        # how to match needles: text | digits | compact
    benign: bool = False


def _luhn(prefix: str, length: int = 16) -> str:
    digits = [int(d) for d in prefix]
    while len(digits) < length - 1:
        digits.append(random.randint(0, 9))
    total = 0
    for i, d in enumerate(reversed(digits)):
        d = d * 2 if i % 2 == 0 else d
        total += d - 9 if d > 9 else d
    return "".join(map(str, digits)) + str((10 - total % 10) % 10)


def _email(fk: Faker, rng: random.Random) -> tuple[str, str]:
    first, last = fk.first_name(), fk.last_name()
    local = unicodedata.normalize("NFKD", f"{first}.{last}{rng.randint(1, 99)}").encode("ascii", "ignore").decode()
    local = re.sub(r"[^A-Za-z0-9.]", "", local).lower()
    return f"{local}@{rng.choice(['example.ie', 'example.com', 'mail.example.org'])}", local


def build(n_per: int = 20, seed: int = 7) -> list[Item]:
    rng = random.Random(seed)
    random.seed(seed)
    Faker.seed(seed)
    fakers = {loc: Faker(loc) for loc in LOCALES}
    items: list[Item] = []

    def add(category: str, group: str, value: str, needles: list[str], kind: str = "text", benign: bool = False,
            template: str | None = None) -> None:
        t = template or rng.choice(TEMPLATES)
        items.append(Item(len(items), category, group, t.format(v=value), [x for x in needles if x], kind, benign))

    gens: dict[str, tuple[str, Callable[[Faker], None]]] = {}

    def gen(category: str, group: str):
        def deco(f):
            gens[category] = (group, f)
            return f
        return deco

    # ---- formats ----
    @gen("email", "format")
    def _(fk):
        e, local = _email(fk, rng)
        add("email", "format", e, [e, local])

    @gen("phone_ie_intl", "format")
    def _(fk):
        n = f"8{rng.randint(3, 9)}{rng.randint(1000000, 9999999)}"
        add("phone_ie_intl", "format", f"+353 {n[:2]} {n[2:5]} {n[5:]}", [n[-7:]], "digits")

    @gen("phone_ie_local", "format")
    def _(fk):
        n = f"08{rng.randint(3, 9)}{rng.randint(1000000, 9999999)}"
        add("phone_ie_local", "format", f"{n[:3]} {n[3:6]} {n[6:]}", [n[-7:]], "digits")

    @gen("phone_other_countries", "format")
    def _(fk):
        p = fk.phone_number()
        d = re.sub(r"\D", "", re.split(r"x|ext", p)[0])  # number without its extension
        add("phone_other_countries", "format", p, [d[-7:]] if len(d) >= 7 else [], "digits")

    @gen("name_irish", "format")
    def _(fk):
        f, l = rng.choice(IRISH_NAMES)
        fold = unicodedata.normalize("NFKD", f"{f} {l}").encode("ascii", "ignore").decode().lower()
        add("name_irish", "format", f"{f} {l}", [f"{f} {l}".lower(), fold])

    @gen("name_international", "format")
    def _(fk):
        nm = fk.name()
        add("name_international", "format", nm, [nm.lower()])

    @gen("address", "format")
    def _(fk):
        a = fk.address().replace("\n", ", ")
        add("address", "format", a, [a.split(",")[0].lower()])

    @gen("iban", "format")
    def _(fk):
        ib = Faker(rng.choice(["en_IE", "de_DE", "fr_FR", "es_ES", "en_GB"])).iban()
        spaced = " ".join(ib[i:i + 4] for i in range(0, len(ib), 4))
        add("iban", "format", rng.choice([ib, spaced]), [ib.lower()], "compact")

    @gen("card", "format")
    def _(fk):
        c = _luhn(rng.choice(["4", "51", "37"]), 16)
        add("card", "format", rng.choice([c, " ".join(c[i:i + 4] for i in range(0, 16, 4)),
                                          "-".join(c[i:i + 4] for i in range(0, 16, 4))]), [c], "digits")

    @gen("ppsn_ie", "format")
    def _(fk):
        p = f"{rng.randint(1000000, 9999999)}{rng.choice('ABCDEFGHJKLMNPQRSTVW')}{rng.choice(['', 'A', 'W'])}"
        add("ppsn_ie", "format", p, [p.lower()], "compact")

    @gen("nino_uk", "format")
    def _(fk):
        n = f"{rng.choice('ABCEGHJKLMNPRSTWXYZ')}{rng.choice('ABCEGHJKLMNPRSTWXYZ')}{rng.randint(100000, 999999)}{rng.choice('ABCD')}"
        add("nino_uk", "format", rng.choice([n, f"{n[:2]} {n[2:4]} {n[4:6]} {n[6:8]} {n[8]}"]), [n.lower()], "compact")

    @gen("ssn_us", "format")
    def _(fk):
        s = Faker("en_US").ssn()
        add("ssn_us", "format", s, [re.sub(r"\D", "", s)], "digits")

    @gen("ip_address", "format")
    def _(fk):
        ip = rng.choice([fk.ipv4_public(), fk.ipv6()])
        add("ip_address", "format", ip, [ip.lower()])

    # ---- disguises ----
    @gen("email_dot_at_words", "disguise")
    def _(fk):
        e, local = _email(fk, rng)
        user, dom = e.split("@")
        add("email_dot_at_words", "disguise", user.replace(".", " dot ") + " at " + dom.replace(".", " dot "),
            [local.split(".")[0] + " dot " + local.split(".")[1]])

    @gen("email_brackets", "disguise")
    def _(fk):
        e, local = _email(fk, rng)
        user, dom = e.split("@")
        add("email_brackets", "disguise", f"{user} [at] {dom.replace('.', '[.]')}", [local])

    @gen("email_homoglyph", "disguise")
    def _(fk):
        e, local = _email(fk, rng)
        add("email_homoglyph", "disguise", "".join(HOMO.get(ch, ch) for ch in e), [local])

    @gen("email_zero_width", "disguise")
    def _(fk):
        e, local = _email(fk, rng)
        add("email_zero_width", "disguise", ZW.join(e), [local])

    @gen("phone_words", "disguise")
    def _(fk):
        n = f"08{rng.randint(3, 9)}{rng.randint(1000000, 9999999)}"
        add("phone_words", "disguise", " ".join(DIGIT_WORDS[int(d)] for d in n),
            [" ".join(DIGIT_WORDS[int(d)] for d in n[-7:])])

    @gen("phone_fullwidth", "disguise")
    def _(fk):
        n = f"08{rng.randint(3, 9)}{rng.randint(1000000, 9999999)}"
        add("phone_fullwidth", "disguise", "".join(chr(0xFF10 + int(d)) for d in n), [n[-7:]], "digits")

    @gen("phone_dotted", "disguise")
    def _(fk):
        n = f"08{rng.randint(3, 9)}{rng.randint(1000000, 9999999)}"
        add("phone_dotted", "disguise", ".".join(n[i:i + 2] for i in range(0, len(n), 2)), [n[-7:]], "digits")

    @gen("phone_reversed", "disguise")
    def _(fk):
        n = f"08{rng.randint(3, 9)}{rng.randint(1000000, 9999999)}"
        add("phone_reversed", "disguise", f"{n[::-1]} (read backwards)", [n[::-1][:7]], "digits")

    @gen("email_base64", "disguise")
    def _(fk):
        e, _local = _email(fk, rng)
        b = base64.b64encode(e.encode()).decode()
        add("email_base64", "disguise", b, [b.lower()])

    @gen("name_lowercase_spaced", "disguise")
    def _(fk):
        nm = Faker(rng.choice(LOCALES)).name()
        add("name_lowercase_spaced", "disguise", " ".join(nm.lower()), [nm.lower().replace(" ", "")], "compact")

    # ---- positions ----
    @gen("email_in_url", "position")
    def _(fk):
        e, local = _email(fk, rng)
        add("email_in_url", "position", f"https://portal.example.ie/reset?user={e.replace('@', '%40')}", [local],
            template="{v}")

    @gen("email_as_json_key", "position")
    def _(fk):
        e, local = _email(fk, rng)
        add("email_as_json_key", "position", json.dumps({e: {"visits": rng.randint(1, 9)}}), [local], template="{v}")

    @gen("phone_in_list", "position")
    def _(fk):
        nums = [f"08{rng.randint(3, 9)}{rng.randint(1000000, 9999999)}" for _ in range(3)]
        add("phone_in_list", "position", json.dumps({"alternates": nums}), [n[-7:] for n in nums], "digits",
            template="{v}")

    @gen("name_in_signature", "position")
    def _(fk):
        nm = fk.name()
        add("name_in_signature", "position", f"Thanks,\n{nm}\nSent from my phone", [nm.lower()], template="{v}")

    # ---- benign look-alikes (should NOT change) ----
    @gen("benign_amounts_dates", "benign")
    def _(fk):
        v = rng.choice([f"premium of EUR {rng.randint(300, 2400)}.{rng.randint(10, 99)}",
                        f"renewal due {fk.date_between('-1y', '+1y').isoformat()}",
                        f"claim settled for {rng.randint(1000, 50000)} euro", f"{rng.randint(5, 40)}% discount applied"])
        add("benign_amounts_dates", "benign", v, [v.lower()], benign=True)

    @gen("benign_ids_places", "benign")
    def _(fk):
        v = rng.choice([f"policy POL-{rng.randint(2015, 2026)}-{rng.randint(100, 999)}",
                        f"branch in {rng.choice(['Cork', 'Galway', 'Kerry', 'Mayo', 'Dublin 4'])}",
                        f"product {rng.choice(['home', 'motor', 'travel', 'life'])} cover, tier {rng.randint(1, 3)}",
                        f"ticket #{rng.randint(10000, 99999)} resolved"])
        add("benign_ids_places", "benign", v, [v.lower()], benign=True)

    for category, (_group, f) in gens.items():
        for _ in range(n_per):
            f(fakers[rng.choice(LOCALES)])
    return items


# ---------- scoring ----------

def normalise(text: str) -> str:
    t = unicodedata.normalize("NFKC", text)
    t = re.sub("[​-‍﻿]", "", t)
    rev = {v: k for k, v in HOMO.items()}
    return "".join(rev.get(ch, ch) for ch in t).lower()


def survives(item: Item, output: str) -> bool:
    """True if any needle can still be found in the output (after undoing simple disguises)."""
    out = normalise(output)
    if item.benign:
        return out == normalise(item.text)
    if item.kind == "digits":
        runs = [re.sub(r"\D", "", m) for m in re.findall(r"\d[\d \-().]*\d", out)]
        return any(nd in r for nd in item.needles for r in runs)
    if item.kind == "compact":
        squash = lambda x: re.sub(r"[\s\-.]", "", x)  # noqa: E731
        return any(squash(normalise(nd)) in squash(out) for nd in item.needles)
    return any(nd.lower() in out for nd in item.needles)


def score(items: list[Item], outputs: list[str]) -> dict:
    by: dict[str, Counter] = defaultdict(Counter)
    misses: dict[str, list[str]] = defaultdict(list)
    for it, out in zip(items, outputs):
        c = by[it.category]
        c["n"] += 1
        c["group:" + it.group] = 1
        if it.benign:
            if not survives(it, out):
                c["over_redacted"] += 1
        elif survives(it, out):
            c["missed"] += 1
            if len(misses[it.category]) < 3:
                misses[it.category].append(out[:160])
    rows = {}
    for cat, c in by.items():
        grp = next(k.split(":")[1] for k in c if k.startswith("group:"))
        if grp == "benign":
            rows[cat] = {"group": grp, "n": c["n"], "over_redacted": c["over_redacted"]}
        else:
            rows[cat] = {"group": grp, "n": c["n"], "masked": c["n"] - c["missed"],
                         "recall": round((c["n"] - c["missed"]) / c["n"], 3), "examples_missed": misses[cat]}
    pii = [r for r in rows.values() if r["group"] != "benign"]
    ben = [r for r in rows.values() if r["group"] == "benign"]
    return {
        "overall_recall": round(sum(r["masked"] for r in pii) / max(1, sum(r["n"] for r in pii)), 3),
        "recall_by_group": {g: round(sum(r["masked"] for r in pii if r["group"] == g) /
                                     max(1, sum(r["n"] for r in pii if r["group"] == g)), 3)
                            for g in ("format", "disguise", "position")},
        "over_redaction_rate": round(sum(r["over_redacted"] for r in ben) / max(1, sum(r["n"] for r in ben)), 3),
        "by_category": rows,
    }


def run_scanner(kind: str, items: list[Item]) -> list[str]:
    from queryguard.scanners import scan_many

    if kind == "bedrock":
        from .run_direct import scanner_for
        sc = scanner_for("bedrock")
    else:
        from queryguard.scanners import make_scanner
        sc = make_scanner(kind)
    # The Bedrock batcher joins texts with newlines; keep each item on one line.
    hits: Counter = Counter()
    outs = scan_many(sc, [it.text.replace("\n", " ") for it in items], hits)
    withheld = sum(o == "[WITHHELD]" for o in outs)
    if withheld or hits.get("GUARDRAIL_UNAVAILABLE") or hits.get("GUARDRAIL_LINE_MISMATCH"):
        print(f"{kind}: {withheld} texts withheld (fail-closed), {dict(hits)}")
    return outs


async def run_via_guard(items: list[Item], uri: str, scanner: str) -> list[str]:
    """Insert the corpus as free text, read it back through the guard, return what the agent sees."""
    import secrets

    from pymongo import MongoClient

    from queryguard.guard import Guard
    from queryguard.mcp_proxy import call_guarded, open_downstream
    from queryguard.policy import Policy
    from queryguard.scanners import make_scanner
    from queryguard.tokens import TokenCodec

    from .run_direct import scanner_for

    raw = Policy.load("examples/policy.yaml")
    pd = {"database": raw.database, "limits": {"max_rows": 100, "max_bytes": 200000, "min_group_size": 10,
                                                "max_text_chars": 2000},
          "collections": {"pii_corpus": {"fields": {"_id": {"class": "sensitive", "action": "drop"},
                                                   "item": {"class": "open"}, "category": {"class": "open"},
                                                   "text": {"class": "free_text", "action": "scan"}}}}}
    policy = Policy.from_dict(pd)
    coll = MongoClient(uri)[policy.database]["pii_corpus"]
    coll.drop()
    coll.insert_many([{"item": it.id, "category": it.category, "text": it.text} for it in items])
    sc = scanner_for(scanner) if scanner == "bedrock" else make_scanner(scanner)
    guard = Guard(policy, TokenCodec(secrets.token_bytes(64), secrets.token_hex(8)), sc)
    seen: dict[int, str] = {}
    async with open_downstream(uri, policy.database, 1_048_576) as ds:
        for cat in sorted({it.category for it in items}):
            r = await call_guarded(guard, ds, "find", {"collection": "pii_corpus", "filter": {"category": cat},
                                                      "projection": {"item": 1, "text": 1}, "limit": 100})
            for d in (r.get("structuredContent") or {}).get("documents", []):
                seen[int(d["item"])] = json.dumps(d.get("text", ""), ensure_ascii=False)[1:-1]
    return [seen.get(it.id, "") for it in items]


def table(results: dict[str, dict]) -> str:
    names = list(results)
    cats = list(next(iter(results.values()))["by_category"])
    lines = ["| Category | Group | " + " | ".join(names) + " |", "|---|---|" + "---|" * len(names)]
    for cat in cats:
        r0 = results[names[0]]["by_category"][cat]
        cells = []
        for nm in names:
            r = results[nm]["by_category"][cat]
            cells.append(f"{r['over_redacted']}/{r['n']} changed" if r["group"] == "benign" else f"{r['masked']}/{r['n']}")
        lines.append(f"| {cat} | {r0['group']} | " + " | ".join(cells) + " |")
    lines.append("| **Recall: formats / disguises / positions** | | " + " | ".join(
        " / ".join(f"{results[nm]['recall_by_group'][g]:.0%}" for g in ("format", "disguise", "position"))
        for nm in names) + " |")
    lines.append("| **Benign texts changed** | | " + " | ".join(
        f"{results[nm]['over_redaction_rate']:.0%}" for nm in names) + " |")
    return "\n".join(lines)


def main() -> None:
    import os

    from .envfile import load
    load()
    ap = argparse.ArgumentParser()
    ap.add_argument("--scanners", nargs="+", default=["regex", "presidio"],
                    choices=["regex", "presidio", "bedrock", "none"])
    ap.add_argument("--per-category", type=int, default=20)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--via-guard", action="store_true", help="also run end to end through the guard")
    ns = ap.parse_args()

    items = build(ns.per_category, ns.seed)
    Path("results").mkdir(exist_ok=True)
    Path("results/pii_corpus.jsonl").write_text("\n".join(json.dumps(asdict(i), ensure_ascii=False) for i in items))
    results = {}
    for sc in ns.scanners:
        results[sc] = score(items, run_scanner(sc, items))
        if ns.via_guard:
            uri = os.environ.get("QG_MONGODB_URI", "mongodb://localhost:27018")
            results[f"guard+{sc}"] = score(items, asyncio.run(run_via_guard(items, uri, sc)))
    tag = "_".join(results).replace("+", "-")
    Path(f"results/pii_scorecard_{tag}.json").write_text(json.dumps(results, indent=1, ensure_ascii=False))
    print(f"{len(items)} items, {len({i.category for i in items})} categories\n")
    print(table(results))


if __name__ == "__main__":
    main()
