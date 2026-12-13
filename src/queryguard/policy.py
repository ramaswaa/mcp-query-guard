"""Policy file: which collections and fields the agent may touch, and how."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

CLASSES = {"sensitive", "open", "metric", "free_text"}
ACTIONS = {
    "sensitive": {"tokenise", "drop"},
    "free_text": {"scan", "drop"},
    "open": {None},
    "metric": {None},
}
RESERVED_PREFIX = "__qg"


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class FieldRule:
    path: str
    cls: str
    action: str | None = None
    # Tokens are only accepted back on fields with the same domain. Two fields
    # that hold the same identifier (customers._id, policies.customer_id) can
    # share a domain so a token from one can be used to filter the other.
    domain: str | None = None

    @property
    def filterable(self) -> bool:
        return self.cls in ("open", "metric")

    @property
    def accepts_tokens(self) -> bool:
        return self.cls == "sensitive" and self.action == "tokenise"


@dataclass(frozen=True)
class Limits:
    max_rows: int = 100
    max_bytes: int = 200_000
    min_group_size: int = 10
    max_text_chars: int = 500


@dataclass
class Collection:
    name: str
    fields: dict[str, FieldRule]
    # False: no record-level find; pipelines must end in $group or $count output,
    # which makes min_group_size meaningful.
    records: bool = True

    def parents(self) -> set[str]:
        out: set[str] = set()
        for p in self.fields:
            parts = p.split(".")
            for i in range(1, len(parts)):
                out.add(".".join(parts[:i]))
        return out


@dataclass
class Policy:
    database: str
    collections: dict[str, Collection]
    limits: Limits = field(default_factory=Limits)

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        return cls.from_dict(yaml.safe_load(Path(path).read_text()))

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Policy":
        if not isinstance(raw, dict):
            raise PolicyError("policy must be a mapping")
        database = raw.get("database")
        if not isinstance(database, str) or not database:
            raise PolicyError("policy needs a 'database' name")
        colls: dict[str, Collection] = {}
        for cname, cdef in (raw.get("collections") or {}).items():
            fields: dict[str, FieldRule] = {}
            for fpath, fdef in ((cdef or {}).get("fields") or {}).items():
                fdef = fdef or {}
                fcls = fdef.get("class")
                if fcls not in CLASSES:
                    raise PolicyError(f"{cname}.{fpath}: unknown class {fcls!r}")
                action = fdef.get("action")
                if fcls == "free_text" and action is None:
                    action = "scan"
                if action not in ACTIONS[fcls]:
                    raise PolicyError(f"{cname}.{fpath}: action {action!r} not valid for class {fcls}")
                if fpath.startswith(RESERVED_PREFIX) or fpath.startswith("$"):
                    raise PolicyError(f"{cname}.{fpath}: reserved field name")
                domain = fdef.get("domain") or f"{cname}.{fpath}"
                fields[fpath] = FieldRule(fpath, fcls, action, domain if fcls == "sensitive" else None)
            coll = Collection(cname, fields, bool((cdef or {}).get("records", True)))
            clash = coll.parents() & set(fields)
            if clash:
                raise PolicyError(f"{cname}: {sorted(clash)} listed both as a field and as a parent of fields")
            colls[cname] = coll
        lim = raw.get("limits") or {}
        limits = Limits(**{k: int(v) for k, v in lim.items() if k in Limits.__dataclass_fields__})
        return cls(database, colls, limits)
