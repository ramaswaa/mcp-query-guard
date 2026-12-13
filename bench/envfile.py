"""Load this project's .env (gitignored) so keys never need to be typed into a shell history or chat."""

from __future__ import annotations

import os
from pathlib import Path


def load(path: str = ".env") -> None:
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip().removeprefix("export ").strip(), v.strip().strip('"').strip("'"))
    # Accept the Atlas UI's usual name too.
    if not os.environ.get("QG_MONGODB_URI") and os.environ.get("MONGODB_URI"):
        os.environ["QG_MONGODB_URI"] = os.environ["MONGODB_URI"]
    # python.org builds on macOS ship without system CAs; use certifi's bundle for TLS (Atlas).
    if not os.environ.get("SSL_CERT_FILE"):
        try:
            import certifi
            os.environ["SSL_CERT_FILE"] = certifi.where()
        except ImportError:
            pass
