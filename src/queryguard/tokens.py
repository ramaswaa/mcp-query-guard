"""Session-scoped tokens for sensitive values, with no server-side store.

A token is the AES-SIV encryption of the value, with the session id and the field's
token domain as associated data. AES-SIV is deterministic, so the same value gives the
same token within a session (the agent can count, compare and filter on it), and a
different token in another session. The guard turns a token back into the value by
decrypting it; that fails if the token came from another session or another field.

Because nothing is stored, several guard instances or stateless Lambda interceptors can
share one key. Tokens are ciphertext of personal data: pseudonymised, still personal
data under GDPR. Anyone with the key can reverse them, so the key lives in Secrets
Manager (or an env var locally) and only the guard can read it.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESSIV

TOKEN_PREFIX = "tok_"


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


class TokenCodec:
    def __init__(self, key: bytes, session_id: str):
        if len(key) != 64:
            raise ValueError("token key must be 64 bytes (AES-256-SIV)")
        if not session_id:
            raise ValueError("session id is required")
        self._siv = AESSIV(key)
        self.session_id = session_id

    def tokenise(self, domain: str, value: Any) -> str:
        ct = self._siv.encrypt(canonical(value).encode(), [self.session_id.encode(), domain.encode()])
        return TOKEN_PREFIX + base64.urlsafe_b64encode(ct).rstrip(b"=").decode()

    def resolve(self, token: Any, domain: str) -> Any:
        """Raw value for a token issued in this session for this domain, else KeyError."""
        if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX) or len(token) > 4096:
            raise KeyError("not a token")
        body = token[len(TOKEN_PREFIX):]
        try:
            ct = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            pt = self._siv.decrypt(ct, [self.session_id.encode(), domain.encode()])
        except (InvalidTag, ValueError):
            raise KeyError("token not issued for this session and field") from None
        return json.loads(pt)
