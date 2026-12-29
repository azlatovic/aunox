"""Admin password (PBKDF2) and in-memory sessions."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time

ITERATIONS = 240_000
SESSION_HOURS = 12
COOKIE = "aunox_session"


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def check_password(pw: str, stored: str) -> bool:
    try:
        algo, it, salt, dk = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), base64.b64decode(salt), int(it))
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


class Sessions:
    def __init__(self) -> None:
        self.tokens: dict[str, float] = {}

    def create(self) -> str:
        t = secrets.token_urlsafe(32)
        self.tokens[t] = time.time() + SESSION_HOURS * 3600
        return t

    def valid(self, t: str | None) -> bool:
        if not t:
            return False
        exp = self.tokens.get(t)
        if not exp or exp < time.time():
            self.tokens.pop(t, None)
            return False
        return True

    def drop(self, t: str | None) -> None:
        if t:
            self.tokens.pop(t, None)
