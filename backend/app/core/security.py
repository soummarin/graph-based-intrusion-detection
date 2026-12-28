"""Password hashing (scrypt), signed tokens and a small in-memory rate limiter."""
import base64
import hashlib
import hmac
import os
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import HTTPException

from .config import get_settings

_N, _R, _P = 2**15, 8, 1


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, maxmem=2**26)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str) -> bool:
    _, salt, digest = stored.split("$")
    test = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=_N, r=_R, p=_P, maxmem=2**26)
    return hmac.compare_digest(test, base64.b64decode(digest))


def create_token(user_id: int) -> str:
    s = get_settings()
    exp = datetime.now(timezone.utc) + timedelta(minutes=s.token_minutes)
    return jwt.encode({"sub": str(user_id), "exp": exp}, s.key(), algorithm="HS256")


def read_token(token: str) -> int:
    try:
        return int(jwt.decode(token, get_settings().key(), algorithms=["HS256"])["sub"])
    except (jwt.PyJWTError, KeyError, ValueError) as e:
        raise HTTPException(401, "Your session has expired. Sign in again.") from e


class RateLimiter:
    """Per-process sliding window. Put a shared limiter in front when running several API processes."""

    def __init__(self):
        self.hits, self.lock = defaultdict(deque), threading.Lock()

    def check(self, key: str, limit: int, seconds: int = 60):
        now = time.monotonic()
        with self.lock:
            q = self.hits[key]
            while q and q[0] < now - seconds:
                q.popleft()
            if len(q) >= limit:
                raise HTTPException(429, "Too many attempts. Wait a minute and try again.")
            q.append(now)


limiter = RateLimiter()
