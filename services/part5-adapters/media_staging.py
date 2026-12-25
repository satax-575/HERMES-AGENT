"""Part 5.5 Loopback one-time-token media staging interface (mock/local only; no tunnel or object store)."""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from typing import Any


class MediaStagingStore:
    """Stages approved media bytes strictly in memory with a single-use token and TTL."""

    def __init__(self, ttl_sec: int = 300) -> None:
        self._lock = threading.Lock()
        self._ttl_sec = ttl_sec
        self._items: dict[str, dict[str, Any]] = {}

    def stage_approved(self, *, data: bytes, expected_sha256: str, approved: bool, content_type: str = "image/jpeg") -> str:
        if not approved:
            raise PermissionError("Refusing to stage media without prior approval.")
        actual = hashlib.sha256(data).hexdigest().lower()
        if actual != expected_sha256.lower():
            raise ValueError(f"Media SHA-256 mismatch: {actual} != {expected_sha256}")
        if content_type != "image/jpeg":
            raise ValueError("v1 Instagram contract accepts image/jpeg only.")
        tok = secrets.token_urlsafe(24)
        with self._lock:
            self._items[tok] = {
                "data": data,
                "sha256": actual,
                "content_type": content_type,
                "expires_at": time.monotonic() + self._ttl_sec,
                "consumed": False,
            }
        return tok

    def fetch_once(self, token: str) -> bytes | None:
        with self._lock:
            rec = self._items.get(token)
            if not rec:
                return None
            if time.monotonic() > rec["expires_at"] or rec["consumed"]:
                self._items.pop(token, None)
                return None
            rec["consumed"] = True
            data = rec["data"]
            self._items.pop(token, None)
            return data

    def cleanup_expired(self) -> int:
        now = time.monotonic()
        with self._lock:
            dead = [k for k, v in self._items.items() if now > v["expires_at"]]
            for k in dead:
                self._items.pop(k, None)
            return len(dead)

    def count(self) -> int:
        with self._lock:
            return len(self._items)
