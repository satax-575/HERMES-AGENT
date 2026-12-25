"""Phase 5E-3 Read-only guard for the OPTIONAL LinkedIn dummy-account reader (mock-only in v1).

Hard rules:
- GET requests ONLY (blocks POST/PUT/PATCH/DELETE).
- ONLY /jobs/search and /jobs/view/* paths allowed (blocks apply, messaging, mynetwork, feed, profiles).
- Fixed daily cap (default 30 page loads/day).
- Stops immediately and flags alert on login challenge, CAPTCHA, HTTP 429, or restriction page.
- Zero CAPTCHA solving, fingerprint spoofing, proxy rotation, or headless-detection evasion.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

_ALLOWED_PATH_RE = re.compile(r"^/jobs/(search|view/[0-9A-Za-z_-]+)(/.*)?$")
_CHALLENGE_PATTERNS = (
    "captcha",
    "security verification",
    "checkpoint/challenge",
    "account has been restricted",
    "unusual activity",
    "verify your identity",
    "sign in to continue",
)


class LinkedInReaderGuard:
    def __init__(self, *, enabled: bool = False, daily_cap: int = 30) -> None:
        self.enabled = enabled
        self.daily_cap = max(0, min(int(daily_cap), 30))
        self.loads_today = 0
        self.stopped_reason = ""

    def check_request(self, method: str, url: str) -> dict[str, Any]:
        if not self.enabled:
            return {"allowed": False, "reason": "kill_switch_off"}
        if self.stopped_reason:
            return {"allowed": False, "reason": f"stopped:{self.stopped_reason}"}
        if self.loads_today >= self.daily_cap:
            return {"allowed": False, "reason": f"daily_cap_reached({self.loads_today}/{self.daily_cap})"}
        if method.upper() != "GET":
            return {"allowed": False, "reason": f"forbidden_method:{method.upper()}"}
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ("www.linkedin.com", "mock-linkedin.local"):
            return {"allowed": False, "reason": "forbidden_host"}
        if not _ALLOWED_PATH_RE.match(parsed.path or ""):
            return {"allowed": False, "reason": f"forbidden_path:{parsed.path}"}
        self.loads_today += 1
        return {"allowed": True, "loads_today": self.loads_today}

    def inspect_response(self, status_code: int, body_html: str) -> dict[str, Any]:
        if status_code == 429:
            self.stopped_reason = "http_429_rate_limited"
            self.enabled = False
            return {"stop": True, "alert": self.stopped_reason}
        low = (body_html or "").lower()
        for pat in _CHALLENGE_PATTERNS:
            if pat in low:
                self.stopped_reason = f"challenge_detected:{pat}"
                self.enabled = False
                return {"stop": True, "alert": self.stopped_reason}
        return {"stop": False, "alert": ""}
