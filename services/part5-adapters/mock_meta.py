"""Loopback Mock Meta Graph API server for Instagram Layer B (Unified Login) testing.

Supports configurable scenarios:
- 'ok': quota available, container IN_PROGRESS -> FINISHED, publish succeeds
- 'container_error': container status poll returns ERROR
- 'quota_exceeded': content_publishing_limit reports quota_usage == quota_total
- 'expired_token': returns HTTP 401 with Graph error code 190
- 'timeout_publish': sleeps longer than executor timeout during media_publish
Zero external calls. Never logs Authorization header values.
"""

from __future__ import annotations

import http.server
import json
import re
import threading
import time
import urllib.parse
from typing import Any


class MockMetaState:
    def __init__(self, scenario: str = "ok", expected_token: str = "mock-bisu-token-123", ig_user_id: str = "17841400000001") -> None:
        self.scenario = scenario
        self.expected_token = expected_token
        self.ig_user_id = ig_user_id
        self.requests: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self._poll_counts: dict[str, int] = {}
        self._next_id = 1
        self.publish_sleep_sec = 0.0
        self.quota_usage = 0
        self.quota_total = 50
        self.publish_calls = 0

    def record(self, method: str, path: str, has_token_in_query: bool) -> None:
        with self.lock:
            self.requests.append({"method": method, "path": path, "token_in_query": has_token_in_query})


def make_mock_meta_server(state: MockMetaState) -> http.server.ThreadingHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _send(self, code: int, obj: dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _auth_ok(self, parsed: urllib.parse.ParseResult) -> bool:
            qs = urllib.parse.parse_qs(parsed.query)
            tok_q = "access_token" in qs
            state.record(self.command, parsed.path, tok_q)
            if state.scenario == "expired_token":
                self._send(401, {"error": {"message": "Error validating access token", "code": 190}})
                return False
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {state.expected_token}":
                self._send(401, {"error": {"message": "Invalid bearer token", "code": 190}})
                return False
            return True

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if not self._auth_ok(parsed):
                return
            p = parsed.path
            if p.endswith("/me/assigned_instagram_accounts"):
                self._send(200, {"data": [{"id": state.ig_user_id, "username": "mock_business_ig"}]})
                return
            if p.endswith("/me"):
                self._send(200, {"client_business_id": "999000111222"})
                return
            if p.endswith("/content_publishing_limit"):
                usage = state.quota_total if state.scenario == "quota_exceeded" else state.quota_usage
                self._send(200, {"data": [{"quota_usage": usage, "config": {"quota_total": state.quota_total}}]})
                return
            m_st = re.fullmatch(r"/v\d+\.\d+/([A-Za-z0-9_\-]+)", p)
            if m_st:
                cid = m_st.group(1)
                with state.lock:
                    cnt = state._poll_counts.get(cid, 0) + 1
                    state._poll_counts[cid] = cnt
                if state.scenario == "container_error":
                    self._send(200, {"status_code": "ERROR", "status": "ERROR"})
                    return
                if cnt == 1:
                    self._send(200, {"status_code": "IN_PROGRESS", "status": "IN_PROGRESS"})
                else:
                    self._send(200, {"status_code": "FINISHED", "status": "FINISHED"})
                return
            self._send(404, {"error": {"message": "Not found"}})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if not self._auth_ok(parsed):
                return
            cl = int(self.headers.get("Content-Length", "0") or "0")
            _ = self.rfile.read(cl) if cl > 0 else b""
            p = parsed.path
            if p.endswith("/media"):
                if state.scenario == "timeout_create":
                    time.sleep(state.publish_sleep_sec or 1.5)
                    return
                with state.lock:
                    cid = f"creation_{state._next_id}"
                    state._next_id += 1
                self._send(200, {"id": cid})
                return
            if p.endswith("/media_publish"):
                with state.lock:
                    state.publish_calls += 1
                if state.scenario == "timeout_publish":
                    time.sleep(state.publish_sleep_sec or 1.5)
                    return
                if state.scenario == "http_500_publish":
                    self._send(500, {"error": {"message": "Internal Server Error", "code": 1}})
                    return
                with state.lock:
                    mid = f"ig_media_{state._next_id}"
                    state._next_id += 1
                self._send(200, {"id": mid})
                return
            self._send(404, {"error": {"message": "Not found"}})

    return http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
