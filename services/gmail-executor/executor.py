"""Isolated Gmail Send Executor (Part 2.6).

- Holds ONLY gmail_send_token.json (gmail.send scope) + google_oauth_client.json + executor_hmac_key.
- NO database access, NO broker tokens, NO read scope, NO direct internet (Squid only).
- Listener (:8095) binds STRICTLY to careeros_exec_internal IP (gmail-executor).
- Verifies HMAC-SHA256 signature, expiry, canonical 11-field action_hash, and
  single-use execution_id BEFORE calling Gmail users.messages.send.
- Text-only sends in v1 (no outbound attachments).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Any

import requests
from google.auth.transport.requests import Request as GoogleAuthRequest
from google.oauth2.credentials import Credentials

GMAIL_API_BASE = os.environ.get("CAREEROS_GMAIL_API_BASE", "https://gmail.googleapis.com/gmail/v1").rstrip("/")
OAUTH_TOKEN_URL = os.environ.get("CAREEROS_OAUTH_TOKEN_URL", "https://oauth2.googleapis.com/token")
HTTPS_PROXY = os.environ.get("HTTPS_PROXY", os.environ.get("https_proxy", "")).strip()
EXEC_PORT = int(os.environ.get("CAREEROS_EXECUTOR_PORT", "8095"))
REQUIRED_SCOPE = "https://www.googleapis.com/auth/gmail.send"
MAX_BODY_BYTES = 65536

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_SEND_FIELDS = ("from", "to", "cc", "bcc", "reply_to", "subject", "body", "in_reply_to", "references", "thread_id")


def normalize_body_for_hash(body: str) -> str:
    s = (body or "").replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(ln.rstrip() for ln in s.split("\n")).strip()


def compute_body_sha256(body: str) -> str:
    return hashlib.sha256(normalize_body_for_hash(body).encode("utf-8")).hexdigest()


def canonical_json(val: Any) -> str:
    return json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_send_envelope(p: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k in _SEND_FIELDS:
        if k == "body":
            out[k] = str(p.get(k) or "")
        elif k == "subject":
            out[k] = re.sub(r"\s+", " ", _CTRL_RE.sub(" ", str(p.get(k) or ""))).strip()[:256]
        else:
            out[k] = str(p.get(k) or "").strip()
    out["body_sha256"] = compute_body_sha256(out["body"])
    return out


def compute_send_action_hash(target_destination: str, payload: dict[str, Any]) -> str:
    envelope = {
        "action_type": "send_email",
        "attachments": [],
        "content": canonical_send_envelope(payload),
        "target_destination": target_destination,
    }
    return hashlib.sha256(canonical_json(envelope).encode("utf-8")).hexdigest()


def verify_order(body: dict[str, Any], hmac_key: str) -> tuple[bool, str, dict[str, Any] | None]:
    if not isinstance(body, dict) or set(body.keys()) != {"order", "signature"}:
        return False, "Order envelope must contain exact keys 'order' and 'signature'.", None
    order = body["order"]
    sig = body["signature"]
    if not isinstance(order, dict) or not isinstance(sig, str):
        return False, "Invalid order or signature type.", None
    req_keys = {"action_hash", "action_id", "execution_id", "expires_at", "payload", "target_destination"}
    if set(order.keys()) != req_keys:
        return False, f"Order keys mismatch: expected {sorted(req_keys)}.", None

    expected_sig = hmac.new(hmac_key.encode("utf-8"), canonical_json(order).encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return False, "HMAC signature verification failed.", None

    try:
        exp_ts = str(order["expires_at"])
        if exp_ts.endswith("Z"):
            exp_ts = exp_ts[:-1] + "+00:00"
        if datetime.now(timezone.utc) >= datetime.fromisoformat(exp_ts):
            return False, "Order expired.", None
    except Exception:
        return False, "Invalid expires_at timestamp.", None

    payload = order["payload"]
    if not isinstance(payload, dict):
        return False, "Payload must be an object.", None
    allowed_p = set(_SEND_FIELDS) | {"body_sha256"}
    extra = set(payload.keys()) - allowed_p
    if extra:
        return False, f"Disallowed payload fields: {sorted(extra)}", None

    # Recompute canonical content hash & action_hash independently; refuse any mismatch
    env = canonical_send_envelope(payload)
    if "body_sha256" in payload and not hmac.compare_digest(str(payload["body_sha256"]), env["body_sha256"]):
        return False, "body_sha256 mismatch.", None
    recomputed = compute_send_action_hash(str(order["target_destination"]), payload)
    if not hmac.compare_digest(recomputed, str(order["action_hash"]).lower()):
        return False, "Recomputed action_hash does not match order action_hash.", None

    if not env["to"] or not env["from"] or not order.get("action_id"):
        return False, "Missing required send fields (from/to/action_id).", None
    return True, "", order


def build_raw_mime(payload: dict[str, str], action_id: str) -> str:
    # Prevent header injection via CR/LF in any header field
    def hdr(v: str) -> str:
        return _CTRL_RE.sub(" ", v).strip()

    lines = [
        f"From: {hdr(payload['from'])}",
        f"To: {hdr(payload['to'])}",
    ]
    if payload["cc"]:
        lines.append(f"Cc: {hdr(payload['cc'])}")
    if payload["bcc"]:
        lines.append(f"Bcc: {hdr(payload['bcc'])}")
    if payload["reply_to"]:
        lines.append(f"Reply-To: {hdr(payload['reply_to'])}")
    lines.append(f"Subject: {hdr(payload['subject'])}")
    # Primary reconciliation header (Gmail rewrites Message-ID on API sends)
    lines.append(f"X-CareerOS-Action: {hdr(action_id)}")
    if payload["in_reply_to"]:
        lines.append(f"In-Reply-To: {hdr(payload['in_reply_to'])}")
    if payload["references"]:
        lines.append(f"References: {hdr(payload['references'])}")
    lines.append("MIME-Version: 1.0")
    lines.append("Content-Type: text/plain; charset=utf-8")
    lines.append("")
    lines.append(payload["body"])
    return base64.urlsafe_b64encode("\r\n".join(lines).encode("utf-8")).decode("ascii")


class GmailSendClient:
    def __init__(self, client_json_path: str, token_json_path: str) -> None:
        client_raw = json.load(open(client_json_path, encoding="utf-8"))
        client = client_raw.get("installed") or client_raw
        tok = json.load(open(token_json_path, encoding="utf-8"))
        if tok.get("scope") != REQUIRED_SCOPE:
            raise RuntimeError(f"Refusing token with scope={tok.get('scope')!r}; expected {REQUIRED_SCOPE!r}")
        self.creds = Credentials(
            token=None,
            refresh_token=str(tok["refresh_token"]),
            token_uri=OAUTH_TOKEN_URL,
            client_id=str(client["client_id"]),
            client_secret=str(client["client_secret"]),
            scopes=[REQUIRED_SCOPE],
        )
        self.session = requests.Session()
        if HTTPS_PROXY and GMAIL_API_BASE.startswith("https://gmail.googleapis.com"):
            self.session.proxies = {"https": HTTPS_PROXY, "http": HTTPS_PROXY}

    def get_profile_email(self) -> tuple[int, str]:
        if not self.creds.valid:
            self.creds.refresh(GoogleAuthRequest(session=self.session))
        r = self.session.get(
            f"{GMAIL_API_BASE}/users/me/profile",
            headers={"Authorization": "Bearer " + self.creds.token},
            timeout=15,
        )
        if r.status_code != 200:
            return r.status_code, ""
        try:
            return 200, str(r.json().get("emailAddress") or "").strip().lower()
        except Exception:
            return 502, ""

    def send(self, payload: dict[str, str], action_id: str) -> tuple[int, dict[str, Any]]:
        if not self.creds.valid:
            self.creds.refresh(GoogleAuthRequest(session=self.session))
        body: dict[str, Any] = {"raw": build_raw_mime(payload, action_id)}
        if payload["thread_id"]:
            body["threadId"] = payload["thread_id"]
        r = self.session.post(
            f"{GMAIL_API_BASE}/users/me/messages/send",
            headers={"Authorization": "Bearer " + self.creds.token},
            json=body,
            timeout=30,
        )
        try:
            data = r.json()
        except Exception:
            data = {"error": r.text[:200]}
        return r.status_code, data


def _read_secret(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        v = f.read().strip()
    if len(v) < 16:
        raise RuntimeError(f"Secret file '{path}' empty or too short.")
    return v


def _resolve_bind_ip() -> str:
    override = os.environ.get("CAREEROS_EXECUTOR_BIND_IP", "").strip()
    if override:
        return override
    for _ in range(10):
        try:
            infos = socket.getaddrinfo("gmail-executor", None, socket.AF_INET)
            if infos:
                return infos[0][4][0]
        except socket.gaierror:
            time.sleep(0.5)
    raise RuntimeError("Could not resolve interface IP for 'gmail-executor' (fail closed).")


def _send_json(h: http.server.BaseHTTPRequestHandler, code: int, obj: dict[str, Any]) -> None:
    raw = json.dumps(obj).encode("utf-8")
    h.send_response(code)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    h.wfile.write(raw)


def make_handler(hmac_key: str, sender: GmailSendClient):
    seen_lock = threading.Lock()
    seen_exec_ids: set[str] = set()

    class ExecHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 15

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            sys.stdout.write(f"[gmail-executor] {format % args}\n")
            sys.stdout.flush()

        def do_GET(self) -> None:
            if self.path.split("?", 1)[0] == "/health":
                _send_json(self, 200, {"status": "ok", "service": "gmail-executor"})
                return
            _send_json(self, 404, {"error": "Not found."})

        def do_POST(self) -> None:
            if self.path.split("?", 1)[0] != "/v1/execute/send":
                _send_json(self, 404, {"error": "Not found."})
                return
            try:
                cl = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                _send_json(self, 400, {"error": "Invalid Content-Length."})
                return
            if cl <= 0 or cl > MAX_BODY_BYTES:
                _send_json(self, 413 if cl > MAX_BODY_BYTES else 400, {"error": "Invalid body size."})
                return
            try:
                body = json.loads(self.rfile.read(cl).decode("utf-8"))
            except Exception:
                _send_json(self, 400, {"error": "Invalid JSON."})
                return

            ok, err, order = verify_order(body, hmac_key)
            if not ok or order is None:
                _send_json(self, 403, {"status": "rejected", "error": err})
                return

            expected_mb = str(self.headers.get("X-CareerOS-Expected-Mailbox") or "").strip().lower()
            if expected_mb:
                try:
                    p_code, actual_mb = sender.get_profile_email()
                except Exception:
                    _send_json(self, 403, {"status": "rejected", "error": "mailbox_verification_failed", "alert": "mailbox_mismatch"})
                    return
                if p_code != 200 or not actual_mb or actual_mb != expected_mb:
                    _send_json(
                        self,
                        403,
                        {
                            "status": "rejected",
                            "error": f"mailbox_mismatch: expected={expected_mb}, got={actual_mb or f'HTTP_{p_code}'}",
                            "alert": "mailbox_mismatch",
                        },
                    )
                    return

            exec_id = str(order["execution_id"])
            with seen_lock:
                if exec_id in seen_exec_ids:
                    _send_json(self, 409, {"status": "rejected", "error": "Duplicate execution_id (one-time order)."})
                    return
                seen_exec_ids.add(exec_id)

            try:
                env = canonical_send_envelope(order["payload"])
                code, resp = sender.send(env, str(order["action_id"]))
                if code == 200:
                    _send_json(self, 200, {"status": "sent", "gmail_message_id": str(resp.get("id") or ""), "thread_id": str(resp.get("threadId") or "")})
                else:
                    _send_json(self, 502, {"status": "upstream_error", "http": code, "error": str(resp.get("error") or "")[:200]})
            except Exception as exc:
                _send_json(self, 502, {"status": "upstream_error", "error": type(exc).__name__})

    return ExecHandler


def main() -> int:
    hmac_key = _read_secret(os.environ.get("CAREEROS_EXECUTOR_HMAC_KEY_FILE", "/run/secrets/executor_hmac_key"))
    client_path = os.environ.get("CAREEROS_GOOGLE_CLIENT_FILE", "/run/secrets/google_oauth_client.json")
    token_path = os.environ.get("CAREEROS_GMAIL_SEND_TOKEN_FILE", "/run/secrets/gmail_send_token.json")
    sender = GmailSendClient(client_path, token_path)
    bind_ip = _resolve_bind_ip()
    srv = http.server.ThreadingHTTPServer((bind_ip, EXEC_PORT), make_handler(hmac_key, sender))
    print(f"[gmail-executor] listening on {bind_ip}:{EXEC_PORT}", flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
