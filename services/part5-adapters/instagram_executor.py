"""Instagram Executor Adapter (Layer B: Unified Login via graph.facebook.com).

Modes:
- mock (default): returns synthetic container/publish IDs locally with zero external calls.
- real (OFF by default): requires BOTH env ADAPTER_ENABLED=true AND DB kill switch ON.
  - Uses Authorization: Bearer <token> header (never puts access token in URL query strings).
  - JPEG only in real mode; public HTTPS media_url required (else post_manually_required).
  - Reads /{ig_user_id}/content_publishing_limit before publishing and respects min(broker_cap, api_quota).
  - Two-step publish with status polling: create container -> poll status -> media_publish.
  - Timeout / unknown transport outcome marks state 'uncertain' and NEVER blind-retries.
  - Redacts token strings from every returned dict/error message.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from adapter_common import verify_publish_order

GRAPH_HOST = os.environ.get("INSTAGRAM_GRAPH_HOST", "https://graph.facebook.com").rstrip("/")
API_VERSION = os.environ.get("INSTAGRAM_API_VERSION", "v21.0")
TOKEN_WARN_DAYS = 7


def _redact(text: str, secret: str) -> str:
    s = str(text or "")
    if secret and len(secret) >= 6:
        s = s.replace(secret, "[REDACTED]")
    return s


def _token_expiry_info(tok_obj: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    exp_raw = tok_obj.get("expires_at")
    if not exp_raw:
        return {"expiry_status": "never_or_unspecified", "days_remaining": None, "expired": False, "warning": False}
    try:
        exp_dt = datetime.fromisoformat(str(exp_raw).replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        cur = now or datetime.now(timezone.utc)
        secs = (exp_dt - cur).total_seconds()
        days = round(secs / 86400.0, 1)
        expired = secs <= 0
        warning = (not expired) and (days < TOKEN_WARN_DAYS)
        return {
            "expiry_status": "expired" if expired else ("expiring_soon" if warning else "ok"),
            "expires_at": str(exp_raw),
            "days_remaining": days,
            "expired": expired,
            "warning": warning,
        }
    except Exception:
        return {"expiry_status": "unknown", "days_remaining": None, "expired": False, "warning": True}


def _map_meta_error(status_code: int, raw_body: str, token: str) -> dict[str, Any]:
    err_code = None
    try:
        parsed = json.loads(raw_body or "{}")
        err_code = ((parsed.get("error") or {}).get("code"))
    except Exception:
        err_code = None
    if status_code == 401 or err_code == 190:
        return {"ok": False, "code": 401, "status": "token_expired", "reason": "token_expired"}
    if status_code == 429 or err_code in (4, 17, 32, 613):
        return {"ok": False, "code": 429, "status": "rate_limited", "reason": "meta_rate_limited"}
    if err_code == 9007:
        return {"ok": False, "code": 422, "status": "media_not_ready", "reason": "media_not_ready"}
    if err_code in (10, 200, 2207001, 2207003, 2207026):
        return {"ok": False, "code": 422, "status": f"meta_error_{err_code}", "reason": f"meta_error_{err_code}"}
    if status_code >= 500:
        return {"ok": False, "code": status_code, "status": "uncertain", "reason": _redact(f"meta_http_{status_code}", token)}
    return {"ok": False, "code": status_code, "status": f"meta_http_{status_code}", "reason": _redact(f"meta_http_{status_code}", token)}


def _http_json(
    url: str,
    *,
    method: str = "GET",
    token: str = "",
    form_data: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[str, int, dict[str, Any], str]:
    """Returns (outcome, status_code, json_obj, raw_text).
    outcome in {'ok', 'http_error', 'timeout', 'transport_error'}.
    """
    headers: dict[str, str] = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data_bytes = None
    if form_data is not None:
        data_bytes = urllib.parse.urlencode(form_data).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=data_bytes, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return "ok", int(resp.status), json.loads(raw or "{}"), raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        return "http_error", int(e.code), {}, raw
    except (TimeoutError, socket.timeout):
        return "timeout", 504, {}, ""
    except urllib.error.URLError as e:
        if isinstance(getattr(e, "reason", None), (TimeoutError, socket.timeout)):
            return "timeout", 504, {}, ""
        return "transport_error", 504, {}, _redact(type(e).__name__, token)
    except Exception as exc:
        return "transport_error", 504, {}, _redact(type(exc).__name__, token)


def _is_jpeg_media(media_url: str, content: dict[str, Any]) -> bool:
    mime = str(content.get("media_mime") or "").strip().lower()
    if mime:
        return mime == "image/jpeg"
    path_lower = urllib.parse.urlparse(media_url).path.lower()
    if path_lower.endswith((".png", ".gif", ".webp", ".bmp", ".svg", ".mp4", ".mov")):
        return False
    return True


def check_connection(
    *,
    mode: str = "mock",
    token_file: str = "",
    graph_host: str | None = None,
    api_version: str | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    if mode != "real":
        return {
            "ok": True,
            "mode": "mock",
            "display_mode": "Manual mode (API not connected)",
            "status": "mock_ready",
            "account_type": "MANUAL",
            "username": "",
            "token_expiry": {"expiry_status": "none", "expired": False, "warning": False},
        }
    if not token_file or not os.path.exists(token_file):
        return {"ok": False, "mode": "real", "status": "token_missing", "error": "instagram_oauth_token.json not mounted"}
    try:
        with open(token_file, "r", encoding="utf-8") as tf:
            tok_obj = json.loads(tf.read())
    except Exception:
        return {"ok": False, "mode": "real", "status": "token_unreadable"}

    access_token = str(tok_obj.get("access_token") or "").strip()
    expected_uid = str(tok_obj.get("user_id") or "").strip()
    if not access_token:
        return {"ok": False, "mode": "real", "status": "token_empty"}

    exp_info = _token_expiry_info(tok_obj)
    if exp_info["expired"]:
        return {"ok": False, "mode": "real", "status": "token_expired", "token_expiry": exp_info}

    host = (graph_host or GRAPH_HOST).rstrip("/")
    ver = api_version or str(tok_obj.get("api_version") or API_VERSION)
    outcome, code, data, raw = _http_json(
        f"{host}/{ver}/me/assigned_instagram_accounts?fields=id,username",
        method="GET",
        token=access_token,
        timeout=timeout,
    )
    if outcome == "http_error":
        mapped = _map_meta_error(code, raw, access_token)
        mapped.update({"mode": "real", "token_expiry": exp_info})
        return mapped
    if outcome != "ok":
        return {"ok": False, "mode": "real", "status": "connection_uncertain", "reason": outcome, "token_expiry": exp_info}

    accts = data.get("data") or []
    matched = None
    for a in accts:
        if not expected_uid or str(a.get("id") or "") == expected_uid:
            matched = a
            break
    if not matched:
        return {"ok": False, "mode": "real", "status": "account_not_assigned", "token_expiry": exp_info}
    return {
        "ok": True,
        "mode": "real",
        "status": "connected",
        "user_id": str(matched.get("id") or ""),
        "username": str(matched.get("username") or ""),
        "account_type": "BUSINESS",
        "token_expiry": exp_info,
    }


def check_publishing_quota(
    *,
    access_token: str,
    ig_user_id: str,
    graph_host: str,
    api_version: str,
    timeout: float = 15.0,
) -> dict[str, Any]:
    outcome, code, data, raw = _http_json(
        f"{graph_host}/{api_version}/{ig_user_id}/content_publishing_limit?fields=config,quota_usage",
        method="GET",
        token=access_token,
        timeout=timeout,
    )
    if outcome == "http_error":
        return _map_meta_error(code, raw, access_token)
    if outcome != "ok":
        return {"ok": False, "code": 504, "status": "uncertain", "reason": f"quota_{outcome}"}
    rows = data.get("data") or []
    if not rows:
        return {"ok": False, "code": 502, "status": "quota_unavailable", "reason": "empty_quota_response"}
    row = rows[0]
    usage = int(row.get("quota_usage") or 0)
    total = int((row.get("config") or {}).get("quota_total") or 0)
    remaining = max(0, total - usage)
    return {"ok": True, "quota_usage": usage, "quota_total": total, "remaining": remaining}


def execute_publish(
    *,
    hmac_key: str,
    signature: str,
    order: dict[str, Any],
    env_enabled: bool,
    db_kill_switch_enabled: bool,
    mode: str = "mock",
    token_file: str = "",
    broker_daily_remaining: int | None = None,
    graph_host: str | None = None,
    api_version: str | None = None,
    poll_interval_sec: float = 0.5,
    max_polls: int = 6,
    http_timeout_sec: float = 15.0,
    broker_verify_fn: Callable[[], dict[str, Any]] | None = None,
    media_url_override: str | None = None,
) -> dict[str, Any]:
    """Executes an approved, HMAC-signed publish order under dual kill switch.
    When broker_verify_fn is provided, independently verifies the broker's approval
    record immediately before calling Meta (never relies on local HMAC alone).
    Never retries blindly on timeout or uncertain outcome.
    """
    ver = verify_publish_order(
        hmac_key=hmac_key,
        signature=signature,
        order=order,
        env_enabled=env_enabled,
        db_kill_switch_enabled=db_kill_switch_enabled,
    )
    if not ver["ok"]:
        return ver

    # Verify broker's authoritative approval record before touching Meta
    effective_broker_rem = broker_daily_remaining
    if broker_verify_fn is not None:
        try:
            bv = broker_verify_fn()
        except Exception as exc:
            return {
                "ok": False,
                "code": 503,
                "status": "broker_verify_unreachable",
                "reason": f"broker_verify_error:{type(exc).__name__}",
            }
        if not isinstance(bv, dict) or not bv.get("ok"):
            return {
                "ok": False,
                "code": int((bv or {}).get("code") or 403),
                "status": "broker_approval_denied",
                "reason": str((bv or {}).get("reason") or "broker_approval_denied"),
            }
        if not bv.get("db_kill_switch_enabled", False):
            return {"ok": False, "code": 403, "status": "publish_kill_switch_off", "reason": "db_kill_switch_off"}
        if str(bv.get("decision") or "") != "approved":
            return {"ok": False, "code": 403, "status": "broker_approval_denied", "reason": "approval_not_approved"}
        if str(bv.get("action_hash") or "").lower() != str(order.get("action_hash") or "").lower():
            return {"ok": False, "code": 409, "status": "action_hash_mismatch", "reason": "broker_action_hash_mismatch"}
        bv_rem = bv.get("broker_daily_remaining")
        if bv_rem is not None:
            effective_broker_rem = min(int(effective_broker_rem), int(bv_rem)) if effective_broker_rem is not None else int(bv_rem)
        if effective_broker_rem is not None and effective_broker_rem <= 0:
            return {"ok": False, "code": 429, "status": "quota_exceeded", "reason": "broker_daily_cap_exceeded"}

    content = order.get("content") or {}
    media_url = str(media_url_override or content.get("media_url") or "").strip()
    caption = str(content.get("caption") or "").strip()
    if mode != "real":
        if effective_broker_rem is not None and effective_broker_rem <= 0:
            return {"ok": False, "code": 429, "status": "quota_exceeded", "reason": "broker_daily_cap_exceeded"}
        cid = f"mock-ig-container-{uuid.uuid4().hex[:8]}"
        pid = f"mock-ig-post-{uuid.uuid4().hex[:8]}"
        return {"ok": True, "code": 200, "mode": "mock", "container_id": cid, "external_ref": pid, "status": "published_mock"}

    if not media_url.lower().startswith("https://"):
        return {"ok": False, "code": 422, "status": "post_manually_required", "reason": "post_manually_required_no_public_media_url"}

    if not _is_jpeg_media(media_url, content):
        return {"ok": False, "code": 422, "status": "jpeg_only_in_real_mode", "reason": "jpeg_only_in_real_mode"}

    if not token_file or not os.path.exists(token_file):
        return {"ok": False, "code": 503, "status": "token_missing", "reason": "token_missing"}
    try:
        with open(token_file, "r", encoding="utf-8") as tf:
            tok_obj = json.loads(tf.read())
    except Exception:
        return {"ok": False, "code": 503, "status": "token_unreadable", "reason": "token_unreadable"}

    access_token = str(tok_obj.get("access_token") or "").strip()
    ig_user_id = str(tok_obj.get("user_id") or "").strip()
    if not access_token or not ig_user_id:
        return {"ok": False, "code": 503, "status": "token_incomplete", "reason": "token_incomplete"}

    exp_info = _token_expiry_info(tok_obj)
    if exp_info["expired"]:
        return {"ok": False, "code": 401, "status": "token_expired", "reason": "token_expired", "token_expiry": exp_info}

    host = (graph_host or GRAPH_HOST).rstrip("/")
    api_ver = api_version or str(tok_obj.get("api_version") or API_VERSION)

    # Step 0: Check Meta content_publishing_limit and respect min(broker_cap, API quota)
    q = check_publishing_quota(
        access_token=access_token,
        ig_user_id=ig_user_id,
        graph_host=host,
        api_version=api_ver,
        timeout=http_timeout_sec,
    )
    if not q["ok"]:
        return q
    api_rem = int(q["remaining"])
    eff_rem = min(int(effective_broker_rem), api_rem) if effective_broker_rem is not None else api_rem
    if eff_rem <= 0:
        return {
            "ok": False,
            "code": 429,
            "status": "quota_exceeded",
            "reason": "quota_exceeded",
            "api_remaining": api_rem,
            "broker_remaining": effective_broker_rem,
        }

    # Step 1: Create media container (single attempt; no blind retry)
    o1, c1, d1, r1 = _http_json(
        f"{host}/{api_ver}/{ig_user_id}/media",
        method="POST",
        token=access_token,
        form_data={"image_url": media_url, "caption": caption},
        timeout=http_timeout_sec,
    )
    if o1 == "http_error":
        return _map_meta_error(c1, r1, access_token)
    if o1 != "ok":
        return {"ok": False, "code": 504, "status": "uncertain", "reason": f"container_create_{o1}"}
    creation_id = str(d1.get("id") or "")
    if not creation_id:
        return {"ok": False, "code": 502, "status": "container_error", "reason": "container_creation_no_id"}

    # Step 2: Poll container status until FINISHED (bounded polls)
    ready = False
    for _ in range(max(1, max_polls)):
        op, cp, dp, rp = _http_json(
            f"{host}/{api_ver}/{creation_id}?fields=status_code,status",
            method="GET",
            token=access_token,
            timeout=http_timeout_sec,
        )
        if op == "http_error":
            mapped = _map_meta_error(cp, rp, access_token)
            mapped["container_id"] = creation_id
            return mapped
        if op != "ok":
            return {"ok": False, "code": 504, "status": "uncertain", "container_id": creation_id, "reason": f"poll_{op}"}
        sc = str(dp.get("status_code") or "").upper()
        if sc == "FINISHED":
            ready = True
            break
        if sc in ("ERROR", "EXPIRED"):
            return {"ok": False, "code": 422, "status": "container_error", "container_id": creation_id, "reason": f"container_status_{sc.lower()}"}
        if poll_interval_sec > 0:
            time.sleep(poll_interval_sec)

    if not ready:
        return {"ok": False, "code": 504, "status": "uncertain", "container_id": creation_id, "reason": "container_poll_timeout"}

    # Step 3: Publish container (single attempt; timeout/5xx -> uncertain, NEVER blind retry)
    o2, c2, d2, r2 = _http_json(
        f"{host}/{api_ver}/{ig_user_id}/media_publish",
        method="POST",
        token=access_token,
        form_data={"creation_id": creation_id},
        timeout=http_timeout_sec,
    )
    if o2 == "http_error":
        mapped = _map_meta_error(c2, r2, access_token)
        mapped["container_id"] = creation_id
        return mapped
    if o2 != "ok":
        return {"ok": False, "code": 504, "status": "uncertain", "container_id": creation_id, "reason": f"publish_{o2}"}
    media_id = str(d2.get("id") or "")
    if not media_id:
        return {"ok": False, "code": 504, "status": "uncertain", "container_id": creation_id, "reason": "publish_no_media_id"}

    return {
        "ok": True,
        "code": 200,
        "mode": "real",
        "container_id": creation_id,
        "external_ref": media_id,
        "status": "published",
        "quota_remaining": max(0, api_rem - 1),
        "token_expiry": exp_info,
    }


def classify_publish_outcome(res: dict[str, Any]) -> str:
    """Map executor result dict strictly to 'published' | 'failed_definitive' | 'uncertain'."""
    if res.get("ok"):
        return "published"
    st = str(res.get("status") or "").lower()
    if st == "uncertain":
        return "uncertain"
    return "failed_definitive"


class InstagramAdapterClient:
    """Internal-only HTTP client for the broker ig_adapter listener (:8004).
    Explicitly bypasses HTTPS_PROXY so internal broker calls never traverse Squid.
    """

    def __init__(self, broker_url: str, broker_token: str, timeout: float = 15.0) -> None:
        self.base_url = broker_url.rstrip("/")
        self.token = broker_token
        self.timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _req(self, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {self.token}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return int(resp.status), json.loads(raw or "{}")
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                return int(e.code), json.loads(raw or "{}")
            except Exception:
                return int(e.code), {"ok": False, "reason": f"http_{e.code}"}

    def fetch_pending_order(self) -> dict[str, Any]:
        code, data = self._req("GET", "/v1/ig-adapter/orders/pending")
        if code != 200:
            return {"order": None, "reason": f"broker_http_{code}"}
        return data

    def verify_order_approval(self, execution_id: str, action_id: str, approval_id: str) -> dict[str, Any]:
        q = urllib.parse.urlencode({"action_id": action_id, "approval_id": approval_id})
        _, data = self._req("GET", f"/v1/ig-adapter/orders/{execution_id}/verify?{q}")
        return data

    def fetch_staged_media(self, execution_id: str) -> bytes | None:
        req = urllib.request.Request(
            f"{self.base_url}/v1/ig-adapter/orders/{execution_id}/media",
            method="GET",
            headers={"Authorization": f"Bearer {self.token}"},
        )
        try:
            with self._opener.open(req, timeout=30.0) as resp:
                if int(resp.status) == 200:
                    return resp.read()
        except Exception:
            return None
        return None

    def post_result(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return self._req("POST", "/v1/ig-adapter/orders/result", body=payload)

    def post_status(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return self._req("POST", "/v1/ig-adapter/status", body=payload)


def _gh_read_token(path: str) -> str:
    if not path or not os.path.isfile(path):
        return ""
    try:
        with open(path, "r", encoding="utf-8") as f:
            t = f.read().strip()
        return t if len(t) >= 20 else ""
    except OSError:
        return ""


def _gh_request(method: str, url: str, token: str, payload: dict[str, Any] | None = None, timeout: float = 30.0) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "CareerOS-Instagram-Adapter",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return int(resp.status), json.loads(raw or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return int(e.code), json.loads(raw or "{}")
        except Exception:
            return int(e.code), {}
    except Exception:
        return 0, {}


def _gh_upload_temp_jpeg(
    raw_bytes: bytes,
    sha256_hex: str,
    *,
    repo: str,
    branch: str,
    base_url: str,
    token: str,
) -> tuple[str, str, str]:
    """Upload JPEG to ig-media/<sha256>.jpg on GitHub Pages repo. Returns (public_url, commit_sha, err)."""
    import base64

    if not token or not repo or not base_url:
        return "", "", "github_pages_not_configured"
    rel_path = f"ig-media/{sha256_hex}.jpg"
    api_url = f"https://api.github.com/repos/{repo}/contents/{rel_path}"
    # If already present, capture existing sha so PUT updates cleanly
    gst, gdata = _gh_request("GET", f"{api_url}?ref={branch}", token)
    existing_sha = str(gdata.get("sha") or "") if gst == 200 else ""
    body: dict[str, Any] = {
        "message": f"temp ig media {sha256_hex[:12]}",
        "content": base64.b64encode(raw_bytes).decode("ascii"),
        "branch": branch,
    }
    if existing_sha:
        body["sha"] = existing_sha
    pst, pdata = _gh_request("PUT", api_url, token, payload=body)
    if pst not in (200, 201):
        return "", "", f"github_upload_http_{pst}"
    content_sha = str((pdata.get("content") or {}).get("sha") or existing_sha)
    public_url = f"{base_url.rstrip('/')}/{rel_path}"
    # Wait up to ~90s for GitHub Pages to serve HTTP 200
    for _ in range(18):
        try:
            req = urllib.request.Request(public_url, method="GET", headers={"User-Agent": "CareerOS-Instagram-Adapter"})
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                if int(resp.status) == 200:
                    return public_url, content_sha, ""
        except Exception:
            pass
        time.sleep(5.0)
    return public_url, content_sha, "github_pages_deploy_timeout"


def _gh_delete_temp_jpeg(sha256_hex: str, content_sha: str, *, repo: str, branch: str, token: str) -> None:
    if not (token and repo and content_sha):
        return
    api_url = f"https://api.github.com/repos/{repo}/contents/ig-media/{sha256_hex}.jpg"
    _gh_request(
        "DELETE",
        api_url,
        token,
        payload={"message": f"cleanup ig media {sha256_hex[:12]}", "sha": content_sha, "branch": branch},
    )


def run_poll_cycle(
    broker_client: InstagramAdapterClient,
    *,
    hmac_key: str,
    env_enabled: bool,
    token_file: str = "",
    graph_host: str | None = None,
    api_version: str | None = None,
    poll_interval_sec: float = 0.5,
    max_polls: int = 6,
    http_timeout_sec: float = 15.0,
) -> dict[str, Any]:
    """Pull at most one due approved order, verify approval record with broker, publish, report result.
    For approved staged local JPEGs, temporarily hosts via GitHub Pages and deletes immediately after publish.
    Never retries 'uncertain' outcomes. Never logs tokens or HMAC keys.
    """
    if not env_enabled:
        return {"status": "disabled_env", "processed": False}
    pending = broker_client.fetch_pending_order()
    if pending.get("check_requested"):
        chk_mode = str(pending.get("connection_mode") or pending.get("mode") or "mock")
        cr = check_connection(
            mode=chk_mode,
            token_file=token_file,
            graph_host=graph_host,
            api_version=api_version,
            timeout=http_timeout_sec,
        )
        uid_s = str(cr.get("user_id") or "")
        last4 = f" (acct ...{uid_s[-4:]})" if uid_s else ""
        exp_info = cr.get("token_expiry") or {}
        exp_note = f" | token expires in {exp_info.get('days_remaining')}d" if exp_info.get("warning") else ""
        broker_client.post_status({
            "mode": chk_mode,
            "status": str(cr.get("status") or ("connected" if cr.get("ok") else "check_failed")),
            "error_redacted": (f"Verified live{last4}{exp_note}" if cr.get("ok") else str(cr.get("reason") or cr.get("status") or "check_failed")),
        })
    order = pending.get("order")
    if not order:
        return {"status": "idle", "processed": False, "reason": str(pending.get("reason") or "no_due_orders")}

    exec_id = str(order.get("execution_id") or "")
    action_id = str(order.get("action_id") or "")
    approval_id = str(order.get("approval_id") or "")
    sig = str(pending.get("signature") or "")
    mode = str(pending.get("mode") or order.get("mode") or "mock")
    db_ks = bool(pending.get("db_kill_switch_enabled", False))
    broker_rem = pending.get("broker_daily_remaining")

    # Temporary GitHub Pages hosting ONLY for approved staged JPEGs (auto-deleted in finally!)
    gh_url = ""
    gh_content_sha = ""
    gh_sha_hex = ""
    gh_repo = os.environ.get("GITHUB_PAGES_REPO", "").strip()
    gh_branch = os.environ.get("GITHUB_PAGES_BRANCH", "main").strip()
    gh_base = os.environ.get("GITHUB_PAGES_BASE_URL", "").strip()
    gh_token = _gh_read_token(os.environ.get("GITHUB_PAGES_TOKEN_FILE", "").strip())

    res: dict[str, Any]
    try:
        if mode == "real" and pending.get("staged_media") and not str((order.get("content") or {}).get("media_url") or "").strip():
            # Verify HMAC + approval record BEFORE touching GitHub
            pre_ver = verify_publish_order(hmac_key=hmac_key, signature=sig, order=order, env_enabled=env_enabled, db_kill_switch_enabled=db_ks)
            if not pre_ver["ok"]:
                res = pre_ver
            else:
                bv = broker_client.verify_order_approval(exec_id, action_id, approval_id)
                if not isinstance(bv, dict) or not bv.get("ok"):
                    res = {"ok": False, "code": 403, "status": "broker_approval_denied", "reason": "broker_approval_denied"}
                else:
                    gh_sha_hex = str(pending.get("staged_sha256") or "").strip().lower()
                    raw_jpg = broker_client.fetch_staged_media(exec_id)
                    if not raw_jpg or hashlib.sha256(raw_jpg).hexdigest() != gh_sha_hex:
                        res = {"ok": False, "code": 422, "status": "staged_media_missing_or_mismatch", "reason": "staged_media_missing_or_mismatch"}
                    elif not gh_token:
                        res = {"ok": False, "code": 503, "status": "github_pages_token_missing", "reason": "github_pages_token_missing"}
                    else:
                        gh_url, gh_content_sha, gh_err = _gh_upload_temp_jpeg(
                            raw_jpg,
                            gh_sha_hex,
                            repo=gh_repo,
                            branch=gh_branch,
                            base_url=gh_base,
                            token=gh_token,
                        )
                        if gh_err:
                            res = {"ok": False, "code": 502, "status": gh_err, "reason": gh_err}
                        else:
                            res = execute_publish(
                                hmac_key=hmac_key,
                                signature=sig,
                                order=order,
                                env_enabled=env_enabled,
                                db_kill_switch_enabled=db_ks,
                                mode=mode,
                                token_file=token_file,
                                broker_daily_remaining=int(broker_rem) if broker_rem is not None else None,
                                graph_host=graph_host,
                                api_version=api_version,
                                poll_interval_sec=poll_interval_sec,
                                max_polls=max_polls,
                                http_timeout_sec=http_timeout_sec,
                                broker_verify_fn=lambda: bv,
                                media_url_override=gh_url,
                            )
        else:
            res = execute_publish(
                hmac_key=hmac_key,
                signature=sig,
                order=order,
                env_enabled=env_enabled,
                db_kill_switch_enabled=db_ks,
                mode=mode,
                token_file=token_file,
                broker_daily_remaining=int(broker_rem) if broker_rem is not None else None,
                graph_host=graph_host,
                api_version=api_version,
                poll_interval_sec=poll_interval_sec,
                max_polls=max_polls,
                http_timeout_sec=http_timeout_sec,
                broker_verify_fn=lambda: broker_client.verify_order_approval(exec_id, action_id, approval_id),
            )
    finally:
        # Always remove temporary image from public GitHub Pages repo after Meta responds
        if gh_content_sha and gh_sha_hex and gh_token:
            _gh_delete_temp_jpeg(gh_sha_hex, gh_content_sha, repo=gh_repo, branch=gh_branch, token=gh_token)

    outcome = classify_publish_outcome(res)
    report = {
        "execution_id": exec_id,
        "action_id": action_id,
        "approval_id": approval_id,
        "outcome": outcome,
        "container_id": str(res.get("container_id") or ""),
        "external_ref": str(res.get("external_ref") or ""),
        "error_redacted": "" if res.get("ok") else str(res.get("reason") or res.get("status") or "publish_failed"),
        "quota_remaining": res.get("quota_remaining"),
        "token_expiry": res.get("token_expiry") if isinstance(res.get("token_expiry"), dict) else None,
    }
    broker_client.post_result(report)
    return {"status": outcome, "processed": True, "execution_id": exec_id, "action_id": action_id, "result": report}
