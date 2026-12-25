"""Isolated Read-Only Gmail Connector (Part 2.1, 2.2, 2.6 pull reconciliation).

- NO listening port (pure pull client).
- Reads gmail_readonly_token.json + google_oauth_client.json (read-only mounts).
- Access tokens live strictly in memory (never written to disk or logged).
- Plain HTTPS REST via Squid forward proxy (NO discovery doc fetch, NO www.googleapis.com).
- Production URLs are strictly pinned to Google hosts unless overridden by the
  test-only mock compose overlay.
- Sends raw sanitized body text IN-MEMORY to worker:8090 ONLY; persists metadata
  + validated extraction to broker-gmail:8003 (no raw body ever sent to broker DB).
"""

from __future__ import annotations

import argparse
import email.utils
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import requests
from google.auth.exceptions import RefreshError
from google.auth.transport.requests import Request as GoogleAuthRequest
from google.oauth2.credentials import Credentials

from sanitizer import parse_gmail_message, sanitize_header_text

# Production defaults pinned strictly to the two Squid-allowed Google hosts
GMAIL_API_BASE = os.environ.get("CAREEROS_GMAIL_API_BASE", "https://gmail.googleapis.com/gmail/v1").rstrip("/")
OAUTH_TOKEN_URL = os.environ.get("CAREEROS_OAUTH_TOKEN_URL", "https://oauth2.googleapis.com/token")
BROKER_GMAIL_URL = os.environ.get("CAREEROS_BROKER_GMAIL_URL", "http://broker-gmail:8003").rstrip("/")
WORKER_EMAIL_URL = os.environ.get("CAREEROS_WORKER_EMAIL_URL", "http://worker:8090/v1/analyze/email")
HTTPS_PROXY = os.environ.get("HTTPS_PROXY", os.environ.get("https_proxy", "")).strip()

BACKFILL_DAYS = int(os.environ.get("GMAIL_BACKFILL_DAYS", "30"))
FIRST_SYNC_DAYS = int(os.environ.get("GMAIL_FIRST_SYNC_DAYS", "30"))
FIRST_SYNC_MAX_MESSAGES = int(os.environ.get("GMAIL_FIRST_SYNC_MAX_MESSAGES", "100"))
MAX_MESSAGES_PER_RUN = int(os.environ.get("GMAIL_MAX_MESSAGES_PER_RUN", "30"))
SYNC_INTERVAL_SEC = int(os.environ.get("GMAIL_SYNC_INTERVAL_SEC", "3600"))
MAX_BACKOFF_SEC = int(os.environ.get("GMAIL_MAX_BACKOFF_SEC", "300"))
REQUIRED_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
METADATA_HEADERS = (
    "From",
    "To",
    "Cc",
    "Subject",
    "Date",
    "Message-ID",
    "In-Reply-To",
    "References",
    "List-Unsubscribe",
)

_KNOWN_BULK_SENDERS = (
    "noreply@",
    "no-reply@",
    "newsletter@",
    "updates@",
    "notifications@",
    "digest@",
    "marketing@",
)
JOB_ALERT_SENDERS = frozenset({
    "jobalerts-noreply@linkedin.com",
    "jobs-noreply@linkedin.com",
    "jobs-listings@linkedin.com",
})
_IMPORTANT_HINTS = ("interview", "offer", "assessment", "technical screen", "recruiter", "shortlist", "schedule")
_SECURITY_ALERT_HINTS = (
    "security alert",
    "critical security alert",
    "new sign-in",
    "new sign in",
    "suspicious sign-in",
    "unusual activity",
    "password changed",
    "2-step verification",
    "verification code",
    "login alert",
    "app password",
    "account recovery",
    "passkey",
)
_SECURITY_ALERT_SENDERS = (
    "accounts.google.com",
    "account-security-noreply@",
    "security-noreply@",
)


def _is_security_alert(sender: str, subj: str) -> bool:
    s = (sender or "").lower()
    sub = (subj or "").lower()
    if any(k in sub for k in _SECURITY_ALERT_HINTS):
        return True
    if any(p in s for p in _SECURITY_ALERT_SENDERS) and ("security" in sub or "sign-in" in sub or "sign in" in sub or "alert" in sub or "verify" in sub):
        return True
    return False


def _is_job_alert_subject(subj: str) -> bool:
    sub = (subj or "").lower()
    return any(
        k in sub
        for k in (
            "job alert",
            "jobs matching",
            "new job",
            "job match",
            "recommended job",
            "jobs you may be interested",
            "internship",
            "hiring",
            "fellowship",
            "research assistant",
            "opportunity |",
            "founding engineer",
            "may be a fit for",
        )
    )


def is_job_alert_sender(sender_addr: str) -> bool:
    """Allowlisted job-alert senders whose bodies must ALWAYS be fetched transiently for parsing."""
    snd = (sender_addr or "").strip().lower()
    if snd in JOB_ALERT_SENDERS:
        return True
    if ("jobalerts" in snd or "job-alerts" in snd) and "@" in snd:
        return True
    return False


def _read_secret(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        v = f.read().strip()
    if len(v) < 16:
        raise RuntimeError(f"Secret file '{path}' empty or too short.")
    return v


def _redact(text: str, secrets_list: list[str]) -> str:
    out = str(text)
    for s in secrets_list:
        if s and len(s) >= 8:
            out = out.replace(s, "[REDACTED]")
    out = re.sub(r"ya29\.[0-9A-Za-z\-_]{12,}", "[REDACTED_ACCESS_TOK]", out)
    out = re.sub(r"1//[0-9A-Za-z\-_]{12,}", "[REDACTED_REFRESH_TOK]", out)
    return out


def _ms_to_iso(ms_str: str) -> str:
    try:
        ms = int(ms_str)
        return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except Exception:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def pre_classify_headers(parsed_meta: dict[str, Any]) -> dict[str, Any] | None:
    """Headers-first pre-classifier (Part 2.8): skips downloading full body for obvious bulk mail.
    NEVER skips body fetch for allowlisted job-alert senders so alerts can be parsed transiently.
    """
    sender = parsed_meta["sender_addr"].lower()
    subj = parsed_meta["subject_sanitized"].lower()
    if _is_security_alert(sender, subj):
        return {
            "classification": "other",
            "priority_score": 0.55,
            "is_important": True,
            "confidence": 0.95,
            "summary": sanitize_header_text(parsed_meta["subject_sanitized"], max_len=300),
            "action_required": False,
            "uncertainty": "security_alert",
            "extracted_entities": {"company": None, "role_title": None, "deadline": None, "contact_email": None},
            "source_ref": parsed_meta["message_id"],
            "extraction_status": "headers_only",
        }
    if is_job_alert_sender(sender):
        return None
    if any(k in subj for k in _IMPORTANT_HINTS):
        return None
    if parsed_meta["list_unsubscribe"] or any(sender.startswith(p) for p in _KNOWN_BULK_SENDERS):
        cls = "job_alert" if _is_job_alert_subject(subj) else "newsletter"
        return {
            "classification": cls,
            "priority_score": 0.15 if cls == "newsletter" else 0.45,
            "is_important": False,
            "confidence": 0.85,
            "summary": sanitize_header_text(parsed_meta["subject_sanitized"], max_len=300),
            "action_required": False,
            "uncertainty": "headers_only_bulk_sender",
            "extracted_entities": {"company": None, "role_title": None, "deadline": None, "contact_email": None},
            "source_ref": parsed_meta["message_id"],
            "extraction_status": "headers_only",
        }
    return None


def pre_classify(parsed: dict[str, Any]) -> dict[str, Any] | None:
    """Rule-based pre-classifier to skip expensive LLM calls on obvious bulk mail."""
    sender = parsed["sender_addr"].lower()
    subj = parsed["subject_sanitized"].lower()
    if _is_security_alert(sender, subj):
        return {
            "classification": "other",
            "priority_score": 0.55,
            "is_important": True,
            "confidence": 0.95,
            "summary": sanitize_header_text(parsed["subject_sanitized"] or parsed["snippet_sanitized"], max_len=300),
            "action_required": False,
            "uncertainty": "security_alert",
            "extracted_entities": {"company": None, "role_title": None, "deadline": None, "contact_email": None},
            "source_ref": parsed["message_id"],
            "extraction_status": "pre_classified",
        }
    text_low = parsed["_transient_text"][:1000].lower()
    if any(k in subj or k in text_low for k in _IMPORTANT_HINTS):
        return None
    if parsed["list_unsubscribe"] or any(sender.startswith(p) for p in _KNOWN_BULK_SENDERS):
        cls = "job_alert" if _is_job_alert_subject(subj) else "newsletter"
        return {
            "classification": cls,
            "priority_score": 0.15 if cls == "newsletter" else 0.45,
            "is_important": False,
            "confidence": 0.85,
            "summary": sanitize_header_text(parsed["subject_sanitized"] or parsed["snippet_sanitized"], max_len=300),
            "action_required": False,
            "uncertainty": "rule_pre_classified_bulk_sender",
            "extracted_entities": {"company": None, "role_title": None, "deadline": None, "contact_email": None},
            "source_ref": parsed["message_id"],
            "extraction_status": "pre_classified",
        }
    return None


class GmailReadClient:
    def __init__(self, client_json_path: str, token_json_path: str) -> None:
        client_raw = json.load(open(client_json_path, encoding="utf-8"))
        client = client_raw.get("installed") or client_raw
        tok = json.load(open(token_json_path, encoding="utf-8"))
        if tok.get("scope") != REQUIRED_SCOPE:
            raise RuntimeError(f"Refusing token with scope={tok.get('scope')!r}; expected {REQUIRED_SCOPE!r}")
        self.refresh_token = str(tok["refresh_token"])
        self.client_secret = str(client["client_secret"])
        self.creds = Credentials(
            token=None,
            refresh_token=self.refresh_token,
            token_uri=OAUTH_TOKEN_URL,
            client_id=str(client["client_id"]),
            client_secret=self.client_secret,
            scopes=[REQUIRED_SCOPE],
        )
        self.session = requests.Session()
        if HTTPS_PROXY and GMAIL_API_BASE.startswith("https://gmail.googleapis.com"):
            self.session.proxies = {"https": HTTPS_PROXY, "http": HTTPS_PROXY}
        self._last_access_token = ""

    def secrets(self) -> list[str]:
        return [self.refresh_token, self.client_secret, self._last_access_token]

    def _ensure_token(self) -> str:
        if not self.creds.valid:
            self.creds.refresh(GoogleAuthRequest(session=self.session))
            self._last_access_token = self.creds.token or ""
        return self.creds.token

    def get(self, path: str, params: dict[str, Any] | None = None) -> requests.Response:
        tok = self._ensure_token()
        url = f"{GMAIL_API_BASE}{path}"
        return self.session.get(url, headers={"Authorization": "Bearer " + tok}, params=params, timeout=30)

    def post(self, path: str, body: dict[str, Any]) -> requests.Response:
        tok = self._ensure_token()
        url = f"{GMAIL_API_BASE}{path}"
        return self.session.post(url, headers={"Authorization": "Bearer " + tok}, json=body, timeout=30)


class BrokerConnectorClient:
    def __init__(self, broker_token: str) -> None:
        self.token = broker_token
        self.session = requests.Session()
        self.session.trust_env = False  # Never route internal broker calls through Squid

    def _hdr(self) -> dict[str, str]:
        return {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"}

    def get_sync_state(self) -> dict[str, Any]:
        r = self.session.get(f"{BROKER_GMAIL_URL}/v1/connector/sync-state", headers=self._hdr(), timeout=15)
        r.raise_for_status()
        return r.json()

    def update_sync_state(self, body: dict[str, Any]) -> None:
        r = self.session.post(f"{BROKER_GMAIL_URL}/v1/connector/sync-state", headers=self._hdr(), json=body, timeout=15)
        r.raise_for_status()

    def ingest_email(self, record: dict[str, Any]) -> dict[str, Any]:
        r = self.session.post(f"{BROKER_GMAIL_URL}/v1/connector/emails/ingest", headers=self._hdr(), json=record, timeout=15)
        r.raise_for_status()
        return r.json()

    def get_missing_body_ids(self, *, force_all: bool = False) -> list[str]:
        params = {"all": "1"} if force_all else None
        r = self.session.get(f"{BROKER_GMAIL_URL}/v1/connector/emails/missing-body", headers=self._hdr(), params=params, timeout=15)
        r.raise_for_status()
        return list(r.json().get("message_ids") or [])

    def post_email_body_update(self, message_id: str, body_text: str, attachment_meta: list[dict[str, Any]], has_attachments: bool) -> dict[str, Any]:
        r = self.session.post(
            f"{BROKER_GMAIL_URL}/v1/connector/emails/body-update",
            headers=self._hdr(),
            json={
                "message_id": message_id,
                "body_text": body_text[:24000],
                "attachment_meta": attachment_meta,
                "has_attachments": bool(has_attachments),
            },
            timeout=15,
        )
        r.raise_for_status()
        return r.json()

    def get_job_alert_candidates(self, days: int = 30) -> list[dict[str, Any]]:
        r = self.session.get(
            f"{BROKER_GMAIL_URL}/v1/connector/job-alerts/candidates",
            headers=self._hdr(),
            params={"days": max(1, min(90, int(days)))},
            timeout=15,
        )
        r.raise_for_status()
        return list(r.json().get("messages") or [])

    def post_linkedin_alert(self, payload: dict[str, Any]) -> dict[str, Any]:
        r = self.session.post(
            f"{BROKER_GMAIL_URL}/v1/connector/linkedin-alerts",
            headers=self._hdr(),
            json=payload,
            timeout=15,
        )
        r.raise_for_status()
        return r.json()

    def post_alert(self, alert_type: str, severity: str, detail: str) -> None:
        try:
            self.session.post(
                f"{BROKER_GMAIL_URL}/v1/connector/alerts",
                headers=self._hdr(),
                json={"alert_type": alert_type, "severity": severity, "detail_redacted": detail[:500]},
                timeout=10,
            )
        except Exception:
            pass

    def get_pending_reconciliations(self) -> list[dict[str, Any]]:
        r = self.session.get(f"{BROKER_GMAIL_URL}/v1/connector/reconcile/pending", headers=self._hdr(), timeout=15)
        if r.status_code != 200:
            return []
        return list(r.json().get("tasks") or [])

    def post_reconcile_result(self, payload: dict[str, Any]) -> None:
        r = self.session.post(f"{BROKER_GMAIL_URL}/v1/connector/reconcile/result", headers=self._hdr(), json=payload, timeout=15)
        r.raise_for_status()


def _analyze_with_worker(parsed: dict[str, Any], worker_session: requests.Session) -> tuple[dict[str, Any] | None, str, int]:
    t0 = time.monotonic()
    req_body = {
        "source_type": "email",
        "source_id": parsed["message_id"],
        "subject": parsed["subject_sanitized"],
        "sender": parsed["sender_addr"],
        "text": parsed["_transient_text"],
    }
    try:
        r = worker_session.post(WORKER_EMAIL_URL, json=req_body, timeout=180)
        ms = int((time.monotonic() - t0) * 1000)
        if r.status_code == 200:
            res = r.json().get("result")
            if isinstance(res, dict):
                return res, "validated", ms
        return None, "rejected", ms
    except Exception:
        ms = int((time.monotonic() - t0) * 1000)
        return None, "worker_error", ms


def run_sync_once(
    gmail: GmailReadClient,
    broker: BrokerConnectorClient,
    *,
    skip_worker: bool = False,
    allow_auto_bind: bool | None = None,
) -> dict[str, Any]:
    if allow_auto_bind is None:
        allow_auto_bind = os.environ.get("CAREEROS_AUTO_BIND_MAILBOX", "false").strip().lower() == "true"
    state = broker.get_sync_state()
    stored_mailbox = str(state.get("mailbox_email") or "").strip().lower()
    last_history_id = state.get("last_history_id") or ""
    consecutive_failures = int(state.get("consecutive_failures") or 0)
    backoff_until = state.get("quota_backoff_until") or ""

    if backoff_until:
        try:
            bt = datetime.fromisoformat(backoff_until.replace("Z", "+00:00"))
            if datetime.now(timezone.utc) < bt:
                return {"status": "backed_off", "quota_backoff_until": backoff_until}
        except Exception:
            pass

    secrets_list = gmail.secrets() + [broker.token]
    worker_session = requests.Session()
    worker_session.trust_env = False  # Never send internal worker calls to Squid

    try:
        # Mailbox identity guard: verify authenticated account on EVERY sync cycle
        pr_id = gmail.get("/users/me/profile")
        if pr_id.status_code == 429:
            return _handle_429(broker, pr_id, consecutive_failures)
        if pr_id.status_code == 403:
            broker.post_alert("token_scope_error", "critical", "Gmail profile returned 403 (API disabled or insufficient scope).")
            return {"status": "scope_error", "http": 403}
        if pr_id.status_code != 200:
            return _handle_failure(broker, consecutive_failures, f"profile HTTP {pr_id.status_code}")
        pr_json = pr_id.json() if hasattr(pr_id, "json") else {}
        auth_email = str(pr_json.get("emailAddress") or "").strip().lower()
        profile_history_id = str(pr_json.get("historyId") or "")
        if not auth_email:
            return _handle_failure(broker, consecutive_failures, "profile missing emailAddress")

        if not stored_mailbox:
            if not allow_auto_bind:
                broker.post_alert(
                    "mailbox_mismatch",
                    "critical",
                    f"mailbox_email is unset in email_sync_state (token={auth_email}); run scripts/reset-mailbox.ps1 to bind explicitly.",
                )
                return {"status": "mailbox_unbound", "authenticated_email": auth_email}
            broker.update_sync_state({"mailbox_email": auth_email})
            stored_mailbox = auth_email
        elif auth_email != stored_mailbox:
            broker.post_alert(
                "mailbox_mismatch",
                "critical",
                f"Refusing to sync: authenticated mailbox ({auth_email}) != bound mailbox ({stored_mailbox}). Explicit operator cursor reset required.",
            )
            return {"status": "mailbox_mismatch", "expected": stored_mailbox, "got": auth_email}

        msg_ids: list[str] = []
        new_history_id = last_history_id

        if last_history_id:
            hr = gmail.get("/users/me/history", params={"startHistoryId": last_history_id, "historyTypes": "messageAdded"})
            if hr.status_code == 404:
                # Expired historyId -> bounded 14-day backfill window
                broker.post_alert("history_expired", "warning", f"historyId={last_history_id} expired (404); triggering {BACKFILL_DAYS}d bounded backfill.")
                last_history_id = ""
            elif hr.status_code == 429:
                return _handle_429(broker, hr, consecutive_failures)
            elif hr.status_code == 403:
                broker.post_alert("token_scope_error", "critical", "Gmail history returned 403 insufficient scope.")
                return {"status": "scope_error", "http": 403}
            elif hr.status_code != 200:
                return _handle_failure(broker, consecutive_failures, f"history HTTP {hr.status_code}")
            else:
                hj = hr.json()
                new_history_id = str(hj.get("historyId") or last_history_id)
                seen: set[str] = set()
                for rec in hj.get("history") or []:
                    for ma in rec.get("messagesAdded") or []:
                        mid = (ma.get("message") or {}).get("id")
                        if mid and mid not in seen:
                            seen.add(mid)
                            msg_ids.append(str(mid))

        is_first_sync = not bool(last_history_id)
        if is_first_sync:
            cap_days = max(1, FIRST_SYNC_DAYS)
            run_cap = max(1, FIRST_SYNC_MAX_MESSAGES)
            cutoff_date = (datetime.now(timezone.utc) - timedelta(days=cap_days)).strftime("%Y/%m/%d")
            lr = gmail.get(
                "/users/me/messages",
                params={"q": f"after:{cutoff_date}", "maxResults": run_cap},
            )
            if lr.status_code == 429:
                return _handle_429(broker, lr, consecutive_failures)
            if lr.status_code == 403:
                broker.post_alert("token_scope_error", "critical", "Gmail messages.list returned 403 insufficient scope.")
                return {"status": "scope_error", "http": 403}
            if lr.status_code != 200:
                return _handle_failure(broker, consecutive_failures, f"list HTTP {lr.status_code}")
            lj = lr.json()
            msg_ids = [str(m["id"]) for m in (lj.get("messages") or []) if m.get("id")]
            if profile_history_id:
                new_history_id = profile_history_id
        else:
            run_cap = max(1, MAX_MESSAGES_PER_RUN)

        # Enforce hard per-run cap (newest first): first-sync uses FIRST_SYNC_MAX_MESSAGES, incremental uses MAX_MESSAGES_PER_RUN
        msg_ids = msg_ids[:run_cap]
        ingested = 0
        deduped = 0
        pre_cls_count = 0
        headers_only_count = 0
        llm_count = 0
        alerts_processed = 0
        alerts_jobs_created = 0
        alerts_unparsed = 0
        latencies_ms: list[int] = []

        for mid in msg_ids:
            t_start = time.monotonic()
            # Headers-first processing (Part 2.8): fetch metadata only before deciding whether to fetch body
            meta_r = gmail.get(
                f"/users/me/messages/{mid}",
                params=[("format", "metadata")] + [("metadataHeaders", h) for h in METADATA_HEADERS],
            )
            if meta_r.status_code == 429:
                return _handle_429(broker, meta_r, consecutive_failures)
            if meta_r.status_code == 404:
                continue
            if meta_r.status_code == 200:
                parsed_meta = parse_gmail_message(meta_r.json())
                ext_hdr = pre_classify_headers(parsed_meta)
            else:
                parsed_meta = None
                ext_hdr = None

            alert_transient_text = ""
            is_alert = False
            # Also grab full sanitized body + real attachment metadata for local SQLite viewing
            full_body_for_local = ""
            if ext_hdr is not None and parsed_meta is not None:
                parsed = parsed_meta
                mr_full = gmail.get(f"/users/me/messages/{mid}", params={"format": "full"})
                if mr_full.status_code == 200:
                    pf = parse_gmail_message(mr_full.json())
                    parsed["attachment_meta"] = pf["attachment_meta"]
                    parsed["has_attachments"] = pf["has_attachments"]
                    parsed["body_sha256"] = pf["body_sha256"]
                    full_body_for_local = str(pf.get("readable_body") or pf.get("_transient_text") or "")[:24000]
                    pf["_transient_text"] = ""
                ext = ext_hdr
                ext_status = "pre_classified"
                pre_cls_count += 1
                headers_only_count += 1
                latencies_ms.append(int((time.monotonic() - t_start) * 1000))
            else:
                mr = gmail.get(f"/users/me/messages/{mid}", params={"format": "full"})
                if mr.status_code == 429:
                    return _handle_429(broker, mr, consecutive_failures)
                if mr.status_code == 404:
                    continue
                if mr.status_code != 200:
                    return _handle_failure(broker, consecutive_failures, f"message.get HTTP {mr.status_code}")

                parsed = parse_gmail_message(mr.json())
                full_body_for_local = str(parsed.get("readable_body") or parsed.get("_transient_text") or "")[:24000]
                is_alert = is_job_alert_sender(parsed["sender_addr"])
                if is_alert:
                    # Keep body transiently for deterministic broker alert parser ONLY; never store in email_messages or skip it.
                    alert_transient_text = parsed["_transient_text"]
                    ext = {
                        "classification": "job_alert",
                        "priority_score": 0.45,
                        "is_important": False,
                        "confidence": 0.98,
                        "summary": sanitize_header_text(parsed["subject_sanitized"], max_len=300),
                        "action_required": False,
                        "uncertainty": "transient_alert_parse",
                        "extracted_entities": {"company": None, "role_title": None, "deadline": None, "contact_email": None},
                        "source_ref": parsed["message_id"],
                        "extraction_status": "pre_classified",
                    }
                    ext_status = "pre_classified"
                    pre_cls_count += 1
                    latencies_ms.append(int((time.monotonic() - t_start) * 1000))
                else:
                    ext = pre_classify(parsed)
                    if ext is not None:
                        ext_status = "pre_classified"
                        pre_cls_count += 1
                        latencies_ms.append(int((time.monotonic() - t_start) * 1000))
                    elif skip_worker:
                        ext = None
                        ext_status = "pending"
                        latencies_ms.append(0)
                    else:
                        ext, ext_status, w_ms = _analyze_with_worker(parsed, worker_session)
                        llm_count += 1
                        latencies_ms.append(w_ms)

            # Build metadata-only record (NO _transient_text, NO raw HTML/MIME!)
            record = {
                "message_id": parsed["message_id"],
                "thread_id": parsed["thread_id"],
                "rfc_message_id": parsed["rfc_message_id"],
                "sender_addr": parsed["sender_addr"],
                "sender_display": parsed["sender_display"],
                "recipient_addrs": parsed["recipient_addrs"],
                "received_ts": _ms_to_iso(parsed["received_ts"]),
                "labels": parsed["labels"],
                "subject_sanitized": parsed["subject_sanitized"],
                "snippet_sanitized": parsed["snippet_sanitized"],
                "attachment_meta": parsed["attachment_meta"],
                "has_attachments": parsed["has_attachments"],
                "body_sha256": parsed["body_sha256"],
                "body_text": full_body_for_local,
                "extraction_status": ext_status,
                "classification": ext["classification"] if ext else "other",
                "priority_score": float(ext["priority_score"]) if ext else 0.0,
                "is_important": bool(ext["is_important"]) if ext else False,
                "summary_short": ext["summary"] if ext else "",
                "uncertainty": ext["uncertainty"] if ext else ("extraction_rejected" if ext_status == "rejected" else ""),
                "action_required": bool(ext["action_required"]) if ext else False,
                "entities": ext["extracted_entities"] if ext else {},
            }
            # Immediately drop transient body from RAM before next message
            parsed["_transient_text"] = ""
            res = broker.ingest_email(record)
            if res.get("deduplicated"):
                deduped += 1
            else:
                ingested += 1
            if is_alert:
                try:
                    ar = broker.post_linkedin_alert(
                        {
                            "message_id": parsed["message_id"],
                            "sender_addr": parsed["sender_addr"],
                            "subject": parsed["subject_sanitized"],
                            "text": alert_transient_text,
                            "received_ts": record["received_ts"],
                        }
                    )
                    alerts_processed += 1
                    alerts_jobs_created += int(ar.get("jobs_created") or 0)
                    if ar.get("unparsed_signal"):
                        alerts_unparsed += 1
                except Exception:
                    alerts_unparsed += 1
                finally:
                    alert_transient_text = ""

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        broker.update_sync_state(
            {
                "last_history_id": new_history_id,
                "last_success_at": now_iso,
                "consecutive_failures": 0,
                "last_error_redacted": "",
                "quota_backoff_until": "",
            }
        )
        return {
            "status": "ok",
            "fetched": len(msg_ids),
            "ingested": ingested,
            "deduplicated": deduped,
            "pre_classified": pre_cls_count,
            "body_skipped_headers_only": headers_only_count,
            "first_sync_cap_applied": is_first_sync,
            "llm_analyzed": llm_count,
            "alerts_processed": alerts_processed,
            "alerts_jobs_created": alerts_jobs_created,
            "alerts_unparsed": alerts_unparsed,
            "latencies_ms": latencies_ms,
            "new_history_id": new_history_id,
        }
    except RefreshError as exc:
        msg = _redact(f"invalid_grant: {exc}", secrets_list)
        broker.post_alert("auth_revoked", "critical", msg)
        _handle_failure(broker, consecutive_failures, msg)
        return {"status": "auth_revoked", "error": "invalid_grant"}
    except Exception as exc:
        msg = _redact(f"{type(exc).__name__}: {exc}", secrets_list)
        return _handle_failure(broker, consecutive_failures, msg)


def _handle_429(broker: BrokerConnectorClient, resp: requests.Response, fails: int) -> dict[str, Any]:
    ra = resp.headers.get("Retry-After", "")
    try:
        delay = min(MAX_BACKOFF_SEC, max(1, int(ra)))
    except ValueError:
        delay = min(MAX_BACKOFF_SEC, 2 ** min(fails + 1, 8))
    until = (datetime.now(timezone.utc) + timedelta(seconds=delay)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    broker.post_alert("quota_exhausted", "warning", f"HTTP 429 rate limited; backing off {delay}s.")
    broker.update_sync_state({"quota_backoff_until": until, "last_error_redacted": f"429 backoff {delay}s"})
    return {"status": "rate_limited", "retry_after_sec": delay, "quota_backoff_until": until}


def _handle_failure(broker: BrokerConnectorClient, fails: int, detail: str) -> dict[str, Any]:
    new_fails = fails + 1
    delay = min(MAX_BACKOFF_SEC, 2 ** min(new_fails, 8))
    until = (datetime.now(timezone.utc) + timedelta(seconds=delay)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    broker.update_sync_state({"consecutive_failures": new_fails, "last_error_redacted": detail[:300], "quota_backoff_until": until})
    if new_fails >= 3:
        broker.post_alert("sync_failure", "critical", f"consecutive_failures={new_fails}: {detail[:300]}")
    return {"status": "error", "consecutive_failures": new_fails, "error": detail[:200]}


def normalize_body_for_hash(body: str) -> str:
    s = (body or "").replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(ln.rstrip() for ln in s.split("\n")).strip()


def _body_sha256(body: str) -> str:
    import hashlib
    return hashlib.sha256(normalize_body_for_hash(body).encode("utf-8")).hexdigest()


def _extract_plain_body(payload: dict[str, Any]) -> str:
    import base64
    mime = (payload.get("mimeType") or "").lower()
    data = (payload.get("body") or {}).get("data") or ""
    if data and mime in ("text/plain", ""):
        pad = "=" * ((4 - len(data) % 4) % 4)
        return base64.urlsafe_b64decode(data + pad).decode("utf-8", errors="replace")
    for part in payload.get("parts") or []:
        t = _extract_plain_body(part)
        if t:
            return t
    return ""


def run_reconcile_once(gmail: GmailReadClient, broker: BrokerConnectorClient) -> dict[str, Any]:
    """Pull-based reconciliation (Step 0): matches X-CareerOS-Action + recipient + subject + normalized body SHA-256."""
    tasks = broker.get_pending_reconciliations()
    processed = 0
    for task in tasks:
        action_id = task["action_id"]
        execution_id = task["execution_id"]
        recipient = (task.get("recipient_to") or "").strip().lower()
        subject = sanitize_header_text(task.get("subject_sanitized") or "", 256)
        expected_sha = (task.get("body_sha256") or "").strip().lower()
        after_ep = int(task.get("sent_after_epoch") or 0)

        outcome = "still_uncertain"
        match_mode = "none"
        gmail_id = ""
        try:
            q_parts = ["in:sent"]
            if recipient:
                q_parts.append(f"to:{recipient}")
            if after_ep > 0:
                q_parts.append(f"after:{after_ep}")
            r = gmail.get("/users/me/messages", params={"q": " ".join(q_parts), "maxResults": 30})
            if r.status_code != 200:
                raise RuntimeError(f"list HTTP {r.status_code}")
            candidates = r.json().get("messages") or []
            full_matches: list[tuple[str, bool]] = []  # (gmail_id, header_matched)
            partial_hits = 0
            for cm in candidates:
                gid = str(cm.get("id") or "")
                if not gid:
                    continue
                gm = gmail.get(f"/users/me/messages/{gid}", params={"format": "full"})
                if gm.status_code != 200:
                    continue
                payload = (gm.json() or {}).get("payload") or {}
                hdrs = {((h.get("name") or "").lower()): (h.get("value") or "") for h in (payload.get("headers") or [])}
                got_action_hdr = hdrs.get("x-careeros-action", "").strip()
                got_to = hdrs.get("to", "").lower()
                got_subj = sanitize_header_text(hdrs.get("subject", ""), 256)
                got_body_sha = _body_sha256(_extract_plain_body(payload))

                hdr_match = bool(got_action_hdr and got_action_hdr == action_id)
                to_match = (not recipient) or (recipient in got_to)
                subj_match = (not subject) or (got_subj == subject)
                body_match = (not expected_sha) or (got_body_sha == expected_sha)

                if hdr_match and to_match and subj_match and body_match:
                    full_matches.append((gid, True))
                elif (not got_action_hdr) and to_match and subj_match and body_match:
                    full_matches.append((gid, False))
                elif hdr_match or (to_match and subj_match and not body_match):
                    partial_hits += 1

            if len(full_matches) == 1 and partial_hits == 0:
                gmail_id, hdr_ok = full_matches[0]
                outcome = "confirmed_sent"
                match_mode = "header_and_content" if hdr_ok else "content_hash_window"
            elif len(full_matches) > 1:
                outcome = "still_uncertain"
                match_mode = "ambiguous_multiple"
            elif partial_hits > 0:
                outcome = "still_uncertain"
                match_mode = "partial_mismatch"
            else:
                outcome = "confirmed_absent"
                match_mode = "none_in_window"
        except Exception:
            outcome = "still_uncertain"
            match_mode = "connector_error"

        broker.post_reconcile_result(
            {
                "action_id": action_id,
                "execution_id": execution_id,
                "outcome": outcome,
                "match_mode": match_mode,
                "gmail_message_id": gmail_id,
            }
        )
        processed += 1
    return {"status": "ok", "reconciled": processed}


def backfill_job_alerts(
    gmail: GmailReadClient,
    broker: BrokerConnectorClient,
    *,
    days: int = 30,
) -> dict[str, Any]:
    """Re-fetch bodies transiently ONLY for already-ingested job-alert messages in the window.
    Verifies mailbox identity before fetching; prints/returns counts only (zero message content).
    """
    state = broker.get_sync_state()
    stored_mailbox = str(state.get("mailbox_email") or "").strip().lower()
    pr = gmail.get("/users/me/profile")
    if pr.status_code != 200:
        return {"status": "error", "reason": f"profile_http_{pr.status_code}"}
    auth_email = str((pr.json() or {}).get("emailAddress") or "").strip().lower()
    if stored_mailbox and auth_email != stored_mailbox:
        return {"status": "mailbox_mismatch", "expected": stored_mailbox, "got": auth_email}

    candidates = broker.get_job_alert_candidates(days=days)
    scanned = 0
    alerts_created = 0
    alerts_deduplicated = 0
    jobs_created = 0
    jobs_duplicate = 0
    unparsed_signals = 0
    errors = 0

    for c in candidates:
        mid = str(c.get("message_id") or "").strip()
        if not mid:
            continue
        scanned += 1
        transient_text = ""
        try:
            mr = gmail.get(f"/users/me/messages/{mid}", params={"format": "full"})
            if mr.status_code == 404:
                errors += 1
                continue
            if mr.status_code != 200:
                errors += 1
                continue
            parsed = parse_gmail_message(mr.json())
            transient_text = parsed["_transient_text"]
            parsed["_transient_text"] = ""
            res = broker.post_linkedin_alert(
                {
                    "message_id": mid,
                    "sender_addr": str(c.get("sender_addr") or parsed["sender_addr"]),
                    "subject": parsed["subject_sanitized"] or str(c.get("subject_sanitized") or ""),
                    "text": transient_text,
                    "received_ts": str(c.get("received_ts") or _ms_to_iso(parsed["received_ts"])),
                }
            )
            if res.get("deduplicated"):
                alerts_deduplicated += 1
            else:
                alerts_created += 1
            jobs_created += int(res.get("jobs_created") or 0)
            jobs_duplicate += int(res.get("jobs_duplicate") or 0)
            if res.get("unparsed_signal"):
                unparsed_signals += 1
        except Exception:
            errors += 1
        finally:
            transient_text = ""

    return {
        "status": "ok",
        "days": max(1, min(90, int(days))),
        "candidates": len(candidates),
        "scanned": scanned,
        "alerts_created": alerts_created,
        "alerts_deduplicated": alerts_deduplicated,
        "jobs_created": jobs_created,
        "jobs_duplicate": jobs_duplicate,
        "unparsed_signals": unparsed_signals,
        "errors": errors,
    }


def backfill_email_bodies(gmail: GmailReadClient, broker: BrokerConnectorClient, *, force_all: bool = False) -> dict[str, Any]:
    """Fetch full clean readable plain-text bodies + real attachment metadata for already-ingested emails."""
    mids = broker.get_missing_body_ids(force_all=force_all)
    updated = 0
    errors = 0
    atts_found = 0
    for mid in mids:
        try:
            mr = gmail.get(f"/users/me/messages/{mid}", params={"format": "full"})
            if mr.status_code != 200:
                errors += 1
                continue
            parsed = parse_gmail_message(mr.json())
            btxt = str(parsed.get("readable_body") or parsed.get("_transient_text") or "").strip()[:24000]
            if not btxt:
                btxt = "(no text body)"
            parsed["_transient_text"] = ""
            atts = list(parsed.get("attachment_meta") or [])
            has_att = bool(parsed.get("has_attachments") or atts)
            if has_att:
                atts_found += len(atts)
            res = broker.post_email_body_update(mid, btxt, atts, has_att)
            if res.get("updated"):
                updated += 1
        except Exception:
            errors += 1
    return {"status": "ok", "candidates": len(mids), "updated": updated, "attachments_found": atts_found, "errors": errors}


def main() -> int:
    parser = argparse.ArgumentParser(description="CareerOS read-only Gmail connector")
    parser.add_argument("--once", action="store_true", help="Run one sync + reconcile cycle and exit")
    parser.add_argument("--skip-worker", action="store_true", help="Ingest metadata only (Phase A test mode)")
    parser.add_argument("--backfill-job-alerts", action="store_true", help="Transiently re-fetch and parse already-ingested job-alert emails")
    parser.add_argument("--backfill-bodies", action="store_true", help="Fetch full sanitized plain-text bodies and attachment metadata for existing emails")
    parser.add_argument("--force", action="store_true", help="Re-fetch all existing email bodies when combined with --backfill-bodies")
    parser.add_argument("--days", type=int, default=30, help="Lookback window in days for --backfill-job-alerts (default 30)")
    args = parser.parse_args()

    broker_tok = _read_secret(os.environ.get("CAREEROS_GMAIL_CONNECTOR_TOKEN_FILE", "/run/secrets/gmail_connector_broker_token"))
    client_path = os.environ.get("CAREEROS_GOOGLE_CLIENT_FILE", "/run/secrets/google_oauth_client.json")
    token_path = os.environ.get("CAREEROS_GMAIL_READONLY_TOKEN_FILE", "/run/secrets/gmail_readonly_token.json")

    gmail = GmailReadClient(client_path, token_path)
    broker = BrokerConnectorClient(broker_tok)

    if args.backfill_bodies:
        bf_b = backfill_email_bodies(gmail, broker, force_all=args.force)
        print(json.dumps(bf_b, sort_keys=True), flush=True)
        return 0 if bf_b.get("status") == "ok" else 1

    if args.backfill_job_alerts:
        bf_res = backfill_job_alerts(gmail, broker, days=args.days)
        print(json.dumps(bf_res, sort_keys=True), flush=True)
        return 0 if bf_res.get("status") == "ok" else 1

    if args.once:
        sync_res = run_sync_once(gmail, broker, skip_worker=args.skip_worker)
        rec_res = run_reconcile_once(gmail, broker)
        print(json.dumps({"sync": sync_res, "reconcile": rec_res}, sort_keys=True), flush=True)
        return 0

    print(f"[gmail-connector] started (no listener, interval={SYNC_INTERVAL_SEC}s, backfill={BACKFILL_DAYS}d, cap={MAX_MESSAGES_PER_RUN})", flush=True)
    conn_retry_delay = 5
    while True:
        sleep_sec = max(10, SYNC_INTERVAL_SEC)
        try:
            sync_res = run_sync_once(gmail, broker, skip_worker=args.skip_worker)
            rec_res = run_reconcile_once(gmail, broker)
            print(f"[gmail-connector] cycle={json.dumps({'sync': sync_res, 'reconcile': rec_res}, sort_keys=True)}", flush=True)
            conn_retry_delay = 5
        except requests.exceptions.ConnectionError:
            # Peer (broker-gmail:8003 or egress-proxy:3128) may still be starting; retry quickly instead of sleeping 1h.
            print(f"[gmail-connector] cycle_error=ConnectionError (retrying in {conn_retry_delay}s)", flush=True)
            sleep_sec = conn_retry_delay
            conn_retry_delay = min(60, conn_retry_delay * 2)
        except Exception as exc:
            print(f"[gmail-connector] cycle_error={type(exc).__name__}", flush=True)
            conn_retry_delay = 5
        time.sleep(sleep_sec)


if __name__ == "__main__":
    sys.exit(main())
