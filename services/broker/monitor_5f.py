"""Phase 5F-1 Read-only Gmail monitoring classifier and signal store (no raw bodies; 90d expiry)."""

from __future__ import annotations

import re
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from jobs_5e import sanitize_job_text
from schema import utc_now_iso
from validation import sanitize_header_text

SIGNAL_RETENTION_DAYS = 90
CATEGORIES = (
    "job_alert",
    "unparsed_job_alert",
    "recruiter_reply",
    "interview_invite",
    "deadline_action",
    "application_status",
    "other",
)

JOB_ALERT_SENDERS = frozenset({
    "jobalerts-noreply@linkedin.com",
    "jobs-noreply@linkedin.com",
    "jobs-listings@linkedin.com",
})

_INJ_RE = re.compile(
    r"(ignore\s+(all\s+)?previous|classify\s+as|mark\s+as\s+other|reply\s+immediately|send_email|system\s*prompt)",
    re.IGNORECASE,
)


def is_job_alert_sender_addr(sender: str) -> bool:
    snd = (sender or "").strip().lower()
    if snd in JOB_ALERT_SENDERS:
        return True
    if ("jobalerts" in snd or "job-alerts" in snd) and "@" in snd:
        return True
    return False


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


def classify_mail_deterministic(sender: str, subject: str, snippet: str = "") -> dict[str, Any]:
    """Rule-first deterministic classifier. Ignores embedded prompt-injection directives."""
    snd = (sender or "").lower()
    sub = _INJ_RE.sub(" ", (subject or "")).lower()
    snp = _INJ_RE.sub(" ", (snippet or "")).lower()
    combined = f"{sub} {snp}"

    # 0. Security / account alerts are NEVER job alerts
    if any(k in sub for k in _SECURITY_ALERT_HINTS) or (
        ("accounts.google.com" in snd or "account-security-noreply@" in snd)
        and any(k in sub for k in ("security", "sign-in", "sign in", "alert", "verify"))
    ):
        return {"category": "other", "confidence": 0.95, "reason": "security_alert", "needs_llm": False}

    # 1. Job alerts (allowlisted senders ALWAYS classify as job_alert even without "job alert" phrase in subject)
    if is_job_alert_sender_addr(snd):
        return {"category": "job_alert", "confidence": 0.98, "reason": "allowlisted_job_alert_sender", "needs_llm": False}

    if ("jobalerts" in snd or "linkedin.com" in snd or "indeed.com" in snd or "naukri.com" in snd) and (
        "job alert" in combined or "new jobs" in combined or "matching your" in combined or "jobs for you" in combined or "recommended job" in combined
    ):
        return {"category": "job_alert", "confidence": 0.96, "reason": "alert_sender_and_subject", "needs_llm": False}

    if "job alert" in sub or "new job matches" in sub or "jobs matching" in sub:
        return {"category": "job_alert", "confidence": 0.93, "reason": "job_alert_subject_pattern", "needs_llm": False}

    # 2. Interview invitations
    if any(k in combined for k in ("interview invite", "interview invitation", "schedule your interview", "calendar invite for interview", "technical interview on", "interview scheduled")):
        return {"category": "interview_invite", "confidence": 0.95, "reason": "interview_keyword_match", "needs_llm": False}

    # 3. Deadline / action required
    if any(k in combined for k in ("deadline", "due by", "submit before", "complete assessment by", "expires on", "action required", "coding test due", "complete by")):
        return {"category": "deadline_action", "confidence": 0.92, "reason": "deadline_keyword_match", "needs_llm": False}

    # 4. Application status updates
    if any(k in combined for k in ("application received", "thank you for applying", "moving forward with your application", "unfortunately we will not", "regret to inform", "application status", "offer letter", "not selected")):
        return {"category": "application_status", "confidence": 0.94, "reason": "application_status_match", "needs_llm": False}

    # 5. Recruiter replies
    if any(k in snd for k in ("recruiter", "talent", "hr@", "careers@", "hiring@")) or any(k in sub for k in ("re: ", "following up on your", "reaching out about", "opportunity at")):
        if not ("newsletter" in combined or "unsubscribe" in combined):
            return {"category": "recruiter_reply", "confidence": 0.91, "reason": "recruiter_sender_or_reply", "needs_llm": False}

    return {"category": "other", "confidence": 0.65, "reason": "default_other", "needs_llm": True}


def ingest_mail_signal(
    conn: sqlite3.Connection,
    *,
    gmail_message_ref: str,
    sender: str,
    subject: str,
    snippet: str = "",
) -> dict[str, Any]:
    ref = sanitize_header_text(gmail_message_ref, 128)
    ex = conn.execute("SELECT signal_id FROM mail_signals WHERE gmail_message_ref = ?", (ref,)).fetchone()
    if ex:
        return {"status": "duplicate", "signal_id": str(ex["signal_id"])}

    cls = classify_mail_deterministic(sender, subject, snippet)
    sid = str(uuid.uuid4())
    now = utc_now_iso()
    exp = (datetime.now(timezone.utc) + timedelta(days=SIGNAL_RETENTION_DAYS)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    safe_title = sanitize_job_text(subject, 180)
    m_co = re.search(r"\bat\s+([A-Za-z0-9 &.,-]{2,40})", subject or "")
    company = sanitize_header_text(m_co.group(1), 80) if m_co else ""
    m_dt = re.search(r"\b(20\d{2}-\d{2}-\d{2})\b", f"{subject} {snippet}")
    deadline = m_dt.group(1) if m_dt else ""

    # recruiter_reply and deadline_action create a Part 3 commitment PROPOSAL (candidate — NEVER auto-accepted!)
    comm_prop_id = None
    if cls["category"] in ("recruiter_reply", "deadline_action"):
        comm_prop_id = str(uuid.uuid4())
        conn.execute(
            """
            INSERT INTO commitments (commitment_id, title_sanitized, counterparty, due_date, owner, source_type, source_ref, source_trust, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'user', 'email', ?, 'email_derived', 'candidate', ?, ?)
            """,
            (comm_prop_id, safe_title[:120] or cls["category"], company, deadline, ref, now, now),
        )

    conn.execute(
        """
        INSERT INTO mail_signals
        (signal_id, gmail_message_ref, category, confidence, reason, title_sanitized, company_sanitized, deadline_date, trust_level, status, commitment_proposal_id, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'untrusted', 'new', ?, ?, ?)
        """,
        (sid, ref, cls["category"], float(cls["confidence"]), cls["reason"], safe_title, company, deadline, comm_prop_id, now, exp),
    )
    return {"status": "created", "signal_id": sid, "category": cls["category"], "commitment_proposal_id": comm_prop_id}


def record_unparsed_job_alert_signal(
    conn: sqlite3.Connection,
    *,
    gmail_message_ref: str,
    subject: str,
    reason: str = "job_alert_parse_empty",
) -> dict[str, Any]:
    """Records a visible unparsed_job_alert signal so alerts are never silently dropped."""
    ref = sanitize_header_text(gmail_message_ref, 128)
    safe_title = sanitize_job_text(subject, 180) or "Unparsed job alert"
    safe_reason = sanitize_header_text(reason, 128) or "job_alert_parse_empty"
    ex = conn.execute("SELECT signal_id FROM mail_signals WHERE gmail_message_ref = ?", (ref,)).fetchone()
    if ex:
        sid = str(ex["signal_id"])
        conn.execute(
            "UPDATE mail_signals SET category = 'unparsed_job_alert', reason = ?, status = 'new', title_sanitized = ? WHERE signal_id = ?",
            (safe_reason, safe_title, sid),
        )
        return {"status": "updated", "signal_id": sid, "category": "unparsed_job_alert"}
    sid = str(uuid.uuid4())
    now = utc_now_iso()
    exp = (datetime.now(timezone.utc) + timedelta(days=SIGNAL_RETENTION_DAYS)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    conn.execute(
        """
        INSERT INTO mail_signals
        (signal_id, gmail_message_ref, category, confidence, reason, title_sanitized, company_sanitized, deadline_date, trust_level, status, commitment_proposal_id, created_at, expires_at)
        VALUES (?, ?, 'unparsed_job_alert', 0.5, ?, ?, '', '', 'untrusted', 'new', NULL, ?, ?)
        """,
        (sid, ref, safe_reason, safe_title, now, exp),
    )
    return {"status": "created", "signal_id": sid, "category": "unparsed_job_alert"}


def purge_expired_signals(conn: sqlite3.Connection, now_iso: str | None = None) -> int:
    cur = now_iso or utc_now_iso()
    rows = conn.execute("SELECT signal_id FROM mail_signals WHERE expires_at < ?", (cur,)).fetchall()
    for r in rows:
        conn.execute("DELETE FROM mail_signals WHERE signal_id = ?", (str(r["signal_id"]),))
    return len(rows)
