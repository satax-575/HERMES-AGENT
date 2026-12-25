"""Dashboard Build helpers: Part 7-lite productivity, scheduler (with missed-run recovery),
local Assistant conversation store (7-day retention + secure delete), and Instagram helpers.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from jobs_5e import purge_expired_jobs
from memory import secure_vacuum
from monitor_5f import purge_expired_signals
from part5 import get_setting
from schema import utc_now_iso
from validation import sanitize_header_text

LOCAL_TZ = "Asia/Kolkata"
VALID_JOB_STATUSES = frozenset({"new", "saved", "interested", "applied", "interview", "rejected", "ignored", "expired"})
VALID_TASK_PRIORITIES = frozenset({"low", "medium", "high"})
VALID_TASK_STATUSES = frozenset({"open", "done", "cancelled"})


def _local_now() -> datetime:
    try:
        tz = ZoneInfo(LOCAL_TZ)
    except Exception:
        tz = timezone(timedelta(hours=5, minutes=30))
    return datetime.now(timezone.utc).astimezone(tz)


def local_today_str() -> str:
    return _local_now().strftime("%Y-%m-%d")


def is_quiet_hours(conn: sqlite3.Connection, now_local: datetime | None = None) -> bool:
    """Returns True when current local time falls inside configured quiet hours (supports overnight wrap)."""
    start_s = str(get_setting(conn, "quiet_hours_start", "22:00") or "22:00")
    end_s = str(get_setting(conn, "quiet_hours_end", "07:00") or "07:00")
    try:
        sh, sm = [int(x) for x in start_s.split(":", 1)]
        eh, em = [int(x) for x in end_s.split(":", 1)]
    except Exception:
        return False
    dt = now_local or _local_now()
    cur_m = dt.hour * 60 + dt.minute
    start_m = sh * 60 + sm
    end_m = eh * 60 + em
    if start_m == end_m:
        return False
    if start_m < end_m:
        return start_m <= cur_m < end_m
    return cur_m >= start_m or cur_m < end_m


def generate_daily_briefing(conn: sqlite3.Connection, date_str: str | None = None) -> dict[str, Any]:
    """Deterministic daily briefing built strictly from SQLite tables (never calls external APIs)."""
    day = date_str or local_today_str()
    pending_approvals = int(conn.execute("SELECT COUNT(*) FROM proposed_actions WHERE status = 'pending_approval'").fetchone()[0])
    pending_facts = int(conn.execute("SELECT COUNT(*) FROM profile_facts WHERE status = 'proposed' AND deleted_at IS NULL").fetchone()[0])
    pending_task_props = int(conn.execute("SELECT COUNT(*) FROM task_proposals WHERE status = 'pending'").fetchone()[0])
    due_today = int(conn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'open' AND due_at LIKE ?", (f"{day}%",)).fetchone()[0])
    overdue = int(conn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'open' AND due_at != '' AND substr(due_at,1,10) < ?", (day,)).fetchone()[0])
    new_jobs = int(conn.execute("SELECT COUNT(*) FROM jobs WHERE status = 'new'").fetchone()[0])
    cand_commitments = int(conn.execute("SELECT COUNT(*) FROM commitments WHERE status = 'candidate'").fetchone()[0])
    conf_commitments = int(conn.execute("SELECT COUNT(*) FROM commitments WHERE status = 'confirmed'").fetchone()[0])
    due_reminders = int(conn.execute("SELECT COUNT(*) FROM reminders WHERE status = 'due'").fetchone()[0])
    sync_row = conn.execute("SELECT last_success_at, consecutive_failures FROM email_sync_state WHERE account_key = 'primary'").fetchone()
    sync_ok = bool(sync_row and sync_row["last_success_at"] and int(sync_row["consecutive_failures"] or 0) == 0)

    parts = [
        f"Daily briefing for {day}.",
        f"Approvals pending: {pending_approvals} actions, {pending_facts} facts, {pending_task_props} task proposals.",
        f"Tasks: {due_today} due today, {overdue} overdue, {due_reminders} active reminders.",
        f"Jobs: {new_jobs} new matches.",
        f"Follow-ups/commitments: {conf_commitments} confirmed, {cand_commitments} awaiting confirmation.",
        f"Gmail sync: {'healthy' if sync_ok else 'needs check'}.",
    ]
    summary = " ".join(parts)
    stats = {
        "date": day,
        "pending_approvals": pending_approvals,
        "pending_facts": pending_facts,
        "pending_task_proposals": pending_task_props,
        "due_today": due_today,
        "overdue": overdue,
        "due_reminders": due_reminders,
        "new_jobs": new_jobs,
        "confirmed_commitments": conf_commitments,
        "candidate_commitments": cand_commitments,
        "gmail_sync_ok": sync_ok,
    }
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO daily_briefing (briefing_date, summary_text, stats_json, llm_summary, source_mode, generated_at)
        VALUES (?, ?, ?, '', 'deterministic', ?)
        ON CONFLICT(briefing_date) DO UPDATE SET
            summary_text=excluded.summary_text,
            stats_json=excluded.stats_json,
            generated_at=excluded.generated_at
        """,
        (day, summary, json.dumps(stats), now),
    )
    return {"briefing_date": day, "summary_text": summary, "stats": stats, "source_mode": "deterministic", "generated_at": now}


def check_due_reminders(conn: sqlite3.Connection) -> int:
    now_iso = utc_now_iso()
    # Mark pending reminders whose remind_at <= now, and snoozed reminders whose snoozed_until <= now.
    c1 = conn.execute(
        "UPDATE reminders SET status = 'due' WHERE status = 'pending' AND remind_at <= ?",
        (now_iso,),
    ).rowcount
    c2 = conn.execute(
        "UPDATE reminders SET status = 'due', snoozed_until = '' WHERE status = 'snoozed' AND snoozed_until != '' AND snoozed_until <= ?",
        (now_iso,),
    ).rowcount
    return int(c1 + c2)


def purge_expired_chat_conversations(conn: sqlite3.Connection) -> int:
    now_iso = utc_now_iso()
    rows = conn.execute("SELECT conv_id FROM chat_conversations WHERE expires_at < ?", (now_iso,)).fetchall()
    for r in rows:
        conn.execute("DELETE FROM chat_messages WHERE conv_id = ?", (str(r["conv_id"]),))
        conn.execute("DELETE FROM chat_conversations WHERE conv_id = ?", (str(r["conv_id"]),))
    if rows:
        secure_vacuum(conn)
    return len(rows)


def create_chat_conversation(conn: sqlite3.Connection, title: str = "New conversation", context_mode: str = "facts,jobs,tasks") -> dict[str, Any]:
    retention_days = max(1, min(int(get_setting(conn, "chat_retention_days", 7) or 7), 90))
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    exp_iso = (now_dt + timedelta(days=retention_days)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    cid = str(uuid.uuid4())
    safe_title = sanitize_header_text(title, 120) or "New conversation"
    safe_ctx = sanitize_header_text(context_mode, 120) or "none"
    conn.execute(
        "INSERT INTO chat_conversations (conv_id, title, context_mode, created_at, updated_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
        (cid, safe_title, safe_ctx, now_iso, now_iso, exp_iso),
    )
    return {"conv_id": cid, "title": safe_title, "context_mode": safe_ctx, "created_at": now_iso, "expires_at": exp_iso}


def delete_chat_conversation_secure(conn: sqlite3.Connection, conv_id: str) -> bool:
    row = conn.execute("SELECT conv_id FROM chat_conversations WHERE conv_id = ?", (conv_id,)).fetchone()
    if not row:
        return False
    conn.execute("DELETE FROM chat_messages WHERE conv_id = ?", (conv_id,))
    conn.execute("DELETE FROM chat_conversations WHERE conv_id = ?", (conv_id,))
    secure_vacuum(conn)
    return True


def _record_sched(conn: sqlite3.Connection, job_name: str, status: str, next_run_iso: str, err: str = "") -> None:
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO scheduler_state (job_name, last_run_at, next_run_at, last_status, last_error_redacted, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(job_name) DO UPDATE SET
            last_run_at=excluded.last_run_at,
            next_run_at=excluded.next_run_at,
            last_status=excluded.last_status,
            last_error_redacted=excluded.last_error_redacted,
            updated_at=excluded.updated_at
        """,
        (job_name, now, next_run_iso, status, sanitize_header_text(err, 200), now),
    )


def run_scheduler_tick(open_db_fn, *, on_startup: bool = False) -> dict[str, str]:
    """Runs due broker-side scheduled tasks with missed-run recovery on start."""
    results: dict[str, str] = {}
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    conn = open_db_fn()
    try:
        def _is_due(job_name: str) -> bool:
            r = conn.execute("SELECT next_run_at FROM scheduler_state WHERE job_name = ?", (job_name,)).fetchone()
            if not r or not r["next_run_at"]:
                return True
            return str(r["next_run_at"]) <= now_iso

        # 1. Reminder check (every 60s)
        if on_startup or _is_due("reminder_check"):
            n = check_due_reminders(conn)
            nxt = (now_dt + timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            _record_sched(conn, "reminder_check", f"ok(due={n})", nxt)
            results["reminder_check"] = f"due={n}"

        # 2. Daily briefing (missed-run recovery on start or once per local day)
        today = local_today_str()
        has_brief = conn.execute("SELECT 1 FROM daily_briefing WHERE briefing_date = ?", (today,)).fetchone()
        if on_startup or (not has_brief) or _is_due("daily_briefing"):
            brief_time = str(get_setting(conn, "daily_briefing_time", "08:30") or "08:30")
            try:
                bh, bm = [int(x) for x in brief_time.split(":", 1)]
            except Exception:
                bh, bm = 8, 30
            lnow = _local_now()
            if (not has_brief) and ((lnow.hour, lnow.minute) >= (bh, bm) or on_startup):
                generate_daily_briefing(conn, today)
            nxt_day = (now_dt + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            _record_sched(conn, "daily_briefing", f"ok(date={today})", nxt_day)
            results["daily_briefing"] = today

        # 3. Job refresh & retention purge (hourly)
        if on_startup or _is_due("job_refresh"):
            pj = purge_expired_jobs(conn)
            ps = purge_expired_signals(conn)
            nxt = (now_dt + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            _record_sched(conn, "job_refresh", f"ok(purged_jobs={pj},purged_signals={ps})", nxt)
            results["job_refresh"] = f"purged_jobs={pj},purged_signals={ps}"

        # 4. Chat 7-day retention purge (hourly)
        if on_startup or _is_due("chat_retention_purge"):
            pc = purge_expired_chat_conversations(conn)
            nxt = (now_dt + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            _record_sched(conn, "chat_retention_purge", f"ok(purged={pc})", nxt)
            results["chat_retention_purge"] = f"purged={pc}"

        # 5. Hourly Gmail sync marker (actual network sync remains exclusively in gmail-connector)
        if _is_due("gmail_sync"):
            nxt = (now_dt + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            _record_sched(conn, "gmail_sync", "delegated_to_connector", nxt)
            results["gmail_sync"] = "delegated_to_connector"
    except Exception as exc:
        results["error"] = type(exc).__name__
    finally:
        conn.close()
    return results


def start_scheduler_thread(open_db_fn, interval_sec: int = 60) -> threading.Thread:
    def _loop() -> None:
        # Missed-run recovery immediately on start
        try:
            run_scheduler_tick(open_db_fn, on_startup=True)
        except Exception:
            pass
        while True:
            time.sleep(interval_sec)
            try:
                run_scheduler_tick(open_db_fn, on_startup=False)
            except Exception:
                pass

    t = threading.Thread(target=_loop, name="careeros-scheduler", daemon=True)
    t.start()
    return t
