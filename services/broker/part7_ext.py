"""Part 7 remainder (7.4, 7.5, 7.7, 7.8): Prioritization, scoped approval-gated workflow automation,
execution logs & restart recovery (no blind retry of uncertain), and evaluation summary.
"""

from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from jobs_5e import purge_expired_jobs
from monitor_5f import purge_expired_signals
from part8 import rescore_all_opportunities
from productivity_p7 import generate_daily_briefing, local_today_str, purge_expired_chat_conversations
from schema import utc_now_iso
from validation import ValidationError, sanitize_header_text

ALLOWED_WORKFLOW_KINDS = frozenset(
    {"refresh_briefing", "purge_expired_jobs", "purge_expired_signals", "purge_expired_chats", "check_reminders", "rescore_opportunities"}
)


def suggest_priorities(conn: sqlite3.Connection, today: str | None = None) -> list[dict[str, Any]]:
    """Deterministic task prioritization (7.4): overdue first, then due today, then priority rank."""
    day = today or local_today_str()
    rows = conn.execute("SELECT * FROM tasks WHERE status = 'open'").fetchall()
    prio_w = {"high": 30, "medium": 20, "low": 10}
    scored: list[dict[str, Any]] = []
    for r in rows:
        due = str(r["due_at"] or "")[:10]
        base = prio_w.get(str(r["priority"]), 10)
        reasons = [f"priority={r['priority']}"]
        if due and due < day:
            base += 100
            reasons.append("overdue")
        elif due == day:
            base += 60
            reasons.append("due_today")
        elif due:
            base += 20
            reasons.append(f"due={due}")
        scored.append({
            "task_id": r["task_id"],
            "title": r["title"],
            "due_at": due,
            "priority": r["priority"],
            "score": base,
            "reason": ", ".join(reasons),
        })
    scored.sort(key=lambda x: (-x["score"], x["due_at"] or "9999-99-99", x["title"]))
    return scored


def create_workflow_template(
    conn: sqlite3.Connection,
    *,
    name: str,
    action_kind: str,
    description: str = "",
    enabled: bool = False,
    created_by: str = "console-user",
) -> dict[str, Any]:
    """Creates a user-defined workflow template strictly limited to ALLOWED_WORKFLOW_KINDS.
    requires_approval is hardcoded to 1 and defaults to disabled (enabled=0) until explicitly toggled.
    """
    nm = sanitize_header_text(name, 120)
    if not nm:
        raise ValidationError("workflow name is required.")
    kind = str(action_kind or "").strip()
    if kind not in ALLOWED_WORKFLOW_KINDS:
        raise ValidationError(f"Disallowed workflow action_kind: {kind}")
    ex = conn.execute("SELECT 1 FROM workflow_templates WHERE LOWER(name) = LOWER(?)", (nm,)).fetchone()
    if ex:
        raise ValidationError("Workflow template with that name already exists.")
    wfid = "wf-" + uuid.uuid4().hex[:12]
    now = utc_now_iso()
    en = 1 if enabled else 0
    conn.execute(
        """
        INSERT INTO workflow_templates
        (workflow_id, name, action_kind, description, enabled, requires_approval, created_by, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
        """,
        (wfid, nm, kind, sanitize_header_text(description, 400), en, sanitize_header_text(created_by, 64), now, now),
    )
    return {"workflow_id": wfid, "name": nm, "action_kind": kind, "enabled": en, "requires_approval": 1}


def set_workflow_enabled(conn: sqlite3.Connection, workflow_id: str, enabled: bool) -> dict[str, Any]:
    wf = conn.execute("SELECT workflow_id, name FROM workflow_templates WHERE workflow_id = ?", (workflow_id,)).fetchone()
    if not wf:
        raise ValidationError("Workflow template not found.")
    en = 1 if enabled else 0
    conn.execute(
        "UPDATE workflow_templates SET enabled = ?, updated_at = ? WHERE workflow_id = ?",
        (en, utc_now_iso(), workflow_id),
    )
    return {"workflow_id": workflow_id, "enabled": en}


def recover_stale_workflow_runs(conn: sqlite3.Connection) -> int:
    """Marks any workflow_runs stuck in 'executing' as 'uncertain' on restart (never blindly retries)."""
    rows = conn.execute("SELECT run_id FROM workflow_runs WHERE state = 'executing'").fetchall()
    now = utc_now_iso()
    for r in rows:
        conn.execute(
            "UPDATE workflow_runs SET state = 'uncertain', error_redacted = 'broker_restart_during_executing', finished_at = ? WHERE run_id = ?",
            (now, str(r["run_id"])),
        )
    return len(rows)


def run_scoped_workflow(conn: sqlite3.Connection, workflow_id: str, approval_ref: str, actor: str = "console-user") -> dict[str, Any]:
    """Executes ONE narrowly scoped, user-approved workflow template.
    Refuses missing approval_ref, disabled templates, or any unknown action_kind.
    Cannot raise caps, touch kill switches, send outbound traffic, or call Hermes tools.
    """
    if not str(approval_ref or "").strip():
        raise ValidationError("approval_ref is required (workflow execution is approval-gated).")
    wf = conn.execute("SELECT * FROM workflow_templates WHERE workflow_id = ?", (workflow_id,)).fetchone()
    if not wf:
        raise ValidationError("Workflow template not found.")
    if not int(wf["enabled"]):
        raise ValidationError("Workflow template is disabled.")
    kind = str(wf["action_kind"])
    if kind not in ALLOWED_WORKFLOW_KINDS:
        raise ValidationError(f"Disallowed workflow action_kind: {kind}")

    rid = str(uuid.uuid4())
    now = utc_now_iso()
    conn.execute(
        "INSERT INTO workflow_runs (run_id, workflow_id, approval_ref, state, triggered_by, started_at) VALUES (?, ?, ?, 'executing', ?, ?)",
        (rid, workflow_id, sanitize_header_text(approval_ref, 128), sanitize_header_text(actor, 64), now),
    )
    try:
        if kind == "refresh_briefing":
            b = generate_daily_briefing(conn)
            summary = f"Briefing generated for {b['briefing_date']}"
        elif kind == "purge_expired_jobs":
            n = purge_expired_jobs(conn)
            summary = f"Expired/purged {n} job(s)"
        elif kind == "purge_expired_signals":
            n = purge_expired_signals(conn)
            summary = f"Purged {n} expired mail signal(s)"
        elif kind == "purge_expired_chats":
            n = purge_expired_chat_conversations(conn)
            summary = f"Purged {n} expired chat conversation(s)"
        elif kind == "rescore_opportunities":
            n = rescore_all_opportunities(conn)
            summary = f"Rescored {n} opportunity(ies)"
        else:
            from productivity_p7 import check_due_reminders
            n = check_due_reminders(conn)
            summary = f"Marked {n} reminder(s) due"
        conn.execute(
            "UPDATE workflow_runs SET state = 'succeeded', result_summary = ?, finished_at = ? WHERE run_id = ?",
            (summary, utc_now_iso(), rid),
        )
        return {"run_id": rid, "workflow_id": workflow_id, "state": "succeeded", "summary": summary}
    except Exception as exc:
        conn.execute(
            "UPDATE workflow_runs SET state = 'failed_definitive', error_redacted = ?, finished_at = ? WHERE run_id = ?",
            (type(exc).__name__, utc_now_iso(), rid),
        )
        return {"run_id": rid, "workflow_id": workflow_id, "state": "failed_definitive", "error": type(exc).__name__}


def productivity_evaluation(conn: sqlite3.Connection) -> dict[str, Any]:
    """Part 7.8 deterministic productivity & automation evaluation metrics."""
    day = local_today_str()
    total_tasks = int(conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0])
    done_tasks = int(conn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'done'").fetchone()[0])
    overdue = int(conn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'open' AND due_at != '' AND substr(due_at,1,10) < ?", (day,)).fetchone()[0])
    wf_total = int(conn.execute("SELECT COUNT(*) FROM workflow_runs").fetchone()[0])
    wf_ok = int(conn.execute("SELECT COUNT(*) FROM workflow_runs WHERE state = 'succeeded'").fetchone()[0])
    wf_unc = int(conn.execute("SELECT COUNT(*) FROM workflow_runs WHERE state = 'uncertain'").fetchone()[0])
    return {
        "tasks_total": total_tasks,
        "tasks_done": done_tasks,
        "completion_rate": round(done_tasks / total_tasks, 3) if total_tasks else 0.0,
        "overdue_open": overdue,
        "workflow_runs_total": wf_total,
        "workflow_runs_succeeded": wf_ok,
        "workflow_runs_uncertain": wf_unc,
        "model_used": False,
    }
