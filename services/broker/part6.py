"""Part 6 (6.1 - 6.8): Technical Growth (local user entry, approved facts, job-criteria gap analysis).

Zero web scraping, zero external APIs, zero CV/cover-letter generation.
"""

from __future__ import annotations

import json
import re
import sqlite3
import uuid
from typing import Any

from jobs_5e import sanitize_job_text
from schema import utc_now_iso
from validation import ValidationError, sanitize_header_text

_SKILL_RE = re.compile(r"[a-z0-9+#.]{2,32}")
_GOAL_STATUSES = frozenset({"active", "paused", "completed", "archived"})
_CURR_KINDS = frozenset({"course", "book", "doc", "video", "practice_set", "other"})
_CURR_STATUSES = frozenset({"planned", "in_progress", "completed", "dropped"})
_PROJ_STATUSES = frozenset({"planned", "active", "completed", "paused", "archived"})


def create_learning_goal(conn: sqlite3.Connection, *, title: str, skill_area: str, target_level: int = 3, current_level: int = 1, target_date: str = "", notes: str = "") -> dict[str, Any]:
    t = sanitize_header_text(title, 180)
    sa = sanitize_header_text(skill_area, 100)
    if not t or not sa:
        raise ValidationError("title and skill_area are required.")
    tl = max(1, min(int(target_level), 5))
    cl = max(1, min(int(current_level), 5))
    gid = str(uuid.uuid4())
    now = utc_now_iso()
    conn.execute(
        "INSERT INTO learning_goals (goal_id, title, skill_area, target_level, current_level, target_date, status, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)",
        (gid, t, sa, tl, cl, sanitize_header_text(target_date, 32), sanitize_job_text(notes, 500), now, now),
    )
    return {"goal_id": gid, "title": t, "skill_area": sa}


def add_curriculum_item(conn: sqlite3.Connection, *, title: str, goal_id: str | None = None, resource_kind: str = "doc", url: str = "", est_hours: float = 0.0, notes: str = "") -> dict[str, Any]:
    t = sanitize_header_text(title, 180)
    if not t:
        raise ValidationError("title is required.")
    rk = resource_kind if resource_kind in _CURR_KINDS else "other"
    safe_url = sanitize_header_text(url, 512) if (url or "").lower().startswith("https://") else ""
    iid = str(uuid.uuid4())
    now = utc_now_iso()
    conn.execute(
        "INSERT INTO curriculum_items (item_id, goal_id, title, resource_kind, url_inert, est_hours, status, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'planned', ?, ?, ?)",
        (iid, goal_id or None, t, rk, safe_url, max(0.0, float(est_hours or 0.0)), sanitize_job_text(notes, 400), now, now),
    )
    return {"item_id": iid, "title": t, "url_accepted": bool(safe_url)}


def create_project(conn: sqlite3.Connection, *, title: str, description: str = "", repo_url: str = "", planned_milestone: str = "", due_date: str = "") -> dict[str, Any]:
    t = sanitize_header_text(title, 180)
    if not t:
        raise ValidationError("title is required.")
    safe_repo = sanitize_header_text(repo_url, 512) if (repo_url or "").lower().startswith("https://") else ""
    pid = str(uuid.uuid4())
    now = utc_now_iso()
    conn.execute(
        "INSERT INTO growth_projects (project_id, title, description, repo_url_inert, status, planned_milestone, due_date, created_at, updated_at) VALUES (?, ?, ?, ?, 'planned', ?, ?, ?, ?)",
        (pid, t, sanitize_job_text(description, 1000), safe_repo, sanitize_header_text(planned_milestone, 200), sanitize_header_text(due_date, 32), now, now),
    )
    return {"project_id": pid, "title": t}


def link_project_skill(conn: sqlite3.Connection, *, project_id: str, skill_name: str, fact_id: str | None = None, evidence_note: str = "") -> dict[str, Any]:
    sk = sanitize_header_text(skill_name, 100)
    if not sk:
        raise ValidationError("skill_name is required.")
    if fact_id:
        fr = conn.execute("SELECT status FROM profile_facts WHERE fact_id = ?", (fact_id,)).fetchone()
        if not fr or fr["status"] != "approved":
            raise ValidationError("fact_id must reference an approved profile_fact.")
    lid = str(uuid.uuid4())
    conn.execute(
        """
        INSERT INTO project_skill_links (link_id, project_id, skill_name, fact_id, evidence_note, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(project_id, skill_name) DO UPDATE SET fact_id=excluded.fact_id, evidence_note=excluded.evidence_note
        """,
        (lid, project_id, sk, fact_id or None, sanitize_job_text(evidence_note, 400), utc_now_iso()),
    )
    return {"link_id": lid, "project_id": project_id, "skill_name": sk, "fact_id": fact_id}


def log_practice(conn: sqlite3.Connection, *, topic: str, minutes: int, goal_id: str | None = None, project_id: str | None = None, outcome_note: str = "") -> dict[str, Any]:
    m = int(minutes)
    if m < 1 or m > 1440:
        raise ValidationError("minutes must be between 1 and 1440.")
    lid = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO practice_logs (log_id, goal_id, project_id, topic, minutes, outcome_note, practiced_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (lid, goal_id or None, project_id or None, sanitize_header_text(topic, 180), m, sanitize_job_text(outcome_note, 400), utc_now_iso()),
    )
    return {"log_id": lid, "minutes": m}


def compute_gap_analysis(conn: sqlite3.Connection) -> dict[str, Any]:
    """Deterministic skill-gap analysis comparing approved profile_facts against
    target_roles AND extracted job_criteria must-haves (Part 6.7).
    """
    approved = conn.execute("SELECT fact_id, fact_key, value_json FROM profile_facts WHERE status = 'approved'").fetchall()
    ev_blob = " ".join((str(r["fact_key"]) + " " + str(r["value_json"])).lower() for r in approved)
    linked = [str(r["skill_name"]).lower() for r in conn.execute("SELECT skill_name FROM project_skill_links").fetchall()]
    ev_blob += " " + " ".join(linked)

    required_counts: dict[str, int] = {}
    for tr in conn.execute("SELECT required_skills_json FROM target_roles").fetchall():
        for sk in json.loads(tr["required_skills_json"] or "[]"):
            s = str(sk).strip().lower()
            if s:
                required_counts[s] = required_counts.get(s, 0) + 1
    for jc in conn.execute("SELECT requirement_text FROM job_criteria WHERE kind = 'must'").fetchall():
        s = str(jc["requirement_text"]).strip().lower()
        if s:
            required_counts[s] = required_counts.get(s, 0) + 1

    covered: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    for sk, demand in sorted(required_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        toks = _SKILL_RE.findall(sk)
        is_hit = bool(toks) and all(t in ev_blob for t in toks if t not in {"with", "and", "the", "for", "experience", "strong"})
        entry = {"skill": sk, "demand_count": demand}
        if is_hit:
            covered.append(entry)
        else:
            gaps.append(entry)
    return {"covered": covered, "gaps": gaps, "total_requirements": len(required_counts), "model_used": False}


def upsert_target_role(conn: sqlite3.Connection, *, title: str, required_skills: list[str] | str, notes: str = "") -> dict[str, Any]:
    t = sanitize_header_text(title, 140)
    if not t:
        raise ValidationError("target role title is required.")
    if isinstance(required_skills, str):
        raw_list = [s.strip() for s in required_skills.split(",")]
    else:
        raw_list = [str(s).strip() for s in (required_skills or [])]
    skills: list[str] = []
    seen: set[str] = set()
    for s in raw_list:
        clean = sanitize_header_text(s, 64)
        key = clean.lower()
        if clean and key not in seen:
            seen.add(key)
            skills.append(clean)
    if not skills:
        raise ValidationError("At least one required skill is needed.")
    now = utc_now_iso()
    ex = conn.execute("SELECT role_id FROM target_roles WHERE LOWER(title) = LOWER(?)", (t,)).fetchone()
    if ex:
        rid = str(ex["role_id"])
        conn.execute(
            "UPDATE target_roles SET title = ?, required_skills_json = ?, notes = ?, updated_at = ? WHERE role_id = ?",
            (t, json.dumps(skills), sanitize_job_text(notes, 400), now, rid),
        )
        return {"role_id": rid, "title": t, "required_skills": skills, "updated": True}
    rid = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO target_roles (role_id, title, required_skills_json, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        (rid, t, json.dumps(skills), sanitize_job_text(notes, 400), now, now),
    )
    return {"role_id": rid, "title": t, "required_skills": skills, "updated": False}


def record_growth_review(conn: sqlite3.Connection, *, summary_note: str, focus_next: str = "", review_date: str = "") -> dict[str, Any]:
    sn = sanitize_job_text(summary_note, 1000)
    if not sn:
        raise ValidationError("summary_note is required.")
    now = utc_now_iso()
    rdate = sanitize_header_text(review_date, 16) or now[:10]
    gap = compute_gap_analysis(conn)
    stats = {
        "total_practice_minutes": int(conn.execute("SELECT COALESCE(SUM(minutes), 0) FROM practice_logs").fetchone()[0]),
        "active_goals": int(conn.execute("SELECT COUNT(*) FROM learning_goals WHERE status = 'active'").fetchone()[0]),
        "active_projects": int(conn.execute("SELECT COUNT(*) FROM growth_projects WHERE status IN ('planned', 'active')").fetchone()[0]),
        "covered_skills": len(gap["covered"]),
        "gap_skills": len(gap["gaps"]),
        "model_used": False,
    }
    rid = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO growth_reviews (review_id, review_date, summary_note, focus_next, stats_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (rid, rdate, sn, sanitize_job_text(focus_next, 500), json.dumps(stats), now),
    )
    return {"review_id": rid, "review_date": rdate, "stats": stats}


def growth_dashboard_summary(conn: sqlite3.Connection) -> dict[str, Any]:
    total_mins = int(conn.execute("SELECT COALESCE(SUM(minutes), 0) FROM practice_logs").fetchone()[0])
    goals = [dict(r) for r in conn.execute("SELECT * FROM learning_goals ORDER BY status ASC, updated_at DESC").fetchall()]
    curriculum = [dict(r) for r in conn.execute("SELECT * FROM curriculum_items ORDER BY status ASC, updated_at DESC").fetchall()]
    projects = [dict(r) for r in conn.execute("SELECT * FROM growth_projects ORDER BY status ASC, updated_at DESC").fetchall()]
    links = [dict(r) for r in conn.execute("SELECT * FROM project_skill_links ORDER BY created_at DESC").fetchall()]
    logs = [dict(r) for r in conn.execute("SELECT * FROM practice_logs ORDER BY practiced_at DESC LIMIT 30").fetchall()]
    reviews = [dict(r) for r in conn.execute("SELECT * FROM growth_reviews ORDER BY created_at DESC LIMIT 10").fetchall()]
    target_roles = [dict(r) for r in conn.execute("SELECT * FROM target_roles ORDER BY title ASC").fetchall()]
    approved_facts = [
        {"fact_id": str(r["fact_id"]), "fact_key": str(r["fact_key"])}
        for r in conn.execute("SELECT fact_id, fact_key FROM profile_facts WHERE status = 'approved' ORDER BY fact_key ASC LIMIT 200").fetchall()
    ]
    gap = compute_gap_analysis(conn)
    return {
        "total_practice_minutes": total_mins,
        "goals": goals,
        "curriculum": curriculum,
        "projects": projects,
        "skill_links": links,
        "practice_logs": logs,
        "reviews": reviews,
        "target_roles": target_roles,
        "approved_facts": approved_facts,
        "gap_analysis": gap,
    }
