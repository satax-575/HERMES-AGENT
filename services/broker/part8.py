"""Part 8 (8.5, 8.6, 8.8 - 8.12): Opportunity & Application Intelligence.

Strictly local, deterministic, no scraping, no auto-apply, NO CV/resume/cover-letter generation.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from jobs_5e import canonical_job_key, evaluate_job_fit, sanitize_job_text, validate_job_url
from schema import utc_now_iso
from validation import ValidationError, sanitize_header_text

VALID_OPP_TYPES = frozenset({"job", "internship", "fellowship", "research_position"})
VALID_OPP_STATUSES = frozenset({"new", "saved", "interested", "applied", "interview", "rejected", "ignored", "expired"})
VALID_MATERIAL_KINDS = frozenset({"cv_ref", "cover_letter_ref", "portfolio_link", "transcript_ref", "answer_note", "other"})
VALID_OUTCOMES = frozenset({"in_progress", "interview", "offer", "rejected", "withdrawn", "ghosted", "accepted"})
VALID_CHECKLIST_STATUSES = frozenset({"pending", "done", "not_applicable"})


def create_opportunity(
    conn: sqlite3.Connection,
    *,
    opportunity_type: str,
    title: str,
    company: str,
    location: str = "",
    deadline_at: str = "",
    institution_or_lab: str = "",
    funding_or_stipend: str = "",
    eligibility_note: str = "",
    url: str = "",
    description: str = "",
    criteria: list[dict[str, Any]] | None = None,
    source_key: str = "mock",
) -> dict[str, Any]:
    otype = str(opportunity_type or "job").strip().lower()
    if otype not in VALID_OPP_TYPES:
        raise ValidationError(f"Invalid opportunity_type: {otype}")
    t_clean = sanitize_header_text(title, 200)
    c_clean = sanitize_header_text(company, 160)
    if not t_clean or not c_clean:
        raise ValidationError("title and company are required.")

    ck = canonical_job_key(c_clean, t_clean, location)
    ex = conn.execute("SELECT job_id FROM jobs WHERE canonical_key = ?", (ck,)).fetchone()
    if ex:
        return {"status": "duplicate", "job_id": str(ex["job_id"])}

    src = conn.execute("SELECT allowed_host FROM job_sources WHERE source_key = ?", (source_key,)).fetchone()
    allowed_host = str(src["allowed_host"] or "") if src else ""
    safe_url = validate_job_url(url, allowed_host) if (url and allowed_host) else (sanitize_header_text(url, 512) if url.lower().startswith("https://") else "")

    jid = str(uuid.uuid4())
    now = utc_now_iso()
    from datetime import timedelta
    exp = (datetime.now(timezone.utc) + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    conn.execute(
        """
        INSERT INTO jobs
        (job_id, source_key, source_ref, canonical_key, title, company, location, posted_at, url_inert, description_text,
         trust_level, status, fetched_at, expires_at, opportunity_type, deadline_at, institution_or_lab, funding_or_stipend, eligibility_note)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'untrusted', 'new', ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            jid, source_key, f"user-{jid[:8]}", ck, t_clean, c_clean,
            sanitize_header_text(location, 160), now[:10], safe_url,
            sanitize_job_text(description, 8192), now, exp, otype,
            sanitize_header_text(deadline_at, 32),
            sanitize_header_text(institution_or_lab, 160),
            sanitize_header_text(funding_or_stipend, 120),
            sanitize_job_text(eligibility_note, 500),
        ),
    )
    conn.execute(
        "INSERT INTO opportunity_status_history (history_id, job_id, old_status, new_status, changed_by, note, changed_at) VALUES (?, ?, '', 'new', 'console-user', 'created', ?)",
        (str(uuid.uuid4()), jid, now),
    )
    for cr in (criteria or []):
        req = sanitize_header_text(cr.get("requirement_text") or "", 256)
        if not req:
            continue
        kind = "must" if cr.get("kind") == "must" else "nice"
        conn.execute(
            "INSERT INTO job_criteria (criterion_id, job_id, kind, requirement_text, evidence_snippet, extraction_status) VALUES (?, ?, ?, ?, ?, 'validated')",
            (str(uuid.uuid4()), jid, kind, req, sanitize_job_text(cr.get("evidence_snippet") or "", 300)),
        )
    score = score_opportunity(conn, jid)
    return {"status": "created", "job_id": jid, "opportunity_type": otype, "score": score}


def transition_opportunity_status(conn: sqlite3.Connection, job_id: str, new_status: str, actor: str = "console-user", note: str = "") -> dict[str, Any]:
    nst = str(new_status or "").strip().lower()
    if nst not in VALID_OPP_STATUSES:
        raise ValidationError(f"Invalid status: {nst}")
    row = conn.execute("SELECT status FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
    if not row:
        raise ValidationError("Opportunity not found.")
    old_st = str(row["status"])
    now = utc_now_iso()
    conn.execute("UPDATE jobs SET status = ? WHERE job_id = ?", (nst, job_id))
    conn.execute(
        "INSERT INTO opportunity_status_history (history_id, job_id, old_status, new_status, changed_by, note, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), job_id, old_st, nst, sanitize_header_text(actor, 64), sanitize_header_text(note, 300), now),
    )
    return {"job_id": job_id, "old_status": old_st, "new_status": nst}


def score_opportunity(conn: sqlite3.Connection, job_id: str) -> dict[str, Any]:
    """Deterministic relevance scoring & ranking with explanation and uncertainty.
    CRITICAL INVARIANT: a numeric score NEVER hides a missing must-have!
    When must_missing > 0, blocked_by_missing_must=1 and total_score is capped strictly at 49.0.
    """
    fit = evaluate_job_fit(conn, job_id)
    jr = conn.execute("SELECT deadline_at, opportunity_type FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
    if not jr:
        raise ValidationError("Opportunity not found.")

    nice_total = int(conn.execute("SELECT COUNT(*) FROM job_criteria WHERE job_id = ? AND kind = 'nice'", (job_id,)).fetchone()[0])
    nice_met = int(conn.execute("SELECT COUNT(*) FROM job_fit jf JOIN job_criteria jc ON jf.criterion_id = jc.criterion_id WHERE jf.job_id = ? AND jc.kind = 'nice' AND jf.verdict = 'met'", (job_id,)).fetchone()[0])

    must_total = int(fit["must_total"])
    must_met = int(fit["must_met"])
    must_missing = int(fit["must_missing"]) + int(fit["must_unknown"])

    # Weighted base: 75 pts must-haves, 25 pts nice-to-haves (capped at 49.0 if ANY must-have missing).
    must_ratio = (must_met / must_total) if must_total > 0 else 0.5
    nice_ratio = (nice_met / nice_total) if nice_total > 0 else 0.5
    raw_score = round((must_ratio * 75.0) + (nice_ratio * 25.0), 1)
    blocked = 1 if must_missing > 0 else 0
    total_score = min(raw_score, 49.0) if blocked else raw_score

    uncertainty_parts: list[str] = []
    if must_total == 0:
        uncertainty_parts.append("No must-have criteria extracted yet.")
    if must_missing > 0:
        uncertainty_parts.append(f"Blocked: {must_missing} must-have(s) missing or unverified.")
    if nice_total == 0:
        uncertainty_parts.append("No nice-to-have criteria listed.")
    uncertainty = " ".join(uncertainty_parts)

    explanation = {
        "formula": "75 * (must_met/must_total) + 25 * (nice_met/nice_total); capped at 49.0 when any must-have is missing/unknown",
        "must_met": must_met,
        "must_total": must_total,
        "must_missing": must_missing,
        "nice_met": nice_met,
        "nice_total": nice_total,
        "raw_score": raw_score,
        "blocked_by_missing_must": bool(blocked),
        "model_used": False,
        "deadline_at": str(jr["deadline_at"] or ""),
    }
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO opportunity_scores
        (job_id, total_score, must_total, must_met, must_missing, nice_total, nice_met, blocked_by_missing_must, uncertainty, explanation_json, scored_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(job_id) DO UPDATE SET
            total_score=excluded.total_score, must_total=excluded.must_total, must_met=excluded.must_met,
            must_missing=excluded.must_missing, nice_total=excluded.nice_total, nice_met=excluded.nice_met,
            blocked_by_missing_must=excluded.blocked_by_missing_must, uncertainty=excluded.uncertainty,
            explanation_json=excluded.explanation_json, scored_at=excluded.scored_at
        """,
        (job_id, total_score, must_total, must_met, must_missing, nice_total, nice_met, blocked, uncertainty, json.dumps(explanation), now),
    )
    return {"job_id": job_id, "total_score": total_score, "blocked_by_missing_must": bool(blocked), "uncertainty": uncertainty, "explanation": explanation}


def rescore_all_opportunities(conn: sqlite3.Connection) -> int:
    rows = conn.execute("SELECT job_id FROM jobs WHERE status != 'expired'").fetchall()
    for r in rows:
        score_opportunity(conn, str(r["job_id"]))
    return len(rows)


def build_readiness_checklist(conn: sqlite3.Connection, job_id: str) -> list[dict[str, Any]]:
    """Builds checklist rows from job criteria (idempotent per criterion) plus manual submission reminder."""
    crits = conn.execute("SELECT criterion_id, kind, requirement_text FROM job_criteria WHERE job_id = ?", (job_id,)).fetchall()
    jr = conn.execute("SELECT deadline_at FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
    due = str(jr["deadline_at"] or "") if jr else ""
    now = utc_now_iso()
    for c in crits:
        ex = conn.execute("SELECT 1 FROM application_checklists WHERE job_id = ? AND criterion_id = ?", (job_id, c["criterion_id"])).fetchone()
        if not ex:
            lbl = f"[REQUIRED] {c['requirement_text']}" if str(c["kind"]).lower() == "must" else str(c["requirement_text"])
            conn.execute(
                "INSERT INTO application_checklists (item_id, job_id, label, criterion_id, status, due_at, updated_at) VALUES (?, ?, ?, ?, 'pending', ?, ?)",
                (str(uuid.uuid4()), job_id, lbl[:240], c["criterion_id"], due, now),
            )
    rows = conn.execute("SELECT * FROM application_checklists WHERE job_id = ? ORDER BY status ASC, due_at ASC", (job_id,)).fetchall()
    return [dict(r) for r in rows]


def update_checklist_item_status(conn: sqlite3.Connection, job_id: str, item_id: str, status: str) -> dict[str, Any]:
    st = str(status or "").strip().lower()
    if st not in VALID_CHECKLIST_STATUSES:
        raise ValidationError(f"Invalid checklist status: {st}")
    row = conn.execute(
        "SELECT item_id FROM application_checklists WHERE item_id = ? AND job_id = ?",
        (item_id, job_id),
    ).fetchone()
    if not row:
        raise ValidationError("Checklist item not found for this opportunity.")
    conn.execute(
        "UPDATE application_checklists SET status = ?, updated_at = ? WHERE item_id = ? AND job_id = ?",
        (st, utc_now_iso(), item_id, job_id),
    )
    return {"item_id": item_id, "job_id": job_id, "status": st}


def record_submitted_material(
    conn: sqlite3.Connection,
    *,
    job_id: str,
    material_kind: str,
    label: str,
    file_ref_or_url: str = "",
    sha256_hash: str = "",
    notes: str = "",
) -> dict[str, Any]:
    """Records reference + hash of a USER-PREPARED file/link. Never generates CVs or cover letters."""
    mk = str(material_kind or "other").strip().lower()
    if mk not in VALID_MATERIAL_KINDS:
        raise ValidationError(f"Invalid material_kind: {mk}")
    lbl = sanitize_header_text(label, 160)
    if not lbl:
        raise ValidationError("label is required.")
    sha = str(sha256_hash or "").strip().lower()
    if sha and (len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha)):
        raise ValidationError("sha256_hash must be 64 hex chars or empty.")
    mid = str(uuid.uuid4())
    now = utc_now_iso()
    conn.execute(
        "INSERT INTO submitted_materials (material_id, job_id, material_kind, label, file_ref_or_url, sha256_hash, submitted_at, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (mid, job_id, mk, lbl, sanitize_header_text(file_ref_or_url, 512), sha, now, sanitize_job_text(notes, 400)),
    )
    return {"material_id": mid, "job_id": job_id, "material_kind": mk, "label": lbl}


def record_outcome(conn: sqlite3.Connection, job_id: str, outcome: str, feedback_note: str = "") -> dict[str, Any]:
    out = str(outcome or "").strip().lower()
    if out not in VALID_OUTCOMES:
        raise ValidationError(f"Invalid outcome: {out}")
    oid = str(uuid.uuid4())
    now = utc_now_iso()
    conn.execute(
        "INSERT INTO application_outcomes (outcome_id, job_id, outcome, feedback_note, recorded_at) VALUES (?, ?, ?, ?, ?)",
        (oid, job_id, out, sanitize_job_text(feedback_note, 1000), now),
    )
    return {"outcome_id": oid, "job_id": job_id, "outcome": out}


def outcome_feedback_summary(conn: sqlite3.Connection) -> dict[str, Any]:
    rows = conn.execute("SELECT outcome, COUNT(*) AS cnt FROM application_outcomes GROUP BY outcome").fetchall()
    counts = {r["outcome"]: int(r["cnt"]) for r in rows}
    by_type = conn.execute("SELECT opportunity_type, COUNT(*) AS cnt FROM jobs WHERE status != 'expired' GROUP BY opportunity_type").fetchall()
    return {"outcomes": counts, "by_type": {r["opportunity_type"]: int(r["cnt"]) for r in by_type}}
