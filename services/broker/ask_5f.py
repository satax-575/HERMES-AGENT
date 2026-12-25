"""Phase 5F-2 Read-only grounded local Q&A engine (/v1/ask).

Rules:
- Searches approved profile_facts, knowledge_items, mail_signals, jobs, job_fit, and contact_interactions.
- Every answer sentence MUST cite an existing, approved/visible ID (fact:, job:, signal:, interaction:).
- If retrieval finds no support, returns exactly "I do not have that" (refused=True).
- Strictly read-only: NO actions, NO drafts, NO writes except optional ask_log (question + cited IDs only).
- Treats mail/job text as untrusted and strips prompt-injection instructions.
"""

from __future__ import annotations

import json
import re
import sqlite3
import uuid
from typing import Any

from jobs_5e import sanitize_job_text
from schema import utc_now_iso
from validation import sanitize_header_text

_STOP = frozenset(
    {
        "what", "when", "where", "who", "which", "how", "why", "is", "are", "was", "were", "do", "does", "did",
        "have", "has", "had", "my", "me", "i", "the", "a", "an", "and", "or", "in", "on", "at", "to", "for", "of",
        "with", "about", "any", "from", "this", "that", "there", "can", "you", "tell", "list", "show",
    }
)


def _qtoks(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]+", (text or "").lower()) if len(t) >= 2 and t not in _STOP}


def answer_grounded_question(conn: sqlite3.Connection, question: str, *, log_question: bool = True) -> dict[str, Any]:
    q_clean = sanitize_job_text(question, 512)
    q_toks = _qtoks(q_clean)
    if not q_toks:
        return {"answer": "I do not have that", "citations": [], "refused": True}

    candidates: list[tuple[int, str, str]] = []

    # 1. Approved profile_facts ONLY (never proposed/rejected/deleted!)
    for r in conn.execute("SELECT fact_id, fact_key, value_json FROM profile_facts WHERE status = 'approved'").fetchall():
        txt = f"{r['fact_key']}: {r['value_json']}"
        score = len(q_toks & _qtoks(txt))
        if score > 0:
            candidates.append((score, f"fact:{r['fact_id']}", sanitize_header_text(txt, 220)))

    # 2. Mail signals (untrusted, short extracted fields only)
    for r in conn.execute("SELECT signal_id, category, title_sanitized, company_sanitized, deadline_date FROM mail_signals WHERE status != 'dismissed'").fetchall():
        txt = f"{r['category']} {r['title_sanitized']} {r['company_sanitized']} {r['deadline_date']}".strip()
        score = len(q_toks & _qtoks(txt))
        if score > 0:
            candidates.append((score, f"signal:{r['signal_id']}", sanitize_header_text(txt, 220)))

    # 3. Jobs (non-expired)
    for r in conn.execute("SELECT job_id, title, company, location, status FROM jobs WHERE status != 'expired'").fetchall():
        txt = f"{r['title']} at {r['company']} ({r['location']}) [{r['status']}]"
        score = len(q_toks & _qtoks(txt))
        if score > 0:
            candidates.append((score, f"job:{r['job_id']}", sanitize_header_text(txt, 220)))

    # 4. Contact interactions
    for r in conn.execute("SELECT interaction_id, channel_key, direction, summary_short, occurred_at FROM contact_interactions").fetchall():
        txt = f"{r['channel_key']} {r['direction']} {r['summary_short']} {r['occurred_at']}".strip()
        score = len(q_toks & _qtoks(txt))
        if score > 0:
            candidates.append((score, f"interaction:{r['interaction_id']}", sanitize_header_text(txt, 220)))

    # Require minimum lexical hit to avoid hallucinated matches on unrelated questions
    candidates = [c for c in candidates if c[0] >= 1 and (len(q_toks) <= 2 or c[0] >= 2)]
    candidates.sort(key=lambda x: x[0], reverse=True)
    top = candidates[:3]

    if not top:
        if log_question:
            conn.execute(
                "INSERT INTO ask_log (ask_id, question_sanitized, cited_ids_json, refused, created_at) VALUES (?, ?, '[]', 1, ?)",
                (str(uuid.uuid4()), q_clean, utc_now_iso()),
            )
        return {"answer": "I do not have that", "citations": [], "refused": True}

    cites = [c[1] for c in top]
    sentences = [f"{c[2]} [{c[1]}]." for c in top]
    if log_question:
        conn.execute(
            "INSERT INTO ask_log (ask_id, question_sanitized, cited_ids_json, refused, created_at) VALUES (?, ?, ?, 0, ?)",
            (str(uuid.uuid4()), q_clean, json.dumps(cites), utc_now_iso()),
        )
    return {"answer": " ".join(sentences), "citations": cites, "refused": False}
