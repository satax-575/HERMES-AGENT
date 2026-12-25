"""Local Gmail classification evaluation (Part 2.8, metadata-only labels).

Stores ONLY message_id -> {important, category, labeled_at} in settings key
'email_eval_labels_v1'. Never stores raw email bodies, HTML, or subjects.
Computes TP, FP, FN, TN, precision, recall, and F1 strictly locally against
stored broker classifications in email_messages.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

EVAL_SETTINGS_KEY = "email_eval_labels_v1"
VALID_EVAL_CATEGORIES = frozenset(
    {"recruiter", "interview", "job_alert", "newsletter", "application", "other"}
)
TARGET_TOTAL = 200
TARGET_IMPORTANT = 30
TARGET_RECALL = 0.90
TARGET_PRECISION = 0.60


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_eval_labels(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    row = conn.execute(
        "SELECT value_json FROM settings WHERE setting_key = ?",
        (EVAL_SETTINGS_KEY,),
    ).fetchone()
    if not row or not row["value_json"]:
        return {}
    try:
        data = json.loads(row["value_json"])
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_eval_labels(conn: sqlite3.Connection, labels: dict[str, dict[str, Any]]) -> None:
    now = _now_iso()
    conn.execute(
        "INSERT INTO settings (setting_key, value_json, updated_by, updated_at) VALUES (?, ?, 'console', ?) "
        "ON CONFLICT(setting_key) DO UPDATE SET value_json = excluded.value_json, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        (EVAL_SETTINGS_KEY, json.dumps(labels, sort_keys=True), now),
    )


def save_eval_label(
    conn: sqlite3.Connection,
    message_id: str,
    important: bool,
    category: str = "other",
) -> dict[str, Any]:
    mid = (message_id or "").strip()
    if not mid or len(mid) > 128:
        raise ValueError("Invalid message_id.")
    exists = conn.execute(
        "SELECT 1 FROM email_messages WHERE message_id = ?",
        (mid,),
    ).fetchone()
    if not exists:
        raise LookupError("Message not found in email_messages.")
    cat = (category or "other").strip().lower()
    if cat not in VALID_EVAL_CATEGORIES:
        raise ValueError(f"Invalid category '{cat}'.")
    labels = load_eval_labels(conn)
    entry = {
        "important": bool(important),
        "category": cat,
        "labeled_at": _now_iso(),
    }
    labels[mid] = entry
    _save_eval_labels(conn, labels)
    return {"message_id": mid, **entry, "total_labeled": len(labels)}


def clear_eval_labels(conn: sqlite3.Connection) -> dict[str, Any]:
    labels = load_eval_labels(conn)
    count = len(labels)
    conn.execute("DELETE FROM settings WHERE setting_key = ?", (EVAL_SETTINGS_KEY,))
    return {"cleared": count, "cleared_at": _now_iso()}


def compute_eval_metrics(conn: sqlite3.Connection, limit: int = 100) -> dict[str, Any]:
    labels = load_eval_labels(conn)
    rows = conn.execute(
        "SELECT message_id, sender_addr, sender_display, subject_sanitized, received_ts, "
        "classification, is_important, priority_score, extraction_status, body_sha256 "
        "FROM email_messages ORDER BY received_ts DESC LIMIT ?",
        (max(1, min(500, int(limit))),),
    ).fetchall()

    # Build lookup over all labeled messages present in email_messages for exact metrics
    tp = fp = fn = tn = 0
    labeled_important = 0
    fn_by_category: dict[str, int] = {}
    if labels:
        placeholders = ",".join("?" for _ in labels)
        pred_rows = conn.execute(
            f"SELECT message_id, is_important, classification FROM email_messages "
            f"WHERE message_id IN ({placeholders})",
            tuple(labels.keys()),
        ).fetchall()
        for pr in pred_rows:
            mid = pr["message_id"]
            lbl = labels.get(mid)
            if not isinstance(lbl, dict):
                continue
            truth = bool(lbl.get("important"))
            pred = bool(pr["is_important"])
            if truth:
                labeled_important += 1
            if truth and pred:
                tp += 1
            elif (not truth) and pred:
                fp += 1
            elif truth and (not pred):
                fn += 1
                cat = str(lbl.get("category") or "other")
                fn_by_category[cat] = fn_by_category.get(cat, 0) + 1
            else:
                tn += 1

    labeled_total = tp + fp + fn + tn
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else None
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = 2.0 * precision * recall / (precision + recall)
    else:
        f1 = None

    items = []
    for r in rows:
        mid = r["message_id"]
        lbl = labels.get(mid) if isinstance(labels.get(mid), dict) else None
        items.append(
            {
                "message_id": mid,
                "sender_addr": r["sender_addr"],
                "sender_display": r["sender_display"],
                "subject_sanitized": r["subject_sanitized"],
                "received_ts": r["received_ts"],
                "classification": r["classification"],
                "is_important": bool(r["is_important"]),
                "extraction_status": r["extraction_status"],
                "label": lbl,
            }
        )

    meets_gate = bool(
        labeled_total >= TARGET_TOTAL
        and labeled_important >= TARGET_IMPORTANT
        and recall is not None
        and recall >= TARGET_RECALL
        and precision is not None
        and precision >= TARGET_PRECISION
    )

    return {
        "metrics": {
            "labeled_total": labeled_total,
            "labeled_important": labeled_important,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": round(precision, 4) if precision is not None else None,
            "recall": round(recall, 4) if recall is not None else None,
            "f1": round(f1, 4) if f1 is not None else None,
            "fn_by_category": fn_by_category,
            "targets": {
                "total": TARGET_TOTAL,
                "important": TARGET_IMPORTANT,
                "recall": TARGET_RECALL,
                "precision": TARGET_PRECISION,
            },
            "meets_gate_2_0": meets_gate,
            "labels_digest_sha256": hashlib.sha256(
                json.dumps(labels, sort_keys=True).encode("utf-8")
            ).hexdigest()[:16]
            if labels
            else "",
        },
        "items": items,
    }
