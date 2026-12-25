"""Broker-side Instagram Layer B pull dispatcher (no internet, no Meta tokens).

Guarantees:
- Only approved, unexpired, unconsumed, hash-matching publish_post actions for
  'instagram:primary' whose schedule window is open can be claimed.
- Re-validates DB kill switch, linked draft grounding (approved profile_facts only),
  and daily publish_post cap inside BEGIN IMMEDIATE at dispatch time.
- Atomically stamps approvals.consumed_at and transitions to 'executing' so restarts
  or concurrent polls can never double-publish.
- Adapter must also call verify_instagram_order_approval() before touching Meta.
- 'uncertain' outcomes are NEVER blindly retried.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

IG_STAGING_DIR = os.environ.get("CAREEROS_IG_STAGING_DIR", "/data/ig_staging")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def has_staged_ig_jpeg(media_sha256: str) -> bool:
    sha = (media_sha256 or "").strip().lower()
    if not _HEX64_RE.fullmatch(sha):
        return False
    return os.path.isfile(os.path.join(IG_STAGING_DIR, f"{sha}.jpg"))


def delete_staged_ig_jpeg(media_sha256: str) -> None:
    sha = (media_sha256 or "").strip().lower()
    if not _HEX64_RE.fullmatch(sha):
        return
    p = os.path.join(IG_STAGING_DIR, f"{sha}.jpg")
    try:
        if os.path.isfile(p):
            os.unlink(p)
    except OSError:
        pass

from audit import append_audit
from part5 import (
    DEFAULT_PUBLISH_POST_CAP,
    PUBLISH_POST_HARD_CEILING,
    check_and_reserve_cap,
    finalize_cap_ledger,
    get_setting,
    local_day_str,
    validate_draft_grounding,
)
from schema import utc_now_iso
from validation import canonical_json, compute_action_hash, sanitize_header_text

VALID_IG_OUTCOMES = frozenset({"published", "failed_definitive", "uncertain"})


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def sign_ig_order(hmac_key: str, order: dict[str, Any]) -> str:
    msg = canonical_json(order).encode("utf-8")
    return hmac.new(hmac_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _publish_post_remaining(conn: sqlite3.Connection) -> tuple[int, int, int]:
    day = local_day_str()
    raw_cap = int(get_setting(conn, "publish_post_daily_cap", DEFAULT_PUBLISH_POST_CAP))
    cap = max(0, min(raw_cap, PUBLISH_POST_HARD_CEILING))
    used = int(
        conn.execute(
            "SELECT COUNT(*) FROM outbound_cap_ledger "
            "WHERE action_type = 'publish_post' AND local_day = ? "
            "AND state IN ('reserved', 'executing', 'succeeded', 'uncertain')",
            (day,),
        ).fetchone()[0]
    )
    return used, cap, max(0, cap - used)


def _schedule_window(content: dict[str, Any], draft_row: sqlite3.Row | None) -> dict[str, str]:
    sched = content.get("schedule") if isinstance(content.get("schedule"), dict) else {}
    nb = str(sched.get("not_before") or (draft_row["schedule_not_before"] if draft_row else "") or "").strip()
    na = str(sched.get("not_after") or (draft_row["schedule_not_after"] if draft_row else "") or "").strip()
    return {"not_before": nb, "not_after": na}


def claim_pending_instagram_order(
    conn: sqlite3.Connection,
    *,
    hmac_key: str,
    tombstone_key: str,
    now: datetime | None = None,
    extra_secrets: list[str] | None = None,
) -> dict[str, Any]:
    """Claim at most one due approved Instagram publish order inside BEGIN IMMEDIATE."""
    if not hmac_key or len(hmac_key) < 16:
        return {"order": None, "reason": "ig_hmac_key_not_configured"}

    ks_on = bool(get_setting(conn, "publish_enabled_instagram", False))
    if not ks_on:
        return {"order": None, "reason": "db_kill_switch_off", "db_kill_switch_enabled": False}

    mode = str(get_setting(conn, "instagram_mode", "mock") or "mock").strip().lower()
    if mode not in ("mock", "real"):
        mode = "mock"

    cur = now or datetime.now(timezone.utc)
    now_iso = cur.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    rows = conn.execute(
        """
        SELECT pa.action_id, pa.action_type, pa.target_destination, pa.content_json, pa.attachments_json,
               pa.action_hash, pa.status AS action_status, pa.expires_at AS action_expires_at,
               ap.approval_id, ap.action_hash AS approval_hash, ap.decision, ap.decided_by,
               ap.decided_at, ap.expires_at AS approval_expires_at, ap.consumed_at
        FROM proposed_actions pa
        JOIN approvals ap ON ap.action_id = pa.action_id
        WHERE pa.action_type = 'publish_post'
          AND pa.target_destination = 'instagram:primary'
          AND pa.status = 'approved'
          AND ap.decision = 'approved'
          AND ap.consumed_at IS NULL
        ORDER BY pa.created_at ASC
        LIMIT 25
        """
    ).fetchall()

    skipped: list[dict[str, str]] = []
    for row in rows:
        action_id = str(row["action_id"])
        approval_id = str(row["approval_id"])

        # 1. Expiry check (action + approval)
        try:
            if cur >= _parse_iso(row["approval_expires_at"]) or cur >= _parse_iso(row["action_expires_at"]):
                conn.execute("UPDATE proposed_actions SET status = 'expired', updated_at = ? WHERE action_id = ?", (now_iso, action_id))
                append_audit(conn, actor="ig-dispatcher", event_type="exec_denied_expired", entity_type="action", entity_id=action_id, payload={"approval_id": approval_id}, extra_secrets=extra_secrets)
                skipped.append({"action_id": action_id, "reason": "approval_expired"})
                continue
        except Exception:
            skipped.append({"action_id": action_id, "reason": "invalid_expiry"})
            continue

        # 2. Hash binding check
        try:
            content_obj = json.loads(row["content_json"])
            attachments_obj = json.loads(row["attachments_json"])
        except Exception:
            skipped.append({"action_id": action_id, "reason": "corrupt_payload"})
            continue

        live_hash = compute_action_hash(row["action_type"], row["target_destination"], content_obj, attachments_obj)
        if live_hash != str(row["approval_hash"]) or live_hash != str(row["action_hash"]):
            append_audit(
                conn,
                actor="ig-dispatcher",
                event_type="exec_denied_tampered",
                entity_type="action",
                entity_id=action_id,
                payload={"approval_hash": str(row["approval_hash"])[:16], "live_hash": live_hash[:16]},
                extra_secrets=extra_secrets,
            )
            skipped.append({"action_id": action_id, "reason": "action_hash_mismatch"})
            continue

        # 2b. Never consume or fail manual/local-only posts in real API mode unless a public HTTPS media_url
        #     OR a verified staged JPEG exists for temporary GitHub Pages hosting.
        live_media_url = str(content_obj.get("media_url") or "").strip()
        live_media_sha = str(content_obj.get("media_sha256") or "").strip().lower()
        staged_ready = has_staged_ig_jpeg(live_media_sha)
        if mode == "real" and not live_media_url.lower().startswith("https://") and not staged_ready:
            skipped.append({"action_id": action_id, "reason": "manual_post_no_public_media_url"})
            continue

        # 3. Schedule window check
        dr_row = conn.execute(
            "SELECT draft_id, segments_json, schedule_not_before, schedule_not_after FROM drafts WHERE action_id = ?",
            (action_id,),
        ).fetchone()
        sched = _schedule_window(content_obj, dr_row)
        if sched["not_before"]:
            try:
                if cur < _parse_iso(sched["not_before"]):
                    skipped.append({"action_id": action_id, "reason": "schedule_window_not_open"})
                    continue
            except Exception:
                skipped.append({"action_id": action_id, "reason": "invalid_not_before"})
                continue
        if sched["not_after"]:
            try:
                if cur > _parse_iso(sched["not_after"]):
                    conn.execute("UPDATE proposed_actions SET status = 'expired', updated_at = ? WHERE action_id = ?", (now_iso, action_id))
                    append_audit(conn, actor="ig-dispatcher", event_type="exec_denied_expired", entity_type="action", entity_id=action_id, payload={"approval_id": approval_id, "reason": "schedule_window_expired"}, extra_secrets=extra_secrets)
                    skipped.append({"action_id": action_id, "reason": "schedule_window_expired"})
                    continue
            except Exception:
                skipped.append({"action_id": action_id, "reason": "invalid_not_after"})
                continue

        # 4. Re-validate linked draft grounding against currently approved profile_facts
        if dr_row:
            try:
                segs = json.loads(dr_row["segments_json"] or "[]")
            except Exception:
                segs = []
            if segs:
                gv = validate_draft_grounding(conn, segs)
                if not gv["valid"]:
                    append_audit(
                        conn,
                        actor="ig-dispatcher",
                        event_type="exec_denied_grounding_stale",
                        entity_type="action",
                        entity_id=action_id,
                        payload={"draft_id": str(dr_row["draft_id"]), "errors": gv["errors"][:5]},
                        extra_secrets=extra_secrets,
                    )
                    skipped.append({"action_id": action_id, "reason": "grounding_stale"})
                    continue

        # 5. Re-check & consume daily publish_post cap inside BEGIN IMMEDIATE
        cap_chk = check_and_reserve_cap(
            conn,
            tombstone_key,
            action_id=action_id,
            action_type="publish_post",
            recipient="",
            channel_key="instagram",
            is_thread_reply=False,
            mode="consume",
        )
        if not cap_chk["allowed"]:
            append_audit(
                conn,
                actor="ig-dispatcher",
                event_type="exec_denied_cap",
                entity_type="action",
                entity_id=action_id,
                payload={"reason": cap_chk["reason"]},
                extra_secrets=extra_secrets,
            )
            skipped.append({"action_id": action_id, "reason": cap_chk["reason"]})
            continue

        # 6. Atomically consume approval and mark executing (prevents double-publish on restart)
        exec_id = str(uuid.uuid4())
        conn.execute("UPDATE approvals SET consumed_at = ? WHERE approval_id = ?", (now_iso, approval_id))
        conn.execute("UPDATE proposed_actions SET status = 'executing', updated_at = ? WHERE action_id = ?", (now_iso, action_id))
        conn.execute(
            "INSERT INTO action_executions (execution_id, action_id, approval_id, state, started_at) VALUES (?, ?, ?, 'executing', ?)",
            (exec_id, action_id, approval_id, now_iso),
        )
        append_audit(
            conn,
            actor="ig-dispatcher",
            event_type="ig_order_dispatched",
            entity_type="action",
            entity_id=action_id,
            payload={"execution_id": exec_id, "approval_id": approval_id, "action_hash": live_hash, "mode": mode},
            extra_secrets=extra_secrets,
        )

        # Include this executing post as 1 remaining slot allowed for adapter quota check
        used_now, cap_now, rem_after = _publish_post_remaining(conn)
        broker_daily_remaining = max(1, rem_after + 1)

        order = {
            "action_hash": live_hash,
            "action_id": action_id,
            "action_type": "publish_post",
            "approval_id": approval_id,
            "attachments": attachments_obj,
            "content": content_obj,
            "execution_id": exec_id,
            "mode": mode,
            "schedule": sched,
            "target_destination": str(row["target_destination"]),
        }
        sig = sign_ig_order(hmac_key, order)
        approval_record = {
            "approval_id": approval_id,
            "action_id": action_id,
            "action_hash": live_hash,
            "decision": str(row["decision"]),
            "decided_by": str(row["decided_by"]),
            "decided_at": str(row["decided_at"]),
            "expires_at": str(row["approval_expires_at"]),
            "consumed_at": now_iso,
        }
        return {
            "order": order,
            "signature": sig,
            "approval_record": approval_record,
            "mode": mode,
            "db_kill_switch_enabled": True,
            "broker_daily_remaining": broker_daily_remaining,
            "broker_cap_used": used_now,
            "broker_cap_limit": cap_now,
            "staged_media": bool(staged_ready and not live_media_url.lower().startswith("https://")),
            "staged_sha256": live_media_sha if (staged_ready and not live_media_url.lower().startswith("https://")) else "",
            "skipped": skipped,
        }

    return {"order": None, "reason": "no_due_orders", "db_kill_switch_enabled": True, "skipped": skipped}


def verify_instagram_order_approval(
    conn: sqlite3.Connection,
    *,
    execution_id: str,
    action_id: str,
    approval_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Read-only broker approval-record verification called by the adapter immediately before Meta publish."""
    ks_on = bool(get_setting(conn, "publish_enabled_instagram", False))
    if not ks_on:
        return {"ok": False, "code": 403, "reason": "db_kill_switch_off", "db_kill_switch_enabled": False}

    ex = conn.execute(
        "SELECT execution_id, action_id, approval_id, state FROM action_executions WHERE execution_id = ?",
        (execution_id,),
    ).fetchone()
    if not ex or str(ex["action_id"]) != action_id or str(ex["approval_id"]) != approval_id:
        return {"ok": False, "code": 404, "reason": "execution_not_found"}
    if str(ex["state"]) != "executing":
        return {"ok": False, "code": 409, "reason": f"execution_not_executing:{ex['state']}"}

    ap = conn.execute(
        "SELECT approval_id, action_id, action_hash, decision, decided_by, decided_at, expires_at, consumed_at FROM approvals WHERE approval_id = ?",
        (approval_id,),
    ).fetchone()
    if not ap or str(ap["action_id"]) != action_id:
        return {"ok": False, "code": 404, "reason": "approval_not_found"}
    if str(ap["decision"]) != "approved":
        return {"ok": False, "code": 403, "reason": "approval_not_approved"}
    if not ap["consumed_at"]:
        return {"ok": False, "code": 409, "reason": "approval_not_claimed"}

    ac = conn.execute(
        "SELECT action_id, action_type, target_destination, content_json, attachments_json, action_hash, status, expires_at FROM proposed_actions WHERE action_id = ?",
        (action_id,),
    ).fetchone()
    if not ac:
        return {"ok": False, "code": 404, "reason": "action_not_found"}
    if str(ac["status"]) != "executing":
        return {"ok": False, "code": 409, "reason": f"action_not_executing:{ac['status']}"}

    cur = now or datetime.now(timezone.utc)
    try:
        if cur >= _parse_iso(ap["expires_at"]) or cur >= _parse_iso(ac["expires_at"]):
            return {"ok": False, "code": 409, "reason": "approval_expired"}
    except Exception:
        return {"ok": False, "code": 409, "reason": "invalid_expiry"}

    live_hash = compute_action_hash(
        ac["action_type"],
        ac["target_destination"],
        json.loads(ac["content_json"]),
        json.loads(ac["attachments_json"]),
    )
    if live_hash != str(ap["action_hash"]) or live_hash != str(ac["action_hash"]):
        return {"ok": False, "code": 409, "reason": "action_hash_mismatch"}

    dr_row = conn.execute("SELECT segments_json FROM drafts WHERE action_id = ?", (action_id,)).fetchone()
    if dr_row:
        segs = json.loads(dr_row["segments_json"] or "[]")
        if segs:
            gv = validate_draft_grounding(conn, segs)
            if not gv["valid"]:
                return {"ok": False, "code": 409, "reason": "grounding_stale"}

    _, _, rem_after = _publish_post_remaining(conn)
    mode = str(get_setting(conn, "instagram_mode", "mock") or "mock").strip().lower()
    return {
        "ok": True,
        "code": 200,
        "approval_id": approval_id,
        "action_id": action_id,
        "action_hash": live_hash,
        "decision": str(ap["decision"]),
        "decided_by": str(ap["decided_by"]),
        "decided_at": str(ap["decided_at"]),
        "expires_at": str(ap["expires_at"]),
        "consumed_at": str(ap["consumed_at"]),
        "db_kill_switch_enabled": True,
        "mode": mode if mode in ("mock", "real") else "mock",
        "broker_daily_remaining": max(1, rem_after + 1),
    }


def record_instagram_order_result(
    conn: sqlite3.Connection,
    *,
    execution_id: str,
    action_id: str,
    approval_id: str,
    outcome: str,
    container_id: str = "",
    external_ref: str = "",
    error_redacted: str = "",
    quota_remaining: int | None = None,
    token_expiry: dict[str, Any] | None = None,
    extra_secrets: list[str] | None = None,
) -> dict[str, Any]:
    """Record terminal outcome from Instagram executor. Never re-queues uncertain."""
    out = str(outcome or "").strip().lower()
    if out not in VALID_IG_OUTCOMES:
        raise ValueError(f"Unsupported Instagram outcome: {out}")

    ex = conn.execute(
        "SELECT execution_id, action_id, approval_id, state FROM action_executions WHERE execution_id = ?",
        (execution_id,),
    ).fetchone()
    if not ex or str(ex["action_id"]) != action_id:
        return {"ok": False, "code": 404, "reason": "execution_not_found"}

    cur_state = str(ex["state"])
    if cur_state in ("succeeded", "failed_definitive", "uncertain"):
        # Idempotent acknowledgment; never overwrite terminal state or retry.
        return {"ok": True, "deduplicated": True, "execution_id": execution_id, "state": cur_state}

    fin_state = "succeeded" if out == "published" else out
    now_iso = utc_now_iso()
    safe_ref = sanitize_header_text(external_ref or "", 128) or None
    safe_err = sanitize_header_text(error_redacted or "", 400) or None

    conn.execute(
        "UPDATE action_executions SET state = ?, external_ref = ?, finished_at = ?, last_error = ? WHERE execution_id = ?",
        (fin_state, safe_ref, now_iso, safe_err, execution_id),
    )
    conn.execute(
        "UPDATE proposed_actions SET status = ?, updated_at = ? WHERE action_id = ?",
        (fin_state, now_iso, action_id),
    )
    finalize_cap_ledger(conn, action_id, fin_state)

    if fin_state == "succeeded":
        conn.execute("UPDATE drafts SET status = 'published', updated_at = ? WHERE action_id = ?", (now_iso, action_id))
        conn_st = "connected"
        conn_err = ""
        if isinstance(token_expiry, dict) and token_expiry.get("warning"):
            conn_err = f"token_expiring_soon ({token_expiry.get('days_remaining')}d)"
    else:
        conn_st = "token_expired" if (safe_err and "token_expired" in safe_err.lower()) else "publish_error"
        conn_err = f"{fin_state}: {safe_err or 'unknown'}"

    mode = str(get_setting(conn, "instagram_mode", "mock") or "mock").strip().lower()
    conn.execute(
        "UPDATE instagram_connections SET mode = ?, status = ?, last_checked_at = ?, last_error_redacted = ? WHERE conn_id = 'primary'",
        (mode if mode in ("mock", "real") else "mock", conn_st, now_iso, sanitize_header_text(conn_err, 300)),
    )
    append_audit(
        conn,
        actor="ig-adapter",
        event_type=f"ig_execution_{fin_state}",
        entity_type="action",
        entity_id=action_id,
        payload={
            "execution_id": execution_id,
            "approval_id": approval_id,
            "outcome": out,
            "container_id": sanitize_header_text(container_id, 128),
            "external_ref": safe_ref or "",
            "error": safe_err or "",
            "quota_remaining": quota_remaining,
        },
        extra_secrets=extra_secrets,
    )
    return {"ok": True, "deduplicated": False, "execution_id": execution_id, "state": fin_state, "external_ref": safe_ref}
