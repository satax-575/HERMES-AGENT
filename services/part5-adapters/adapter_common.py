"""Shared HMAC order verification, kill-switch gate, and schedule-window check for Part 5 adapters."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any


def canonical_order_json(order: dict[str, Any]) -> str:
    return json.dumps(order, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_order(hmac_key: str, order: dict[str, Any]) -> str:
    return hmac.new(hmac_key.encode("utf-8"), canonical_order_json(order).encode("utf-8"), hashlib.sha256).hexdigest()


def verify_publish_order(
    *,
    hmac_key: str,
    signature: str,
    order: dict[str, Any],
    env_enabled: bool,
    db_kill_switch_enabled: bool,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Fail-closed verification used by both LinkedIn and Instagram executors."""
    if not env_enabled or not db_kill_switch_enabled:
        return {"ok": False, "code": 403, "reason": "publish_kill_switch_off"}
    if not signature:
        return {"ok": False, "code": 403, "reason": "missing_hmac_signature"}
    expected = sign_order(hmac_key, order)
    if not hmac.compare_digest(expected, signature.lower()):
        return {"ok": False, "code": 403, "reason": "invalid_hmac_signature"}
    if not order.get("approval_id"):
        return {"ok": False, "code": 403, "reason": "missing_approval_id"}

    if "target_destination" in order:
        envelope = {
            "action_type": str(order.get("action_type") or "publish_post"),
            "attachments": sorted(
                list(order.get("attachments") or []),
                key=lambda x: (str(x.get("name") or ""), str(x.get("sha256") or "")),
            ),
            "content": order.get("content") or {},
            "target_destination": str(order.get("target_destination") or ""),
        }
        payload_hash = hashlib.sha256(canonical_order_json(envelope).encode("utf-8")).hexdigest()
    else:
        payload_hash = hashlib.sha256(canonical_order_json(order.get("content") or {}).encode("utf-8")).hexdigest()
    if payload_hash != str(order.get("action_hash") or "").lower():
        return {"ok": False, "code": 409, "reason": "action_hash_mismatch"}

    sched = order.get("schedule") or {}
    cur = now or datetime.now(timezone.utc)
    nb = sched.get("not_before")
    na = sched.get("not_after")
    if nb:
        nb_dt = datetime.fromisoformat(str(nb).replace("Z", "+00:00"))
        if cur < nb_dt:
            return {"ok": False, "code": 409, "reason": "schedule_window_not_open"}
    if na:
        na_dt = datetime.fromisoformat(str(na).replace("Z", "+00:00"))
        if cur > na_dt:
            return {"ok": False, "code": 409, "reason": "schedule_window_expired"}

    return {"ok": True, "code": 200, "reason": "verified"}
