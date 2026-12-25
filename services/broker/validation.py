"""Strict input validation, canonical action hashing, and state-machine transition rules."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

_CTRL_AND_BIDI_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069\u200b-\u200f]+")

SEND_EMAIL_REQUIRED_KEYS = frozenset({"from", "to", "subject", "body"})
SEND_EMAIL_OPTIONAL_KEYS = frozenset({"cc", "bcc", "reply_to", "in_reply_to", "references", "thread_id", "rfc_message_id"})
SEND_EMAIL_ALL_KEYS = SEND_EMAIL_REQUIRED_KEYS | SEND_EMAIL_OPTIONAL_KEYS


def normalize_body_for_hash(body: str) -> str:
    """Normalize CRLF and trailing whitespace so sent-mail SHA-256 matches Gmail."""
    s = (body or "").replace("\r\n", "\n").replace("\r", "\n")
    lines = [ln.rstrip() for ln in s.split("\n")]
    return "\n".join(lines).strip()


def compute_body_sha256(body: str) -> str:
    return hashlib.sha256(normalize_body_for_hash(body).encode("utf-8")).hexdigest()


def sanitize_header_text(val: Any, max_len: int = 256) -> str:
    s = "" if val is None else str(val)
    s = _CTRL_AND_BIDI_RE.sub(" ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len].rstrip() if len(s) > max_len else s


def canonical_send_envelope(content: dict[str, Any]) -> dict[str, Any]:
    """Canonical 10-field email envelope + normalized body_sha256 (excludes rfc_message_id — Gmail rewrites it)."""
    body = str(content.get("body") or "")
    return {
        "from": str(content.get("from") or "").strip(),
        "to": str(content.get("to") or "").strip(),
        "cc": str(content.get("cc") or "").strip(),
        "bcc": str(content.get("bcc") or "").strip(),
        "reply_to": str(content.get("reply_to") or "").strip(),
        "subject": sanitize_header_text(content.get("subject") or "", max_len=256),
        "body": body,
        "body_sha256": compute_body_sha256(body),
        "in_reply_to": str(content.get("in_reply_to") or "").strip(),
        "references": str(content.get("references") or "").strip(),
        "thread_id": str(content.get("thread_id") or "").strip(),
    }

ALLOWED_ACTION_TYPES = frozenset(
    {"send_email", "send_message", "submit_application", "publish_post", "mock_email"}
)

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "proposed": frozenset({"pending_approval", "cancelled"}),
    "pending_approval": frozenset({"approved", "rejected", "cancelled", "expired"}),
    "approved": frozenset({"executing", "expired", "revoked"}),
    "rejected": frozenset(),
    "cancelled": frozenset(),
    "expired": frozenset(),
    "revoked": frozenset(),
    "executing": frozenset({"succeeded", "failed_definitive", "uncertain"}),
    "succeeded": frozenset(),
    "failed_definitive": frozenset(),
    "uncertain": frozenset({"succeeded", "failed_definitive", "uncertain"}),
}


class ValidationError(ValueError):
    """Raised when a JSON payload violates strict schema rules (maps to HTTP 422)."""


def require_exact_keys(obj: Any, required: set[str], optional: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValidationError("JSON body must be an object.")
    opt = optional or set()
    allowed = required | opt
    extra = set(obj.keys()) - allowed
    if extra:
        raise ValidationError(f"Unknown field(s) forbidden: {sorted(extra)}")
    missing = required - set(obj.keys())
    if missing:
        raise ValidationError(f"Missing required field(s): {sorted(missing)}")
    return obj


def require_str(obj: dict[str, Any], key: str, *, min_len: int = 1, max_len: int = 4096) -> str:
    val = obj.get(key)
    if not isinstance(val, str):
        raise ValidationError(f"Field '{key}' must be a string.")
    if len(val) < min_len or len(val) > max_len:
        raise ValidationError(f"Field '{key}' length must be between {min_len} and {max_len}.")
    return val


def validate_attachments(val: Any) -> list[dict[str, Any]]:
    if val is None:
        return []
    if not isinstance(val, list):
        raise ValidationError("Field 'attachments' must be a list.")
    if len(val) > 10:
        raise ValidationError("At most 10 attachments permitted.")
    normalized: list[dict[str, Any]] = []
    for item in val:
        a = require_exact_keys(item, {"name", "size_bytes", "sha256"})
        name = require_str(a, "name", max_len=256)
        size_bytes = a["size_bytes"]
        if not isinstance(size_bytes, int) or isinstance(size_bytes, bool) or size_bytes < 0 or size_bytes > 50_000_000:
            raise ValidationError("Attachment 'size_bytes' must be a non-negative integer <= 50MB.")
        sha = require_str(a, "sha256", min_len=64, max_len=64).lower()
        if any(c not in "0123456789abcdef" for c in sha):
            raise ValidationError("Attachment 'sha256' must be 64 hex characters.")
        normalized.append({"name": name, "size_bytes": size_bytes, "sha256": sha})
    return normalized


def validate_action_proposal(obj: Any) -> dict[str, Any]:
    d = require_exact_keys(
        obj,
        {"idempotency_key", "action_type", "target_destination", "content", "provenance"},
        {"attachments", "ttl_seconds"},
    )
    idem = require_str(d, "idempotency_key", min_len=4, max_len=128)
    action_type = require_str(d, "action_type", max_len=64)
    if action_type not in ALLOWED_ACTION_TYPES:
        raise ValidationError(f"Unsupported action_type: {action_type}")
    dest = require_str(d, "target_destination", max_len=512)
    content = d["content"]
    if not isinstance(content, dict):
        raise ValidationError("Field 'content' must be a JSON object.")
    content_str = canonical_json(content)
    if len(content_str) > 32768:
        raise ValidationError("Field 'content' exceeds 32KB serialized limit.")
    provenance = require_str(d, "provenance", max_len=1024)
    attachments = validate_attachments(d.get("attachments", []))
    if action_type == "send_email":
        if attachments:
            raise ValidationError("v1 send_email is text-only: outbound attachments are forbidden.")
        require_exact_keys(content, set(SEND_EMAIL_REQUIRED_KEYS), set(SEND_EMAIL_OPTIONAL_KEYS))
        for k in ("from", "to", "subject", "body"):
            require_str(content, k, min_len=1, max_len=32768 if k == "body" else 512)
        for k in SEND_EMAIL_OPTIONAL_KEYS:
            if k in content and not isinstance(content[k], str):
                raise ValidationError(f"Send field '{k}' must be a string.")
        # rfc_message_id is accepted optionally for compatibility but NOT bound into action_hash (Gmail rewrites it).
        content = canonical_send_envelope(content)
    ttl = d.get("ttl_seconds", 86400)
    if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 1 or ttl > 604800:
        raise ValidationError("Field 'ttl_seconds' must be an integer between 1 and 604800.")
    return {
        "idempotency_key": idem,
        "action_type": action_type,
        "target_destination": dest,
        "content": content,
        "attachments": attachments,
        "provenance": provenance,
        "ttl_seconds": ttl,
    }


def validate_fact_proposal(obj: Any) -> dict[str, Any]:
    d = require_exact_keys(
        obj,
        {"fact_key", "value", "provenance"},
        {"source_trust", "confidence", "uncertainty", "source_ref"},
    )
    fact_key = require_str(d, "fact_key", min_len=2, max_len=128)
    provenance = require_str(d, "provenance", max_len=1024)
    val_json = canonical_json(d["value"])
    if len(val_json) > 16384:
        raise ValidationError("Field 'value' exceeds 16KB serialized limit.")
    source_trust = str(d.get("source_trust") or "email_derived").strip()
    if source_trust not in ("user_typed", "email_derived", "web"):
        raise ValidationError(f"Invalid source_trust: {source_trust}")
    conf_raw = d.get("confidence", 0.7)
    if isinstance(conf_raw, bool) or not isinstance(conf_raw, (int, float)) or not (0.0 <= float(conf_raw) <= 1.0):
        raise ValidationError("Field 'confidence' must be a number in [0.0, 1.0].")
    uncertainty = sanitize_header_text(d.get("uncertainty", ""), max_len=500)
    source_ref = sanitize_header_text(d.get("source_ref", provenance), max_len=256)
    return {
        "fact_key": fact_key,
        "value_json": val_json,
        "provenance": provenance,
        "source_trust": source_trust,
        "confidence": float(conf_raw),
        "uncertainty": uncertainty,
        "source_ref": source_ref,
    }


def validate_decision(obj: Any) -> dict[str, Any]:
    d = require_exact_keys(obj, {"decision", "action_hash"}, {"decided_by"})
    decision = require_str(d, "decision", max_len=16)
    if decision not in ("approved", "rejected"):
        raise ValidationError("Field 'decision' must be 'approved' or 'rejected'.")
    action_hash = require_str(d, "action_hash", min_len=64, max_len=64).lower()
    decided_by = require_str(d, "decided_by", max_len=128) if "decided_by" in d else "console-user"
    return {"decision": decision, "action_hash": action_hash, "decided_by": decided_by}


def validate_execute(obj: Any) -> dict[str, Any]:
    d = require_exact_keys(obj, {"approval_id"}, {"mock_mode"})
    approval_id = require_str(d, "approval_id", min_len=8, max_len=128)
    mock_mode = require_str(d, "mock_mode", max_len=32) if "mock_mode" in d else "normal"
    if mock_mode not in ("normal", "timeout_after_send", "timeout_before_send", "crash_executing"):
        raise ValidationError(f"Unsupported mock_mode: {mock_mode}")
    return {"approval_id": approval_id, "mock_mode": mock_mode}


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_action_hash(
    action_type: str,
    target_destination: str,
    content: dict[str, Any],
    attachments: list[dict[str, Any]],
) -> str:
    bound_content = canonical_send_envelope(content) if action_type == "send_email" else content
    envelope = {
        "action_type": action_type,
        "attachments": sorted(attachments, key=lambda x: (x["name"], x["sha256"])),
        "content": bound_content,
        "target_destination": target_destination,
    }
    return hashlib.sha256(canonical_json(envelope).encode("utf-8")).hexdigest()


def validate_email_ingest(obj: Any) -> dict[str, Any]:
    required = {
        "message_id",
        "thread_id",
        "sender_addr",
        "received_ts",
        "subject_sanitized",
        "body_sha256",
    }
    optional = {
        "rfc_message_id",
        "sender_display",
        "recipient_addrs",
        "labels",
        "snippet_sanitized",
        "attachment_meta",
        "has_attachments",
        "extraction_status",
        "classification",
        "priority_score",
        "is_important",
        "summary_short",
        "uncertainty",
        "action_required",
        "entities",
        "body_text",
    }
    # Explicitly forbids raw_body, raw_html, raw_mime via require_exact_keys!
    d = require_exact_keys(obj, required, optional)
    mid = require_str(d, "message_id", min_len=1, max_len=128)
    tid = require_str(d, "thread_id", min_len=1, max_len=128)
    bsha = require_str(d, "body_sha256", min_len=64, max_len=64).lower()
    if any(c not in "0123456789abcdef" for c in bsha):
        raise ValidationError("body_sha256 must be 64 hex chars.")
    ext_status = str(d.get("extraction_status") or "pending")
    if ext_status not in ("pending", "pre_classified", "validated", "rejected", "worker_error"):
        raise ValidationError(f"Invalid extraction_status: {ext_status}")
    att_meta = d.get("attachment_meta") or []
    if not isinstance(att_meta, list) or len(att_meta) > 10:
        raise ValidationError("attachment_meta must be a list of <= 10 entries.")
    clean_atts = []
    for a in att_meta:
        am = require_exact_keys(a, {"name", "mime_type", "size_bytes", "sha256"})
        clean_atts.append({
            "name": sanitize_header_text(am["name"], max_len=256),
            "mime_type": sanitize_header_text(am["mime_type"], max_len=128),
            "size_bytes": int(am["size_bytes"]),
            "sha256": require_str(am, "sha256", min_len=64, max_len=64).lower(),
        })
    entities = d.get("entities") or {}
    if not isinstance(entities, dict):
        raise ValidationError("entities must be an object.")
    return {
        "message_id": mid,
        "thread_id": tid,
        "rfc_message_id": sanitize_header_text(d.get("rfc_message_id", ""), max_len=256),
        "sender_addr": sanitize_header_text(d["sender_addr"], max_len=256).lower(),
        "sender_display": sanitize_header_text(d.get("sender_display", ""), max_len=128),
        "recipient_addrs": sanitize_header_text(d.get("recipient_addrs", ""), max_len=512),
        "received_ts": require_str(d, "received_ts", min_len=4, max_len=64),
        "labels": [sanitize_header_text(x, 64) for x in (d.get("labels") or [])[:20]],
        "subject_sanitized": sanitize_header_text(d["subject_sanitized"], max_len=256),
        "snippet_sanitized": sanitize_header_text(d.get("snippet_sanitized", ""), max_len=240),
        "attachment_meta": clean_atts,
        "has_attachments": bool(d.get("has_attachments") or clean_atts),
        "body_sha256": bsha,
        "extraction_status": ext_status,
        "classification": sanitize_header_text(d.get("classification", "other"), max_len=64),
        "priority_score": max(0.0, min(1.0, float(d.get("priority_score") or 0.0))),
        "is_important": bool(d.get("is_important", False)),
        "summary_short": sanitize_header_text(d.get("summary_short", ""), max_len=500),
        "uncertainty": sanitize_header_text(d.get("uncertainty", ""), max_len=500),
        "action_required": bool(d.get("action_required", False)),
        "entities": {str(k)[:64]: sanitize_header_text(v, 200) for k, v in entities.items() if v is not None},
        "body_text": str(d.get("body_text") or "").replace("\x00", "")[:32768],
    }


def validate_reconcile_result(obj: Any) -> dict[str, Any]:
    d = require_exact_keys(obj, {"action_id", "execution_id", "outcome"}, {"match_mode", "gmail_message_id"})
    outcome = require_str(d, "outcome", max_len=32)
    if outcome not in ("confirmed_sent", "confirmed_absent", "still_uncertain"):
        raise ValidationError(f"Invalid reconcile outcome: {outcome}")
    return {
        "action_id": require_str(d, "action_id", min_len=8, max_len=128),
        "execution_id": require_str(d, "execution_id", min_len=8, max_len=128),
        "outcome": outcome,
        "match_mode": sanitize_header_text(d.get("match_mode", ""), max_len=64),
        "gmail_message_id": sanitize_header_text(d.get("gmail_message_id", ""), max_len=128),
    }


def validate_alert(obj: Any) -> dict[str, str]:
    d = require_exact_keys(obj, {"alert_type", "severity", "detail_redacted"})
    at = require_str(d, "alert_type", max_len=32)
    if at not in ("sync_failure", "quota_exhausted", "auth_revoked", "token_scope_error", "history_expired", "mailbox_mismatch"):
        raise ValidationError(f"Invalid alert_type: {at}")
    sev = require_str(d, "severity", max_len=16)
    if sev not in ("info", "warning", "critical"):
        raise ValidationError(f"Invalid severity: {sev}")
    return {"alert_type": at, "severity": sev, "detail_redacted": sanitize_header_text(d["detail_redacted"], max_len=500)}


def assert_transition(current_state: str, next_state: str) -> None:
    allowed = ALLOWED_TRANSITIONS.get(current_state, frozenset())
    if next_state not in allowed:
        raise ValidationError(f"Illegal state transition: {current_state} -> {next_state}")
