"""Append-only SHA-256 hash-chained audit trail with external daily anchor verification."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any

from validation import canonical_json

GENESIS_HASH = "0" * 64
ANCHOR_DIR = os.environ.get("CAREEROS_AUDIT_ANCHOR_DIR", "/audit-anchor")

_REDACT_PATTERNS = [
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{12,}", re.IGNORECASE),
    re.compile(r"(CAREEROS_INFERENCE_API_KEY|CAREEROS_BROKER_TOKEN|api_key|token|passphrase|secret)=([^\s,;\"']+)", re.IGNORECASE),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\$argon2id\$[^\s\"']+"),
]


def redact_value(value: Any, extra_secrets: list[str] | None = None) -> Any:
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if any(s in k.lower() for s in ("token", "secret", "passphrase", "password", "authorization", "api_key")):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_value(v, extra_secrets)
        return out
    if isinstance(value, list):
        return [redact_value(v, extra_secrets) for v in value]
    if isinstance(value, str):
        text = value
        for pat in _REDACT_PATTERNS:
            text = pat.sub("[REDACTED]", text)
        if extra_secrets:
            for s in extra_secrets:
                if s and len(s) >= 8:
                    text = text.replace(s, "[REDACTED]")
        return text
    return value


def _compute_event_hash(
    prev_hash: str,
    event_id: str,
    actor: str,
    event_type: str,
    entity_type: str,
    entity_id: str,
    payload_redacted: str,
    created_at: str,
) -> str:
    body = "|".join([prev_hash, event_id, actor, event_type, entity_type, entity_id, payload_redacted, created_at])
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def append_audit(
    conn: sqlite3.Connection,
    *,
    actor: str,
    event_type: str,
    entity_type: str,
    entity_id: str,
    payload: dict[str, Any] | None = None,
    extra_secrets: list[str] | None = None,
) -> dict[str, str]:
    row = conn.execute("SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
    prev_hash = row["event_hash"] if row else GENESIS_HASH
    event_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    payload_redacted = canonical_json(redact_value(payload or {}, extra_secrets))
    event_hash = _compute_event_hash(prev_hash, event_id, actor, event_type, entity_type, entity_id, payload_redacted, created_at)
    conn.execute(
        """
        INSERT INTO audit_events
            (event_id, actor, event_type, entity_type, entity_id, payload_redacted, prev_hash, event_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (event_id, actor, event_type, entity_type, entity_id, payload_redacted, prev_hash, event_hash, created_at),
    )
    return {"event_id": event_id, "prev_hash": prev_hash, "event_hash": event_hash, "created_at": created_at}


def write_daily_anchor(conn: sqlite3.Connection, anchor_dir: str = ANCHOR_DIR) -> dict[str, Any]:
    os.makedirs(anchor_dir, exist_ok=True)
    row = conn.execute("SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
    seq = int(row["seq"]) if row else 0
    head_hash = row["event_hash"] if row else GENESIS_HASH
    day = datetime.now(timezone.utc).strftime("%Y%m%d")
    path = os.path.join(anchor_dir, f"audit-head-{day}.sha256")
    record = f"{seq} {head_hash}\n"
    with open(path, "w", encoding="utf-8") as f:
        f.write(record)
    return {"anchor_file": path, "seq": seq, "head_hash": head_hash}


def verify_chain_and_anchors(conn: sqlite3.Connection, anchor_dir: str = ANCHOR_DIR) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT seq, event_id, actor, event_type, entity_type, entity_id, payload_redacted, prev_hash, event_hash, created_at "
        "FROM audit_events ORDER BY seq ASC"
    ).fetchall()
    prev = GENESIS_HASH
    by_seq: dict[int, str] = {0: GENESIS_HASH}
    for r in rows:
        if r["prev_hash"] != prev:
            return {"valid": False, "error": f"prev_hash mismatch at seq={r['seq']}", "count": len(rows)}
        expected = _compute_event_hash(
            r["prev_hash"],
            r["event_id"],
            r["actor"],
            r["event_type"],
            r["entity_type"],
            r["entity_id"],
            r["payload_redacted"],
            r["created_at"],
        )
        if r["event_hash"] != expected:
            return {"valid": False, "error": f"event_hash tampering detected at seq={r['seq']}", "count": len(rows)}
        prev = r["event_hash"]
        by_seq[int(r["seq"])] = prev

    anchors_checked = 0
    if os.path.isdir(anchor_dir):
        for fn in sorted(os.listdir(anchor_dir)):
            if not fn.startswith("audit-head-") or not fn.endswith(".sha256"):
                continue
            fp = os.path.join(anchor_dir, fn)
            content = open(fp, encoding="utf-8").read().strip()
            if not content:
                continue
            parts = content.split()
            if len(parts) != 2:
                return {"valid": False, "error": f"Malformed anchor file {fn}", "count": len(rows)}
            a_seq = int(parts[0])
            a_hash = parts[1]
            anchors_checked += 1
            if a_seq > len(rows) or a_seq not in by_seq:
                return {"valid": False, "error": f"Audit truncation detected against anchor {fn} (expected seq>={a_seq}, got {len(rows)})", "count": len(rows)}
            if by_seq[a_seq] != a_hash:
                return {"valid": False, "error": f"Anchor hash mismatch in {fn} at seq={a_seq}", "count": len(rows)}

    return {
        "valid": True,
        "count": len(rows),
        "head_hash": prev,
        "anchors_checked": anchors_checked,
    }
