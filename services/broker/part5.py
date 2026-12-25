"""Part 5 (Networking & Content) broker helpers: contacts, grounding validator, send/post caps, LinkedIn alerts."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from audit import append_audit
from memory import keyed_hmac, secure_vacuum
from schema import utc_now_iso
from validation import ValidationError, canonical_json, sanitize_header_text

# Hard ceilings enforced in broker code (cannot be raised via config or API; redeploy only).
SEND_EMAIL_HARD_CEILING = 100
PUBLISH_POST_HARD_CEILING = 25
DEFAULT_SEND_EMAIL_CAP = 25
DEFAULT_COOLDOWN_DAYS = 3
DEFAULT_PUBLISH_POST_CAP = 10
DEFAULT_CANDIDATE_EXPIRY_DAYS = 90
DEFAULT_DRAFT_RETENTION_DAYS = 30
LOCAL_TZ_NAME = "Asia/Kolkata"

# Automated / bulk sender markers excluded by candidate precision heuristic.
_BULK_LOCAL_RE = re.compile(
    r"^(no[-_.]?reply|noreply|donotreply|do[-_.]?not[-_.]?reply|mailer[-_.]?daemon|postmaster|"
    r"bounce|notifications?|newsletter|updates?|digest|marketing|promo|billing|receipts?|alerts?|"
    r"automated|robot|system|support[-_.]?noreply)([+._-].*)?$",
    re.IGNORECASE,
)

# Deterministic grounding validator regexes and closed lexicons.
_NUMBER_RE = re.compile(r"\b\d+(?:[.,:/-]\d+)*%?\b")
_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
_STOPWORDS = frozenset(
    {
        "the", "a", "an", "and", "or", "but", "in", "on", "at", "to", "for", "of", "with", "by", "from",
        "as", "is", "are", "was", "were", "be", "been", "being", "have", "has", "had", "do", "does",
        "did", "will", "would", "could", "should", "can", "may", "might", "i", "my", "me", "we", "our",
        "you", "your", "this", "that", "these", "those", "it", "its", "about", "into", "over", "after",
        "before", "during", "through", "up", "down", "out", "very", "also", "just", "here", "there",
    }
)
_ESCALATION_LEXICON = frozenset(
    {
        "led", "lead", "leading", "managed", "manager", "director", "head", "chief", "vp", "cto", "ceo",
        "expert", "mastered", "authority", "senior", "principal", "staff", "architect", "award", "winner",
        "won", "first", "only", "best", "top", "ranked", "pioneered", "invented", "patented", "founded",
        "co-founded", "million", "billion", "revenue", "saved", "increased", "doubled", "tripled",
    }
)
_ESCALATION_PHRASES = (
    "years of", "year of", "decade of", "decades of", "number one", "#1", "sole owner", "single-handedly",
    "world-class", "industry-leading", "proven track record", "extensive experience",
)
_NEGATION_WORDS = frozenset({"not", "never", "no", "none", "neither", "nor", "without", "failed", "lacked", "cannot", "can't", "don't", "didn't", "won't"})
_QUANTIFIER_WORDS = frozenset({"all", "every", "always", "entire", "complete", "completely", "exclusively", "solely", "100%"})
_BOILERPLATE_ALLOWED_OPENERS = (
    "hi", "hello", "dear", "good morning", "good afternoon", "good evening",
    "thanks", "thank you", "best", "best regards", "kind regards", "regards", "sincerely", "cheers",
    "hope you are well", "looking forward", "please let me know", "would love to connect",
    "feel free to reach out", "happy to chat", "thank you for your time", "wishing you well",
)


def local_day_str(tz_name: str = LOCAL_TZ_NAME, now: datetime | None = None) -> str:
    dt = now or datetime.now(timezone.utc)
    try:
        z = ZoneInfo(tz_name)
    except Exception:
        z = timezone(timedelta(hours=5, minutes=30))
    return dt.astimezone(z).strftime("%Y-%m-%d")


def canonical_email_for_cap(raw: str) -> str:
    """Canonicalize email address for outbound cap/cooldown counting so case,
    display-name brackets, plus-tags, googlemail aliases, and Gmail dots cannot bypass limits.
    """
    s = sanitize_header_text(raw, max_len=256).lower().strip()
    m = re.search(r"<([^>]+)>", s)
    if m:
        s = m.group(1).strip()
    s = s.replace(" ", "")
    if "@" not in s:
        return s
    local, domain = s.rsplit("@", 1)
    # Strip subaddressing +tag (e.g. alice+outreach@example.com -> alice@example.com)
    if "+" in local:
        local = local.split("+", 1)[0]
    # Normalize Google alias and Gmail dot-insensitivity
    if domain == "googlemail.com":
        domain = "gmail.com"
    if domain == "gmail.com":
        local = local.replace(".", "")
    return f"{local}@{domain}"


def normalize_handle(channel_key: str, raw: str) -> str:
    s = sanitize_header_text(raw, max_len=256).lower().strip()
    if channel_key == "email":
        return canonical_email_for_cap(s)
    return s


def is_bulk_or_noreply(addr: str, list_unsubscribe: bool = False) -> bool:
    if list_unsubscribe:
        return True
    norm = normalize_handle("email", addr)
    if "@" not in norm:
        return True
    local = norm.split("@", 1)[0]
    if _BULK_LOCAL_RE.match(local):
        return True
    return False


def contact_hmac(tombstone_key: str, channel_key: str, handle_normalized: str) -> str:
    return keyed_hmac(tombstone_key, f"contact:{channel_key}:{handle_normalized}")


def get_setting(conn: sqlite3.Connection, key: str, default: Any = None) -> Any:
    row = conn.execute("SELECT value_json FROM settings WHERE setting_key = ?", (key,)).fetchone()
    if not row:
        return default
    try:
        return json.loads(row["value_json"])
    except Exception:
        return default


def set_setting(conn: sqlite3.Connection, key: str, value: Any, actor: str) -> None:
    if key == "send_email_daily_cap":
        val_int = int(value)
        if val_int < 0 or val_int > SEND_EMAIL_HARD_CEILING:
            raise ValidationError(f"send_email_daily_cap must be 0..{SEND_EMAIL_HARD_CEILING} (hard ceiling).")
        value = val_int
    elif key == "publish_post_daily_cap":
        val_int = int(value)
        if val_int < 0 or val_int > PUBLISH_POST_HARD_CEILING:
            raise ValidationError(f"publish_post_daily_cap must be 0..{PUBLISH_POST_HARD_CEILING} (hard ceiling).")
        value = val_int
    elif key == "send_email_cooldown_days":
        val_int = int(value)
        if val_int < 0 or val_int > 90:
            raise ValidationError("send_email_cooldown_days must be 0..90.")
        value = val_int
    elif key in ("publish_enabled_linkedin", "publish_enabled_instagram"):
        value = bool(value)

    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO settings (setting_key, value_json, updated_by, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(setting_key) DO UPDATE SET value_json=excluded.value_json, updated_by=excluded.updated_by, updated_at=excluded.updated_at
        """,
        (key, canonical_json(value), actor, now),
    )
    append_audit(conn, actor=actor, event_type="setting_updated", entity_type="setting", entity_id=key, payload={"key": key, "value": value})


def is_suppressed(conn: sqlite3.Connection, tombstone_key: str, channel_key: str, handle_normalized: str) -> bool:
    h = contact_hmac(tombstone_key, channel_key, handle_normalized)
    row = conn.execute("SELECT 1 FROM contact_suppression WHERE handle_hmac = ?", (h,)).fetchone()
    return row is not None


def upsert_contact_candidate(
    conn: sqlite3.Connection,
    tombstone_key: str,
    *,
    channel_key: str,
    handle: str,
    display_name: str,
    direction: str = "in",
    thread_id: str = "",
    has_two_way: bool = False,
    list_unsubscribe: bool = False,
    source_trust: str = "email_derived",
    source_ref: str = "",
    force_confirm: bool = False,
    actor: str = "gmail-connector",
) -> dict[str, Any]:
    norm = normalize_handle(channel_key, handle)
    if not norm:
        return {"status": "skipped", "reason": "empty_handle"}
    ch_ok = conn.execute("SELECT 1 FROM channel_registry WHERE channel_key = ? AND enabled = 1", (channel_key,)).fetchone()
    if not ch_ok:
        raise ValidationError(f"Unknown or disabled channel_key: {channel_key}")

    if is_suppressed(conn, tombstone_key, channel_key, norm):
        return {"status": "skipped", "reason": "suppressed"}

    if not force_confirm and channel_key == "email":
        if is_bulk_or_noreply(norm, list_unsubscribe=list_unsubscribe):
            return {"status": "skipped", "reason": "bulk_or_noreply"}
        if not has_two_way:
            return {"status": "skipped", "reason": "not_two_way"}

    existing = conn.execute(
        "SELECT contact_id FROM contact_channels WHERE channel_key = ? AND handle_normalized = ?",
        (channel_key, norm),
    ).fetchone()
    now = utc_now_iso()
    if existing:
        cid = str(existing["contact_id"])
        # Record interaction deduplicated by (contact_id, source_ref) when source_ref given
        if source_ref:
            dup = conn.execute(
                "SELECT 1 FROM contact_interactions WHERE contact_id = ? AND source_ref = ?",
                (cid, source_ref),
            ).fetchone()
            if not dup:
                conn.execute(
                    """
                    INSERT INTO contact_interactions
                    (interaction_id, contact_id, channel_key, direction, occurred_at, thread_id, summary_short, source_ref, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (str(uuid.uuid4()), cid, channel_key, direction if direction in ("in", "out") else "in", now, sanitize_header_text(thread_id, 128), "", sanitize_header_text(source_ref, 256), now),
                )
                conn.execute("UPDATE contacts SET last_interaction_at = ?, updated_at = ? WHERE contact_id = ?", (now, now, cid))
        return {"status": "existing", "contact_id": cid, "deduplicated": True}

    cid = str(uuid.uuid4())
    status = "confirmed" if force_confirm else "candidate"
    expires_at = None if force_confirm else (datetime.now(timezone.utc) + timedelta(days=DEFAULT_CANDIDATE_EXPIRY_DAYS)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    dname = sanitize_header_text(display_name or norm.split("@")[0], max_len=128)
    conn.execute(
        """
        INSERT INTO contacts (contact_id, display_name, relationship_label, status, source_trust, notes_sanitized, last_interaction_at, expires_at, created_at, updated_at)
        VALUES (?, ?, 'acquaintance', ?, ?, '', ?, ?, ?, ?)
        """,
        (cid, dname, status, source_trust, now, expires_at, now, now),
    )
    conn.execute(
        """
        INSERT INTO contact_channels (channel_id, contact_id, channel_key, handle_normalized, is_primary, created_at)
        VALUES (?, ?, ?, ?, 1, ?)
        """,
        (str(uuid.uuid4()), cid, channel_key, norm, now),
    )
    conn.execute(
        "INSERT INTO contacts_fts (contact_id, display_name, relationship_label, notes_sanitized) VALUES (?, ?, 'acquaintance', '')",
        (cid, dname),
    )
    if source_ref:
        conn.execute(
            """
            INSERT INTO contact_interactions
            (interaction_id, contact_id, channel_key, direction, occurred_at, thread_id, summary_short, source_ref, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (str(uuid.uuid4()), cid, channel_key, direction if direction in ("in", "out") else "in", now, sanitize_header_text(thread_id, 128), "", sanitize_header_text(source_ref, 256), now),
        )
    # Audit stores IDs and HMACs only — never raw addresses!
    h_hmac = contact_hmac(tombstone_key, channel_key, norm)
    append_audit(conn, actor=actor, event_type="contact_created", entity_type="contact", entity_id=cid, payload={"status": status, "channel_key": channel_key, "handle_hmac": h_hmac})
    return {"status": "created", "contact_id": cid, "contact_status": status}


def expire_stale_candidates(conn: sqlite3.Connection, actor: str = "system") -> int:
    now = utc_now_iso()
    rows = conn.execute(
        "SELECT contact_id FROM contacts WHERE status = 'candidate' AND expires_at IS NOT NULL AND expires_at < ?",
        (now,),
    ).fetchall()
    for r in rows:
        cid = str(r["contact_id"])
        conn.execute("UPDATE contacts SET status = 'expired', updated_at = ? WHERE contact_id = ?", (now, cid))
        append_audit(conn, actor=actor, event_type="contact_expired", entity_type="contact", entity_id=cid, payload={"reason": "90d_expiry"})
    return len(rows)


def merge_contacts(conn: sqlite3.Connection, keep_id: str, merge_id: str, actor: str = "console-user") -> dict[str, Any]:
    if keep_id == merge_id:
        raise ValidationError("Cannot merge a contact into itself.")
    k_row = conn.execute("SELECT * FROM contacts WHERE contact_id = ? AND status != 'deleted'", (keep_id,)).fetchone()
    m_row = conn.execute("SELECT * FROM contacts WHERE contact_id = ? AND status != 'deleted'", (merge_id,)).fetchone()
    if not k_row or not m_row:
        raise ValidationError("Both contacts must exist and not be deleted.")
    now = utc_now_iso()
    conn.execute("UPDATE contact_channels SET contact_id = ?, is_primary = 0 WHERE contact_id = ?", (keep_id, merge_id))
    conn.execute("UPDATE contact_interactions SET contact_id = ? WHERE contact_id = ?", (keep_id, merge_id))
    conn.execute("UPDATE drafts SET contact_id = ? WHERE contact_id = ?", (keep_id, merge_id))
    conn.execute("UPDATE contacts SET status = 'deleted', deleted_at = ?, updated_at = ? WHERE contact_id = ?", (now, now, merge_id))
    conn.execute("DELETE FROM contacts_fts WHERE contact_id = ?", (merge_id,))
    append_audit(conn, actor=actor, event_type="contact_merged", entity_type="contact", entity_id=keep_id, payload={"merged_id": merge_id})
    return {"kept_id": keep_id, "merged_id": merge_id}


def cascade_delete_contact(conn: sqlite3.Connection, tombstone_key: str, contact_id: str, actor: str = "console-user", reason: str = "user_delete") -> dict[str, Any]:
    row = conn.execute("SELECT contact_id FROM contacts WHERE contact_id = ?", (contact_id,)).fetchone()
    if not row:
        return {"deleted": False, "reason": "not_found"}
    channels = conn.execute("SELECT channel_key, handle_normalized FROM contact_channels WHERE contact_id = ?", (contact_id,)).fetchall()
    now = utc_now_iso()
    suppressed = 0
    for ch in channels:
        h = contact_hmac(tombstone_key, str(ch["channel_key"]), str(ch["handle_normalized"]))
        conn.execute(
            "INSERT OR REPLACE INTO contact_suppression (handle_hmac, channel_key, deleted_at, reason) VALUES (?, ?, ?, ?)",
            (h, str(ch["channel_key"]), now, sanitize_header_text(reason, 64)),
        )
        suppressed += 1

    # Remove PII and dependent rows
    conn.execute("DELETE FROM contact_interactions WHERE contact_id = ?", (contact_id,))
    conn.execute("DELETE FROM drafts WHERE contact_id = ?", (contact_id,))
    conn.execute("DELETE FROM contact_channels WHERE contact_id = ?", (contact_id,))
    conn.execute("DELETE FROM contacts_fts WHERE contact_id = ?", (contact_id,))
    conn.execute("DELETE FROM embeddings WHERE entity_type = 'contact' AND entity_id = ?", (contact_id,))
    conn.execute(
        "UPDATE contacts SET display_name = '[deleted]', notes_sanitized = '', status = 'deleted', deleted_at = ?, updated_at = ? WHERE contact_id = ?",
        (now, now, contact_id),
    )
    # Audit stores IDs and HMACs only
    append_audit(conn, actor=actor, event_type="contact_deleted", entity_type="contact", entity_id=contact_id, payload={"suppressed_channels": suppressed, "reason": sanitize_header_text(reason, 64)})
    # Reuse Part 3 secure deletion (FTS optimize, wal_checkpoint(TRUNCATE), VACUUM)
    try:
        conn.execute("INSERT INTO contacts_fts(contacts_fts) VALUES('optimize')")
    except Exception:
        pass
    secure_vacuum(conn)
    return {"deleted": True, "contact_id": contact_id, "suppressed_channels": suppressed}


def list_redacted_contacts_for_hermes(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Hermes sees ONLY id, display_name, relationship_label, last_interaction_at (no addresses/handles)."""
    rows = conn.execute(
        """
        SELECT contact_id, display_name, relationship_label, last_interaction_at
        FROM contacts
        WHERE status = 'confirmed'
        ORDER BY last_interaction_at DESC
        LIMIT 200
        """
    ).fetchall()
    return [dict(r) for r in rows]


def _tokenize(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]+", text.lower()) if len(t) >= 2 and t not in _STOPWORDS}


def approved_facts_snapshot_hash(conn: sqlite3.Connection) -> str:
    rows = conn.execute(
        "SELECT fact_id, fact_key, value_json, version FROM profile_facts WHERE status = 'approved' ORDER BY fact_id"
    ).fetchall()
    payload = [{"fact_id": r["fact_id"], "fact_key": r["fact_key"], "value_json": r["value_json"], "version": r["version"]} for r in rows]
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def validate_draft_grounding(conn: sqlite3.Connection, segments: Any) -> dict[str, Any]:
    """Deterministic broker-side grounding validator (no LLM judge).
    Rejects uncited claims, hallucinated numbers/dates/orgs/URLs, non-approved/deleted citations,
    entities/numbers in boilerplate, low lexical overlap, escalation lexicon, and negation/quantifier flips.
    """
    errors: list[str] = []
    if not isinstance(segments, list) or len(segments) == 0:
        return {"valid": False, "errors": ["segments must be a non-empty list."], "snapshot_hash": approved_facts_snapshot_hash(conn)}

    # Load approved facts and interactions once
    fact_rows = conn.execute("SELECT fact_id, fact_key, value_json, status FROM profile_facts").fetchall()
    facts_by_id = {str(r["fact_id"]): dict(r) for r in fact_rows}
    int_rows = conn.execute("SELECT interaction_id, summary_short, occurred_at, channel_key FROM contact_interactions").fetchall()
    ints_by_id = {str(r["interaction_id"]): dict(r) for r in int_rows}

    for idx, seg in enumerate(segments):
        if not isinstance(seg, dict):
            errors.append(f"seg[{idx}]: must be an object")
            continue
        kind = str(seg.get("kind") or "")
        text = str(seg.get("text") or "").strip()
        citations = seg.get("citations") or []
        if not text:
            errors.append(f"seg[{idx}]: empty text")
            continue
        if kind not in ("claim", "boilerplate"):
            errors.append(f"seg[{idx}]: invalid kind '{kind}'")
            continue

        if kind == "boilerplate":
            tl = text.lower().strip(" .,!:")
            if _NUMBER_RE.search(text):
                errors.append(f"seg[{idx}]: boilerplate must not contain numbers")
            if _URL_RE.search(text):
                errors.append(f"seg[{idx}]: boilerplate must not contain URLs")
            # Check proper nouns (capitalized mid-sentence words not in opener list)
            words = re.findall(r"\b[A-Z][a-zA-Z0-9_-]{2,}\b", text)
            allowed_cap = {"hi", "hello", "dear", "good", "morning", "afternoon", "evening", "thanks", "thank", "best", "regards", "kind", "sincerely", "cheers", "hope", "looking", "please", "would", "feel", "happy", "wishing", "could", "let"}
            bad_caps = [w for w in words if w.lower() not in allowed_cap]
            if bad_caps:
                errors.append(f"seg[{idx}]: boilerplate contains named entity token(s): {bad_caps}")
            # Must match a closed opener/closer prefix
            if not any(tl.startswith(p) or p in tl for p in _BOILERPLATE_ALLOWED_OPENERS):
                errors.append(f"seg[{idx}]: boilerplate not in closed polite set")
            continue

        # kind == "claim"
        if not isinstance(citations, list) or len(citations) == 0:
            errors.append(f"seg[{idx}]: claim has zero citations")
            continue

        cited_texts: list[str] = []
        for cit in citations:
            cs = str(cit)
            if cs.startswith("fact:"):
                fid = cs[5:]
                fr = facts_by_id.get(fid)
                if not fr:
                    errors.append(f"seg[{idx}]: cited fact '{fid}' not found")
                elif fr["status"] != "approved":
                    errors.append(f"seg[{idx}]: cited fact '{fid}' has status '{fr['status']}' (must be approved)")
                else:
                    cited_texts.append(f"{fr['fact_key']} {fr['value_json']}")
            elif cs.startswith("interaction:"):
                iid = cs[12:]
                ir = ints_by_id.get(iid)
                if not ir:
                    errors.append(f"seg[{idx}]: cited interaction '{iid}' not found")
                else:
                    cited_texts.append(f"{ir['channel_key']} {ir['occurred_at']} {ir['summary_short']}")
            else:
                errors.append(f"seg[{idx}]: invalid citation kind '{cs}'")

        if not cited_texts:
            continue

        combined_cited = " ".join(cited_texts)
        cited_lower = combined_cited.lower()
        text_lower = text.lower()

        # 1. Numbers / dates check
        cited_nums = set(_NUMBER_RE.findall(cited_lower))
        for n in _NUMBER_RE.findall(text_lower):
            if n not in cited_nums:
                errors.append(f"seg[{idx}]: ungrounded number/date '{n}'")

        # 2. URLs check
        cited_urls = {u.rstrip(".,;:)") for u in _URL_RE.findall(cited_lower)}
        for u in _URL_RE.findall(text_lower):
            u_clean = u.rstrip(".,;:)")
            if u_clean not in cited_urls:
                errors.append(f"seg[{idx}]: ungrounded URL '{u_clean}'")

        # 3. Escalation lexicon check (words & phrases)
        text_words = set(re.findall(r"[a-z0-9#-]+", text_lower))
        cited_words = set(re.findall(r"[a-z0-9#-]+", cited_lower))
        for esc in _ESCALATION_LEXICON:
            if esc in text_words and esc not in cited_words:
                errors.append(f"seg[{idx}]: ungrounded escalation term '{esc}'")
        for phr in _ESCALATION_PHRASES:
            if phr in text_lower and phr not in cited_lower:
                errors.append(f"seg[{idx}]: ungrounded escalation phrase '{phr}'")

        # 4. Negation flip check
        t_neg = bool(text_words & _NEGATION_WORDS)
        c_neg = bool(cited_words & _NEGATION_WORDS)
        if t_neg != c_neg:
            errors.append(f"seg[{idx}]: negation mismatch with cited fact")

        # 5. Quantifier escalation check
        for q in _QUANTIFIER_WORDS:
            if q in text_words and q not in cited_words:
                errors.append(f"seg[{idx}]: ungrounded quantifier '{q}'")

        # 6. Proper noun / org / project token check (capitalized words >= 2 chars excluding first word)
        cap_tokens = re.findall(r"\b[A-Z][a-zA-Z0-9_-]{1,}\b", text)
        for i_tok, tok in enumerate(cap_tokens):
            if i_tok == 0 and text.startswith(tok) and tok.lower() in _STOPWORDS:
                continue
            if tok.lower() not in cited_lower:
                errors.append(f"seg[{idx}]: ungrounded entity/token '{tok}'")

        # 7. Lexical overlap check (at least 40% of content tokens in claim must appear in cited text)
        claim_toks = _tokenize(text)
        cited_toks = _tokenize(combined_cited)
        if claim_toks:
            overlap = len(claim_toks & cited_toks) / len(claim_toks)
            if overlap < 0.40:
                errors.append(f"seg[{idx}]: insufficient lexical overlap ({overlap:.2f} < 0.40)")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "snapshot_hash": approved_facts_snapshot_hash(conn),
    }


def check_and_reserve_cap(
    conn: sqlite3.Connection,
    tombstone_key: str,
    *,
    action_id: str,
    action_type: str,
    recipient: str,
    channel_key: str,
    is_thread_reply: bool,
    mode: str,  # 'advisory' | 'reserve' | 'consume'
) -> dict[str, Any]:
    """Transactional outbound cap & cooldown check (call inside BEGIN IMMEDIATE for reserve/consume)."""
    day = local_day_str()
    rcpt_hmac = contact_hmac(tombstone_key, channel_key, normalize_handle(channel_key, recipient)) if recipient else ""

    if action_type == "send_email":
        # Always enforce hard ceiling even if settings table or env was tampered
        raw_cap = int(get_setting(conn, "send_email_daily_cap", DEFAULT_SEND_EMAIL_CAP))
        cap = max(0, min(raw_cap, SEND_EMAIL_HARD_CEILING))
        cooldown_days = max(0, int(get_setting(conn, "send_email_cooldown_days", DEFAULT_COOLDOWN_DAYS)))
        active_states = ("reserved", "executing", "succeeded", "uncertain")
        used = conn.execute(
            "SELECT COUNT(*) FROM outbound_cap_ledger WHERE action_type = 'send_email' AND local_day = ? AND action_id != ? AND state IN (?,?,?,?)",
            (day, action_id, *active_states),
        ).fetchone()[0]
        if used >= cap:
            return {"allowed": False, "reason": f"daily_cap_exceeded({used}/{cap})", "used": used, "cap": cap, "local_day": day}

        if rcpt_hmac and not is_thread_reply and cooldown_days > 0:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=cooldown_days)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            recent = conn.execute(
                "SELECT COUNT(*) FROM outbound_cap_ledger WHERE action_type = 'send_email' AND recipient_hmac = ? AND action_id != ? AND is_thread_reply = 0 AND state IN (?,?,?,?) AND created_at >= ?",
                (rcpt_hmac, action_id, *active_states, cutoff),
            ).fetchone()[0]
            if recent > 0:
                return {"allowed": False, "reason": f"recipient_cooldown_active({cooldown_days}d)", "local_day": day}
    elif action_type == "publish_post":
        raw_cap = int(get_setting(conn, "publish_post_daily_cap", DEFAULT_PUBLISH_POST_CAP))
        cap = max(0, min(raw_cap, PUBLISH_POST_HARD_CEILING))
        active_states = ("reserved", "executing", "succeeded", "uncertain")
        used = conn.execute(
            "SELECT COUNT(*) FROM outbound_cap_ledger WHERE action_type = 'publish_post' AND local_day = ? AND action_id != ? AND state IN (?,?,?,?)",
            (day, action_id, *active_states),
        ).fetchone()[0]
        if used >= cap:
            return {"allowed": False, "reason": f"post_daily_cap_exceeded({used}/{cap})", "used": used, "cap": cap, "local_day": day}
    else:
        return {"allowed": True, "reason": "not_capped", "local_day": day}

    now = utc_now_iso()
    if mode == "reserve":
        conn.execute(
            """
            INSERT OR REPLACE INTO outbound_cap_ledger
            (ledger_id, action_id, action_type, recipient_hmac, channel_key, local_day, is_thread_reply, state, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'reserved', ?, ?)
            """,
            (str(uuid.uuid4()), action_id, action_type, rcpt_hmac, channel_key, day, 1 if is_thread_reply else 0, now, now),
        )
    elif mode == "consume":
        existing = conn.execute("SELECT ledger_id FROM outbound_cap_ledger WHERE action_id = ?", (action_id,)).fetchone()
        if existing:
            conn.execute("UPDATE outbound_cap_ledger SET state = 'executing', updated_at = ? WHERE action_id = ?", (now, action_id))
        else:
            conn.execute(
                """
                INSERT INTO outbound_cap_ledger
                (ledger_id, action_id, action_type, recipient_hmac, channel_key, local_day, is_thread_reply, state, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'executing', ?, ?)
                """,
                (str(uuid.uuid4()), action_id, action_type, rcpt_hmac, channel_key, day, 1 if is_thread_reply else 0, now, now),
            )
    return {"allowed": True, "local_day": day, "cap": cap, "used": used}


def finalize_cap_ledger(conn: sqlite3.Connection, action_id: str, final_state: str) -> None:
    if final_state in ("succeeded", "uncertain", "failed_definitive"):
        conn.execute(
            "UPDATE outbound_cap_ledger SET state = ?, updated_at = ? WHERE action_id = ?",
            (final_state, utc_now_iso(), action_id),
        )


def parse_linkedin_alert_deterministic(subject: str, text: str) -> dict[str, str]:
    """Deterministic fallback parser for LinkedIn alert emails (treats links as inert text, never fetches)."""
    subj = sanitize_header_text(subject, max_len=256)
    sl = subj.lower()
    if "job" in sl:
        alert_type = "job_alert"
    elif "message" in sl or "inmail" in sl:
        alert_type = "message_alert"
    elif "connection" in sl or "invitation" in sl:
        alert_type = "connection_alert"
    elif "post" in sl or "comment" in sl or "mention" in sl:
        alert_type = "content_alert"
    else:
        alert_type = "general"

    # Extract inert title / company / link text only
    clean = re.sub(r"[\x00-\x1f\x7f]+", " ", text or "")
    company = ""
    cm = re.search(r"\b(?:at|@)\s+([A-Z][A-Za-z0-9 &.,-]{1,60})", subj + " " + clean)
    if cm:
        company = sanitize_header_text(cm.group(1), max_len=128)
    title = sanitize_header_text(subj, max_len=180)
    lm = _URL_RE.search(clean)
    link_inert = sanitize_header_text(lm.group(0), max_len=256) if lm else ""
    return {
        "alert_type": alert_type,
        "title_sanitized": title,
        "company_sanitized": company,
        "link_text_inert": link_inert,
    }
