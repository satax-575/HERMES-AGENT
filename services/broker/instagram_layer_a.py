"""Instagram Layer A: local content management (zero Meta API calls, stdlib only).

Reuses existing drafts, proposed_actions, and settings tables (no schema migration).
- Deterministic ideas, caption templates, and hashtag sets (no model required).
- Optional local worker model generation is NOT called here (UNVERIFIED).
- User-prepared media references and stdlib checklist validator (no media editing/generation).
- Plain-text Post Pack builder and manual-publish tracking with validated https:// URLs.
"""

from __future__ import annotations

import json
import re
import sqlite3
import urllib.parse
import uuid
from typing import Any

from audit import append_audit
from schema import utc_now_iso
from validation import ValidationError, sanitize_header_text

ALLOWED_MEDIA_MIMES = frozenset({"image/jpeg", "image/png", "video/mp4", "video/quicktime"})
MAX_CAPTION_LEN = 2200
MAX_HASHTAGS = 30
MAX_MEDIA_BYTES = 8 * 1024 * 1024  # 8 MiB conservative JPEG/PNG limit
MAX_VIDEO_BYTES = 15 * 1024 * 1024  # 15 MiB console local upload cap for MP4/MOV
MIN_MEDIA_WIDTH = 320
MIN_ASPECT_RATIO = 0.8   # 4:5 portrait
MAX_ASPECT_RATIO = 1.91  # 1.91:1 landscape
MAX_IDEAS = 100
MAX_HASHTAG_SETS = 50
_TAG_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

DISPLAY_MODE_MANUAL = "Manual mode (API not connected)"


def normalize_hashtags(raw: str | list[str]) -> list[str]:
    if isinstance(raw, str):
        tokens = re.split(r"[\s,;]+", raw)
    else:
        tokens = [str(x) for x in (raw or [])]
    out: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        cleaned = tok.strip().lstrip("#").strip()
        if not cleaned or not _TAG_RE.fullmatch(cleaned):
            continue
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            out.append(f"#{cleaned}")
    return out


def validate_posted_url(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    if len(s) > 512 or any(ord(ch) < 32 or ch.isspace() for ch in s):
        raise ValidationError("posted_url must not contain spaces or control characters (max 512 chars).")
    parsed = urllib.parse.urlparse(s)
    if parsed.scheme.lower() != "https" or not parsed.netloc or "." not in parsed.netloc:
        raise ValidationError("posted_url must be a valid https:// URL (or empty).")
    return s


def validate_instagram_post(
    *,
    caption: str,
    hashtags: list[str] | str = "",
    media_filename: str = "",
    media_mime: str = "",
    media_sha256: str = "",
    media_width: int = 0,
    media_height: int = 0,
    media_size_bytes: int = 0,
    alt_text: str = "",
) -> dict[str, Any]:
    """Deterministic stdlib checklist validator for user-prepared Instagram posts.
    Never generates, edits, or fetches media; validates user-entered dimensions/metadata only.
    """
    cap = str(caption or "").strip()
    tags = normalize_hashtags(hashtags)
    mime = str(media_mime or "").strip().lower()
    sha = str(media_sha256 or "").strip().lower()
    w = int(media_width or 0)
    h = int(media_height or 0)
    sz = int(media_size_bytes or 0)
    alt = str(alt_text or "").strip()
    fn = sanitize_header_text(media_filename or "", 160)

    checks: list[dict[str, Any]] = []
    errors: list[str] = []
    warnings: list[str] = []

    def add_chk(name: str, ok: bool, detail: str, required: bool = True) -> None:
        checks.append({"name": name, "ok": ok, "required": required, "detail": detail})
        if not ok:
            (errors if required else warnings).append(f"{name}: {detail}")

    # Caption length
    cap_ok = 1 <= len(cap) <= MAX_CAPTION_LEN
    add_chk("caption_length", cap_ok, f"{len(cap)} / {MAX_CAPTION_LEN} chars")

    # Hashtag count
    tag_ok = len(tags) <= MAX_HASHTAGS
    add_chk("hashtag_count", tag_ok, f"{len(tags)} / {MAX_HASHTAGS} tags")

    # Media type (JPEG/PNG image or MP4/MOV video)
    is_video = mime in ("video/mp4", "video/quicktime")
    if mime:
        mime_ok = mime in ALLOWED_MEDIA_MIMES
        add_chk("media_type", mime_ok, mime if mime_ok else f"{mime} (allowed: image/jpeg, image/png, video/mp4, video/quicktime)")
    else:
        add_chk("media_type", False, "Not entered (JPEG/PNG/MP4/MOV expected)", required=False)

    # Media SHA-256 (optional if user has not hashed yet)
    if sha:
        sha_ok = bool(_SHA256_RE.fullmatch(sha))
        add_chk("media_sha256", sha_ok, "Valid 64-hex SHA-256" if sha_ok else "Must be 64 lowercase hex chars")
    else:
        add_chk("media_sha256", False, "Optional hash not supplied yet", required=False)

    # Media filename
    add_chk("media_filename", bool(fn), fn if fn else "Not entered", required=False)

    # Dimensions & aspect ratio (images only; skipped cleanly for videos)
    if is_video:
        add_chk("dimensions_aspect", True, "Video selected (aspect ratio verified in Instagram app)", required=False)
    elif w > 0 and h > 0:
        ratio = round(w / h, 3)
        dim_ok = (w >= MIN_MEDIA_WIDTH) and (MIN_ASPECT_RATIO <= ratio <= MAX_ASPECT_RATIO)
        add_chk(
            "dimensions_aspect",
            dim_ok,
            f"{w}x{h} (ratio {ratio}; expected width>={MIN_MEDIA_WIDTH}px, ratio {MIN_ASPECT_RATIO}..{MAX_ASPECT_RATIO})",
        )
    else:
        add_chk("dimensions_aspect", False, "Width/height missing (auto-detected for uploaded JPEG/PNG)", required=False)

    # File size
    max_sz = MAX_VIDEO_BYTES if is_video else MAX_MEDIA_BYTES
    max_mb = round(max_sz / (1024 * 1024), 1)
    if sz > 0:
        sz_ok = sz <= max_sz
        mb = round(sz / (1024 * 1024), 2)
        add_chk("file_size", sz_ok, f"{mb} MiB / {max_mb} MiB max")
    else:
        add_chk("file_size", False, "File size not entered", required=False)

    # Alt text
    add_chk("alt_text", bool(alt), f"{len(alt)} chars" if alt else "Missing (recommended for accessibility)", required=False)

    return {"ok": len(errors) == 0, "checks": checks, "errors": errors, "warnings": warnings, "hashtags": tags}


def build_caption_templates(topic: str = "") -> list[dict[str, str]]:
    """Deterministic starter templates (no model required, no personal claims invented)."""
    t = sanitize_header_text(topic or "this project", 80)
    return [
        {
            "id": "tpl-lesson",
            "label": "Lesson Learned",
            "caption": f"One clear lesson from working on {t}:\n\n[Describe the problem in one line]\n[What changed and why it mattered]\n\nCurious how others approach this.",
        },
        {
            "id": "tpl-build-log",
            "label": "Short Build Note",
            "caption": f"Notes on {t}.\n\nFocus: [one concrete goal]\nTakeaway: [verified outcome from approved facts]\nNext step: [planned milestone]",
        },
        {
            "id": "tpl-question",
            "label": "Discussion Prompt",
            "caption": f"Thinking about {t}.\n\n[Share a concise observation without private details]\n\nWhat trade-off mattered most in your experience?",
        },
    ]


def _get_json_setting(conn: sqlite3.Connection, key: str, default: Any) -> Any:
    row = conn.execute("SELECT value_json FROM settings WHERE setting_key = ?", (key,)).fetchone()
    if not row:
        return default
    try:
        return json.loads(row[0])
    except Exception:
        return default


def _set_json_setting(conn: sqlite3.Connection, key: str, value: Any, actor: str = "console-user") -> None:
    conn.execute(
        """
        INSERT INTO settings (setting_key, value_json, updated_by, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(setting_key) DO UPDATE SET
            value_json = excluded.value_json,
            updated_by = excluded.updated_by,
            updated_at = excluded.updated_at
        """,
        (key, json.dumps(value, ensure_ascii=False), sanitize_header_text(actor, 64), utc_now_iso()),
    )


def list_ideas(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    data = _get_json_setting(conn, "ig_ideas", [])
    return data if isinstance(data, list) else []


def add_idea(conn: sqlite3.Connection, *, title: str, hook: str = "", category: str = "build_note") -> dict[str, Any]:
    t = sanitize_header_text(title, 160)
    if not t:
        raise ValidationError("Idea title is required.")
    ideas = list_ideas(conn)
    if len(ideas) >= MAX_IDEAS:
        raise ValidationError(f"Maximum of {MAX_IDEAS} saved ideas reached.")
    item = {
        "id": "idea-" + uuid.uuid4().hex[:10],
        "title": t,
        "hook": sanitize_header_text(hook, 320),
        "category": sanitize_header_text(category or "build_note", 40),
        "source": "deterministic_user",
        "created_at": utc_now_iso(),
    }
    ideas.insert(0, item)
    _set_json_setting(conn, "ig_ideas", ideas)
    return item


def delete_idea(conn: sqlite3.Connection, idea_id: str) -> bool:
    ideas = list_ideas(conn)
    kept = [x for x in ideas if x.get("id") != idea_id]
    if len(kept) == len(ideas):
        return False
    _set_json_setting(conn, "ig_ideas", kept)
    return True


def list_hashtag_sets(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    data = _get_json_setting(conn, "ig_hashtag_sets", [])
    return data if isinstance(data, list) else []


def upsert_hashtag_set(conn: sqlite3.Connection, *, name: str, raw_tags: str | list[str]) -> dict[str, Any]:
    nm = sanitize_header_text(name, 80)
    if not nm:
        raise ValidationError("Hashtag set name is required.")
    tags = normalize_hashtags(raw_tags)
    if not tags:
        raise ValidationError("Provide at least one valid hashtag (letters, numbers, underscore).")
    if len(tags) > MAX_HASHTAGS:
        raise ValidationError(f"Maximum {MAX_HASHTAGS} hashtags per set.")
    sets = list_hashtag_sets(conn)
    for item in sets:
        if str(item.get("name", "")).lower() == nm.lower():
            item["tags"] = tags
            item["updated_at"] = utc_now_iso()
            _set_json_setting(conn, "ig_hashtag_sets", sets)
            return item
    if len(sets) >= MAX_HASHTAG_SETS:
        raise ValidationError(f"Maximum of {MAX_HASHTAG_SETS} hashtag sets reached.")
    entry = {
        "id": "hset-" + uuid.uuid4().hex[:10],
        "name": nm,
        "tags": tags,
        "updated_at": utc_now_iso(),
    }
    sets.append(entry)
    _set_json_setting(conn, "ig_hashtag_sets", sets)
    return entry


def delete_hashtag_set(conn: sqlite3.Connection, set_id: str) -> bool:
    sets = list_hashtag_sets(conn)
    kept = [x for x in sets if x.get("id") != set_id]
    if len(kept) == len(sets):
        return False
    _set_json_setting(conn, "ig_hashtag_sets", kept)
    return True


def get_post_meta(conn: sqlite3.Connection, draft_id: str) -> dict[str, Any]:
    data = _get_json_setting(conn, f"ig_post_meta:{draft_id}", {})
    return data if isinstance(data, dict) else {}


def save_post_meta(conn: sqlite3.Connection, draft_id: str, meta: dict[str, Any]) -> dict[str, Any]:
    _set_json_setting(conn, f"ig_post_meta:{draft_id}", meta)
    return meta


def build_post_pack(draft: dict[str, Any], meta: dict[str, Any], approval_status: str = "") -> dict[str, Any]:
    d_status = str(draft.get("status") or "draft")
    a_status = str(approval_status or "")
    approved = (d_status in ("approved", "posted_manually", "published")) or (a_status == "approved")
    tags = normalize_hashtags(meta.get("hashtags") or [])
    caption = str(draft.get("body_text") or "")
    return {
        "draft_id": str(draft.get("draft_id") or ""),
        "title": str(draft.get("subject_sanitized") or "Instagram Post"),
        "status": d_status,
        "approval_status": a_status or ("approved" if approved else "pending_approval"),
        "ready": approved,
        "planned_date": str(draft.get("planned_date") or ""),
        "caption": caption,
        "caption_sha256": str(draft.get("body_sha256") or ""),
        "hashtags": tags,
        "hashtags_text": " ".join(tags),
        "media_filename": str(meta.get("media_filename") or ""),
        "media_mime": str(meta.get("media_mime") or ""),
        "media_sha256": str(draft.get("media_sha256") or meta.get("media_sha256") or ""),
        "media_width": int(meta.get("media_width") or 0),
        "media_height": int(meta.get("media_height") or 0),
        "media_size_bytes": int(meta.get("media_size_bytes") or 0),
        "alt_text": str(meta.get("alt_text") or ""),
        "checklist": meta.get("checklist") or {},
        "posted_date": str(meta.get("posted_date") or ""),
        "posted_url": str(meta.get("posted_url") or ""),
    }


def render_post_pack_text(pack: dict[str, Any]) -> str:
    """Plain-text export for manual Instagram publishing (zero HTML, zero JS)."""
    lines = [
        "CareerOS Instagram Post Pack (Layer A - Manual Publish)",
        "=======================================================",
        f"Title: {pack.get('title')}",
        f"Draft ID: {pack.get('draft_id')}",
        f"Status: {pack.get('status')} (Approval: {pack.get('approval_status')})",
        f"Planned Date: {pack.get('planned_date') or '(unscheduled)'}",
        f"Caption SHA-256: {pack.get('caption_sha256')}",
        "",
        "--- CAPTION ---",
        str(pack.get("caption") or ""),
        "",
        "--- HASHTAGS ---",
        str(pack.get("hashtags_text") or "(none)"),
        "",
        "--- MEDIA (USER-PREPARED) ---",
        f"Filename: {pack.get('media_filename') or '(not set)'}",
        f"MIME Type: {pack.get('media_mime') or '(not set)'}",
        f"SHA-256: {pack.get('media_sha256') or '(not set)'}",
        f"Dimensions: {pack.get('media_width') or 0}x{pack.get('media_height') or 0}",
        f"Size (bytes): {pack.get('media_size_bytes') or 0}",
        f"Alt Text: {pack.get('alt_text') or '(not set)'}",
        "",
        "--- CHECKLIST ---",
    ]
    chk = pack.get("checklist") or {}
    for c in (chk.get("checks") or []):
        mark = "PASS" if c.get("ok") else ("WARN" if not c.get("required") else "FAIL")
        lines.append(f"[{mark}] {c.get('name')}: {c.get('detail')}")
    if pack.get("posted_date") or pack.get("posted_url"):
        lines += [
            "",
            "--- MANUALLY PUBLISHED ---",
            f"Posted Date: {pack.get('posted_date') or '(unknown)'}",
            f"Post URL: {pack.get('posted_url') or '(none)'}",
        ]
    return "\n".join(lines) + "\n"


def record_manual_post(
    conn: sqlite3.Connection,
    *,
    draft_id: str,
    posted_date: str,
    posted_url: str = "",
) -> dict[str, Any]:
    dr = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()
    if not dr:
        raise ValidationError("Draft not found.")
    appr_status = ""
    if dr["action_id"]:
        ar = conn.execute("SELECT status FROM proposed_actions WHERE action_id = ?", (dr["action_id"],)).fetchone()
        if ar:
            appr_status = str(ar["status"])
    is_approved = (str(dr["status"]) in ("approved", "posted_manually", "published")) or (appr_status == "approved")
    if not is_approved:
        raise ValidationError("Draft must be explicitly approved before marking posted manually.")
    pdate = str(posted_date or "").strip()
    if pdate and not _DATE_RE.fullmatch(pdate):
        raise ValidationError("posted_date must be YYYY-MM-DD.")
    if not pdate:
        pdate = utc_now_iso()[:10]
    safe_url = validate_posted_url(posted_url)

    meta = get_post_meta(conn, draft_id)
    meta["posted_date"] = pdate
    meta["posted_url"] = safe_url
    save_post_meta(conn, draft_id, meta)
    conn.execute(
        "UPDATE drafts SET status = 'posted_manually', updated_at = ? WHERE draft_id = ?",
        (utc_now_iso(), draft_id),
    )
    append_audit(
        conn,
        actor="console-user",
        event_type="instagram_posted_manually",
        entity_type="draft",
        entity_id=draft_id,
        payload={"posted_date": pdate, "has_url": bool(safe_url)},
    )
    return {"draft_id": draft_id, "status": "posted_manually", "posted_date": pdate, "posted_url": safe_url}
