"""MIME parser, header sanitizer, and hidden-HTML stripper (Part 2.2 / 2.3).

All operations are strictly in-memory. Full raw HTML/MIME and attachment bytes
are never returned for storage in the database.
"""

from __future__ import annotations

import base64
import email
import email.header
import email.policy
import hashlib
import html
import re
from html.parser import HTMLParser
from typing import Any

# Strip ASCII control chars and Unicode bidirectional override characters
_CTRL_AND_BIDI_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069\u200b-\u200f]+")
_HIDDEN_STYLE_RE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|"
    r"font-size\s*:\s*0(?:px|pt|em|rem|%)?\b|height\s*:\s*0(?:px)?\b|"
    r"width\s*:\s*0(?:px)?\b|color\s*:\s*(?:#fff(?:fff)?|white)\b|"
    r"mso-hide\s*:\s*all)",
    re.IGNORECASE,
)
_SKIP_TAGS = frozenset({"script", "style", "head", "noscript", "template", "iframe", "object", "svg"})
_BLOCK_TAGS = frozenset({"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6"})


def sanitize_header_text(val: str | None, max_len: int = 256) -> str:
    if not val:
        return ""
    # Safely decode RFC 2047 encoded words if present
    try:
        parts = email.header.decode_header(val)
        decoded_chunks: list[str] = []
        for chunk, charset in parts:
            if isinstance(chunk, bytes):
                enc = charset or "utf-8"
                try:
                    decoded_chunks.append(chunk.decode(enc, errors="replace"))
                except LookupError:
                    decoded_chunks.append(chunk.decode("utf-8", errors="replace"))
            else:
                decoded_chunks.append(str(chunk))
        text = "".join(decoded_chunks)
    except Exception:
        text = str(val)
    text = _CTRL_AND_BIDI_RE.sub(" ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > max_len:
        text = text[:max_len].rstrip()
    return text


class _SafeHTMLStripper(HTMLParser):
    """Strips scripts, styles, comments, and visually hidden elements."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._skip_stack: list[str] = []
        self._chunks: list[str] = []
        self.hidden_blocks_dropped = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        style = attr_map.get("style", "")
        is_hidden = (
            t in _SKIP_TAGS
            or "hidden" in attr_map
            or attr_map.get("aria-hidden", "").lower() == "true"
            or bool(_HIDDEN_STYLE_RE.search(style))
        )
        if self._skip_depth > 0:
            self._skip_depth += 1
            self._skip_stack.append(t)
            return
        if is_hidden:
            self._skip_depth = 1
            self._skip_stack.append(t)
            self.hidden_blocks_dropped += 1
            return
        if t in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._skip_depth > 0:
            if self._skip_stack:
                self._skip_stack.pop()
            self._skip_depth -= 1
            return
        if t in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_comment(self, data: str) -> None:
        # Always drop HTML comments (common prompt-injection carrier)
        self.hidden_blocks_dropped += 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = html.unescape("".join(self._chunks))
        raw = _CTRL_AND_BIDI_RE.sub(" ", raw)
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
        return "\n".join(ln for ln in lines if ln)


_VIEW_IMG_RE = re.compile(
    r"(?:View image|Follow image link):\s*\(https?://[^)\s]*\)|Caption:\s*(?=\s|$)",
    re.IGNORECASE,
)
_MD_LINK_RE = re.compile(r"\[([^\]]{1,140})\]\((https?://[^)\s]+)\)")
_URL_ANY_RE = re.compile(r"https?://[^\s<>\"')]+")
_LINKEDIN_JOB_ID_RE = re.compile(r"linkedin\.com/(?:comm/)?jobs/view/(?:[^/\s?#]+-)?(\d{5,15})", re.IGNORECASE)
_READABLE_HIDE_RE = re.compile(r"(display\s*:\s*none|visibility\s*:\s*hidden)", re.IGNORECASE)


def _clean_display_url(url: str) -> str:
    """Shorten LinkedIn job URLs and strip noisy tracking params while keeping real clickable URLs."""
    m_li = _LINKEDIN_JOB_ID_RE.search(url or "")
    if m_li:
        return f"https://www.linkedin.com/jobs/view/{m_li.group(1)}/"
    # Strip common tracking params
    if "?" not in url:
        return url
    base, q = url.split("?", 1)
    keep = []
    for part in q.split("&"):
        k = part.split("=", 1)[0].lower()
        if k in ("trk", "trackingid", "refid", "midtoken", "midsig", "lipi", "ebp", "originalSubdomain".lower(), "t") or k.startswith(("utm_", "mc_")):
            continue
        if part:
            keep.append(part)
    if not keep:
        return base
    cleaned = base + "?" + "&".join(keep)
    return cleaned if len(cleaned) <= 240 else base


class _ReadableHTMLParser(HTMLParser):
    """Extracts clean human-readable text preserving line breaks and entities."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        style = attr_map.get("style", "")
        if self._skip_depth > 0:
            self._skip_depth += 1
            return
        if t in _SKIP_TAGS or "hidden" in attr_map or bool(_READABLE_HIDE_RE.search(style)):
            self._skip_depth = 1
            return
        if t in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if t in _BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = html.unescape("".join(self._chunks))
        raw = raw.replace("\r\n", "\n").replace("\r", "\n")
        raw = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069\u200b-\u200f]+", " ", raw)
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.split("\n")]
        # Collapse excessive blank lines while keeping paragraph separation
        out: list[str] = []
        blanks = 0
        for ln in lines:
            if not ln:
                blanks += 1
                if blanks <= 1 and out:
                    out.append("")
            else:
                blanks = 0
                out.append(ln)
        return "\n".join(out).strip()


def clean_readable_email_text(text: str, max_len: int = 24000) -> str:
    """Decode entities, strip Beehiiv image/caption noise, keep clean clickable URLs & line breaks."""
    s = html.unescape(text or "")
    s = _VIEW_IMG_RE.sub(" ", s)
    def _md_repl(m: re.Match[str]) -> str:
        lbl = m.group(1).strip()
        u = _clean_display_url(m.group(2).strip())
        return f"{lbl} ({u})" if u.startswith("https://") and len(u) <= 180 else lbl
    s = _MD_LINK_RE.sub(_md_repl, s)
    s = _URL_ANY_RE.sub(lambda m: _clean_display_url(m.group(0)), s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069\u200b-\u200f]+", " ", s)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in s.split("\n")]
    out: list[str] = []
    for ln in lines:
        if ln or (out and out[-1] != ""):
            out.append(ln)
    res = "\n".join(out).strip()
    return res[:max_len]


def strip_html(html_text: str) -> tuple[str, int]:
    stripper = _SafeHTMLStripper()
    stripper.feed(html_text)
    stripper.close()
    return stripper.get_text(), stripper.hidden_blocks_dropped


def strip_html_readable(html_text: str) -> str:
    parser = _ReadableHTMLParser()
    parser.feed(html_text)
    parser.close()
    return parser.get_text()


def _b64url_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _walk_gmail_payload(
    part: dict[str, Any],
    plain_parts: list[str],
    html_parts: list[str],
    attachments: list[dict[str, Any]],
) -> None:
    mime = (part.get("mimeType") or "").lower()
    filename = sanitize_header_text(part.get("filename") or "", max_len=256)
    body = part.get("body") or {}
    data = body.get("data") or ""

    if filename or body.get("attachmentId"):
        # Attachment metadata ONLY; never append bytes to LLM text!
        raw_bytes = _b64url_decode(data) if data else b""
        size = int(body.get("size") or len(raw_bytes))
        sha = hashlib.sha256(raw_bytes).hexdigest() if raw_bytes else hashlib.sha256(f"{filename}:{mime}:{size}".encode("utf-8")).hexdigest()
        attachments.append(
            {
                "name": filename or "unnamed_attachment",
                "mime_type": mime or "application/octet-stream",
                "size_bytes": max(0, size),
                "sha256": sha,
            }
        )
        return

    if data:
        try:
            decoded = _b64url_decode(data).decode("utf-8", errors="replace")
        except Exception:
            decoded = ""
        if mime == "text/plain":
            plain_parts.append(decoded)
        elif mime == "text/html":
            html_parts.append(decoded)

    for child in part.get("parts") or []:
        if isinstance(child, dict):
            _walk_gmail_payload(child, plain_parts, html_parts, attachments)


def parse_gmail_message(msg: dict[str, Any]) -> dict[str, Any]:
    """Converts a Gmail API message JSON into transient analysis text + safe metadata."""
    payload = msg.get("payload") or {}
    headers_map: dict[str, str] = {}
    for h in payload.get("headers") or []:
        k = (h.get("name") or "").lower()
        if k and k not in headers_map:
            headers_map[k] = h.get("value") or ""

    from_raw = headers_map.get("from", "")
    sender_display, sender_addr = email.utils.parseaddr(sanitize_header_text(from_raw, max_len=256))
    sender_display = sanitize_header_text(sender_display, max_len=128)
    sender_addr = sanitize_header_text(sender_addr or from_raw, max_len=256).lower()

    to_raw = sanitize_header_text(headers_map.get("to", ""), max_len=512)
    cc_raw = sanitize_header_text(headers_map.get("cc", ""), max_len=512)
    subject = sanitize_header_text(headers_map.get("subject", ""), max_len=256)
    rfc_msgid = sanitize_header_text(headers_map.get("message-id", ""), max_len=256)
    in_reply_to = sanitize_header_text(headers_map.get("in-reply-to", ""), max_len=256)
    references = sanitize_header_text(headers_map.get("references", ""), max_len=512)
    list_unsub = sanitize_header_text(headers_map.get("list-unsubscribe", ""), max_len=256)

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []
    _walk_gmail_payload(payload, plain_parts, html_parts, attachments)

    hidden_dropped = 0
    html_text = ""
    readable_html = ""
    if html_parts:
        raw_html = "\n".join(html_parts)
        html_text, hidden_dropped = strip_html(raw_html)
        readable_html = strip_html_readable(raw_html)
    plain_raw = "\n".join(plain_parts)
    plain_text = _CTRL_AND_BIDI_RE.sub(" ", plain_raw)
    plain_text = re.sub(r"[ \t]+", " ", plain_text).strip()
    readable_plain = clean_readable_email_text(plain_raw)
    readable_html_clean = clean_readable_email_text(readable_html)
    # Prefer richer HTML text when plain-text part is a stub (e.g. "Click here to unsubscribe") or truncated
    if readable_html_clean and (not readable_plain or len(readable_html_clean) > max(len(readable_plain) * 1.4, len(readable_plain) + 80)):
        readable_body = readable_html_clean
    elif readable_plain:
        readable_body = readable_plain
    elif readable_html_clean:
        readable_body = readable_html_clean
    else:
        readable_body = clean_readable_email_text(msg.get("snippet", ""), max_len=2000)

    # Defend against multipart/alternative mismatch: if both exist, combine sanitized text
    # concisely so hidden-instruction discrepancies are never silently trusted.
    if plain_text and html_text:
        if plain_text[:200] != html_text[:200]:
            analysis_text = (plain_text + "\n\n[sanitized_html_text]\n" + html_text).strip()
        else:
            analysis_text = plain_text
    else:
        analysis_text = plain_text or html_text or sanitize_header_text(msg.get("snippet", ""), max_len=500)

    # Cap transient text sent to worker
    if len(analysis_text) > 16384:
        analysis_text = analysis_text[:16384]

    raw_bytes_for_hash = (("\n".join(plain_parts)) + "\n" + ("\n".join(html_parts)) + "\n" + subject).encode("utf-8", errors="replace")
    body_sha256 = hashlib.sha256(raw_bytes_for_hash).hexdigest()

    return {
        "message_id": str(msg["id"]),
        "thread_id": str(msg.get("threadId") or msg["id"]),
        "rfc_message_id": rfc_msgid,
        "in_reply_to": in_reply_to,
        "references": references,
        "sender_addr": sender_addr,
        "sender_display": sender_display,
        "recipient_addrs": to_raw,
        "cc_addrs": cc_raw,
        "subject_sanitized": subject,
        "received_ts": str(msg.get("internalDate") or ""),
        "labels": list(msg.get("labelIds") or []),
        "list_unsubscribe": bool(list_unsub),
        # Never copy raw body text into snippet_sanitized (body stays transient in RAM only).
        "snippet_sanitized": "",
        "attachment_meta": attachments[:10],
        "has_attachments": len(attachments) > 0,
        "hidden_html_dropped": hidden_dropped,
        "body_sha256": body_sha256,
        # Clean human-readable text for local SQLite viewing
        "readable_body": readable_body,
        # TRANSIENT ONLY — never sent to broker DB!
        "_transient_text": analysis_text,
    }
