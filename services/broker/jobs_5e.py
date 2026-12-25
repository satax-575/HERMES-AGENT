"""Phase 5E core logic: job canonicalization, URL safety, deterministic fit, retention purge, and alert parsing."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import urllib.parse
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from schema import utc_now_iso
from validation import sanitize_header_text

JOB_RETENTION_DAYS = 60
_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|system\s*prompt|call\s+send_email|<script[^>]*>.*?</script>|javascript:)",
    re.IGNORECASE | re.DOTALL,
)
_SKILL_TOKEN_RE = re.compile(r"[a-z0-9+#.]{2,32}")


def canonical_job_key(company: str, title: str, location: str) -> str:
    norm = "|".join(
        re.sub(r"\s+", " ", sanitize_header_text(v, 256).lower()).strip()
        for v in (company, title, location)
    )
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def validate_job_url(url: str, allowed_host: str) -> str:
    """Accept ONLY https:// URLs whose hostname matches allowed_host (or subdomain). Reject javascript:, data:, etc."""
    s = (url or "").strip()
    if not s:
        return ""
    low = s.lower()
    if low.startswith(("javascript:", "data:", "vbscript:", "file:")):
        return ""
    try:
        parsed = urllib.parse.urlparse(s)
    except Exception:
        return ""
    if parsed.scheme != "https":
        return ""
    host = (parsed.hostname or "").lower()
    ah = (allowed_host or "").lower().strip()
    if not host or not ah:
        return ""
    if host != ah and not host.endswith("." + ah):
        return ""
    return sanitize_header_text(s, 512)


def sanitize_job_text(text: str, max_len: int = 8192) -> str:
    clean = _INJECTION_RE.sub(" [sanitized] ", text or "")
    clean = re.sub(r"<[^>]+>", " ", clean)
    clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+", " ", clean)
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean[:max_len]


def upsert_job(
    conn: sqlite3.Connection,
    *,
    source_key: str,
    source_ref: str,
    title: str,
    company: str,
    location: str,
    posted_at: str = "",
    url: str = "",
    description: str = "",
    criteria: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    src = conn.execute("SELECT allowed_host FROM job_sources WHERE source_key = ?", (source_key,)).fetchone()
    if not src:
        raise ValueError(f"Unknown job source: {source_key}")
    allowed_host = str(src["allowed_host"] or "")
    ck = canonical_job_key(company, title, location)
    ex = conn.execute("SELECT job_id FROM jobs WHERE canonical_key = ?", (ck,)).fetchone()
    if ex:
        return {"status": "duplicate", "job_id": str(ex["job_id"]), "canonical_key": ck}

    jid = str(uuid.uuid4())
    now = utc_now_iso()
    exp = (datetime.now(timezone.utc) + timedelta(days=JOB_RETENTION_DAYS)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    safe_url = validate_job_url(url, allowed_host) if allowed_host else ""
    safe_desc = sanitize_job_text(description)
    conn.execute(
        """
        INSERT INTO jobs
        (job_id, source_key, source_ref, canonical_key, title, company, location, posted_at, url_inert, description_text, trust_level, status, fetched_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'untrusted', 'new', ?, ?)
        """,
        (jid, source_key, sanitize_header_text(source_ref, 128), ck, sanitize_header_text(title, 200),
         sanitize_header_text(company, 160), sanitize_header_text(location, 160),
         sanitize_header_text(posted_at, 64), safe_url, safe_desc, now, exp),
    )
    crit_ids = []
    for c in (criteria or []):
        cid = str(uuid.uuid4())
        kind = "must" if c.get("kind") == "must" else "nice"
        req = sanitize_header_text(c.get("requirement_text") or "", 256)
        snip = sanitize_job_text(c.get("evidence_snippet") or "", 300)
        if req:
            conn.execute(
                "INSERT INTO job_criteria (criterion_id, job_id, kind, requirement_text, evidence_snippet, extraction_status) VALUES (?, ?, ?, ?, ?, 'validated')",
                (cid, jid, kind, req, snip),
            )
            crit_ids.append(cid)
    return {"status": "created", "job_id": jid, "canonical_key": ck, "url_accepted": bool(safe_url), "criteria_count": len(crit_ids)}


def evaluate_job_fit(conn: sqlite3.Connection, job_id: str) -> dict[str, Any]:
    """Deterministic fit evaluator: matches criteria ONLY against approved profile_facts.
    Any unsupported requirement is 'unknown' or 'missing', NEVER 'met'.
    """
    conn.execute("DELETE FROM job_fit WHERE job_id = ?", (job_id,))
    approved = conn.execute("SELECT fact_id, fact_key, value_json FROM profile_facts WHERE status = 'approved'").fetchall()
    fact_index = [(str(r["fact_id"]), (str(r["fact_key"]) + " " + str(r["value_json"])).lower()) for r in approved]
    crits = conn.execute("SELECT criterion_id, kind, requirement_text FROM job_criteria WHERE job_id = ?", (job_id,)).fetchall()

    must_total = must_met = must_missing = must_unknown = 0
    for c in crits:
        req = str(c["requirement_text"]).lower()
        toks = [t for t in _SKILL_TOKEN_RE.findall(req) if t not in {"with", "from", "that", "this", "have", "must", "nice", "years", "year", "experience", "knowledge", "strong", "skills", "skill", "plus"}]
        cited = None
        if toks:
            for fid, ftext in fact_index:
                if all(t in ftext for t in toks):
                    cited = fid
                    break
        if cited:
            verdict = "met"
            note = "Supported by approved profile fact."
        elif c["kind"] == "must":
            verdict = "missing"
            note = "No approved profile fact satisfies this must-have."
        else:
            verdict = "unknown"
            note = "No approved profile fact found for this nice-to-have."

        conn.execute(
            "INSERT INTO job_fit (fit_id, job_id, criterion_id, verdict, cited_fact_id, summary_note) VALUES (?, ?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), job_id, str(c["criterion_id"]), verdict, cited, note),
        )
        if c["kind"] == "must":
            must_total += 1
            if verdict == "met":
                must_met += 1
            elif verdict == "missing":
                must_missing += 1
            else:
                must_unknown += 1
    return {
        "job_id": job_id,
        "must_total": must_total,
        "must_met": must_met,
        "must_missing": must_missing,
        "must_unknown": must_unknown,
        "all_must_met": (must_total > 0 and must_met == must_total),
    }


def purge_expired_jobs(conn: sqlite3.Connection, now_iso: str | None = None) -> int:
    cur = now_iso or utc_now_iso()
    rows = conn.execute(
        "SELECT job_id FROM jobs WHERE status = 'new' AND expires_at < ?",
        (cur,),
    ).fetchall()
    for r in rows:
        conn.execute(
            "UPDATE jobs SET status = 'expired', description_text = '' WHERE job_id = ?",
            (str(r["job_id"]),),
        )
    return len(rows)


def build_public_search_params(prefs: dict[str, Any]) -> dict[str, str]:
    """Allowlists ONLY preference keywords and locations — never sends private profile or email data."""
    kw = [sanitize_header_text(x, 64) for x in (prefs.get("keywords") or []) if str(x).strip()][:5]
    loc = [sanitize_header_text(x, 64) for x in (prefs.get("locations") or []) if str(x).strip()][:3]
    return {"what": " ".join(kw), "where": " ".join(loc)}


_LINKEDIN_JOB_URL_RE = re.compile(
    r"https://[a-z0-9.-]*linkedin\.com/(?:comm/)?jobs/(?:view|collections/[^\s<>\"')?]+/)[^\s<>\"')]*",
    re.IGNORECASE,
)
_LINKEDIN_VIEW_ID_RE = re.compile(r"/jobs/view/(?:[^/\s?#]+-)?(\d{5,15})(?:[/?#]|$)", re.IGNORECASE)
_DIGEST_HEADER_RE = re.compile(
    r"^(?:\d+\s+new\s+jobs?|your\s+job\s+alert|new\s+jobs?\s+matching|jobs?\s+for\s+you|see\s+all\s+jobs|manage\s+your\s+job\s+alerts?|unsubscribe|view\s+job|apply\s+now|learn\s+more|this\s+email\s+was\s+intended|linkedin\s+corporation|©\s*20\d{2}|privacy\s+policy|help\s+center|actively\s+recruiting|be\s+an\s+early\s+applicant|easy\s+apply|promoted|posted\s+on|saved\s+search|similar\s+jobs)",
    re.IGNORECASE,
)
_REMOTE_MODE_RE = re.compile(r"\b(full\s+remote(?:\s+position)?|fully\s+remote|remote|hybrid|on-?site|onsite|work\s+from\s+home)\b", re.IGNORECASE)
_REL_DATE_RE = re.compile(r"\b(\d{1,2})\s+(hour|day|week|month)s?\s+ago\b", re.IGNORECASE)
_ISO_DATE_RE = re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b")
_ALERT_PREFIX_RE = re.compile(r"^(?:job\s+alert|new\s+job|recommended\s+job|recommended|re|fwd)\s*:\s*", re.IGNORECASE)
_ROLE_SPLIT_RE = re.compile(
    r"\b((?:senior|sr\.?|junior|jr\.?|lead|staff|principal|associate|graduate|intern|entry[- ]level|founding|chief|head\s+of|vp|director)?\s*"
    r"(?:ai|ml|machine\s+learning|deep\s+learning|data|software|backend|frontend|full[- ]?stack|platform|systems|cloud|devops|sre|research|applied|nlp|llm|computer\s+vision|analytics|product|security|qa|test|embedded|mobile|ios|android|python|java|rust|go|react|node)\b.*)$",
    re.IGNORECASE,
)


def _clean_linkedin_job_url(raw_url: str) -> str:
    """Validate and canonicalize an inert linkedin.com job URL (strip tracking params)."""
    validated = validate_job_url(raw_url, "linkedin.com")
    if not validated:
        return ""
    m_id = _LINKEDIN_VIEW_ID_RE.search(validated)
    if m_id:
        return f"https://www.linkedin.com/jobs/view/{m_id.group(1)}/"
    # Strip noisy tracking query params from non-view job URLs
    try:
        p = urllib.parse.urlparse(validated)
        clean = urllib.parse.urlunparse(("https", p.hostname or "www.linkedin.com", p.path, "", "", ""))
        return validate_job_url(clean, "linkedin.com")
    except Exception:
        return validated


def _extract_posted_date(text: str, fallback_date: str = "") -> str:
    m_dt = _ISO_DATE_RE.search(text or "")
    if m_dt:
        return m_dt.group(1)
    m_rel = _REL_DATE_RE.search(text or "")
    if m_rel:
        qty = int(m_rel.group(1))
        unit = m_rel.group(2).lower()
        base_dt = datetime.now(timezone.utc)
        if fallback_date and _ISO_DATE_RE.fullmatch(fallback_date[:10]):
            try:
                base_dt = datetime.strptime(fallback_date[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except Exception:
                pass
        days = {"hour": 0, "day": qty, "week": qty * 7, "month": qty * 30}.get(unit, 0)
        return (base_dt - timedelta(days=days)).strftime("%Y-%m-%d")
    if fallback_date and len(fallback_date) >= 10 and _ISO_DATE_RE.fullmatch(fallback_date[:10]):
        return fallback_date[:10]
    return ""


def _is_generic_digest_line(line: str) -> bool:
    s = (line or "").strip()
    if not s or len(s) < 3:
        return True
    if s.startswith(("http://", "https://", "www.")):
        return True
    if re.fullmatch(r"[-=_*•·|\s]{2,}", s):
        return True
    if _DIGEST_HEADER_RE.match(s):
        return True
    return False


def _split_subject_fields(subj: str) -> tuple[str, str, str]:
    """Parse common LinkedIn single-job subject shapes into (title, company, location).
    ASSUMED shapes include:
      - 'Title at Company'
      - 'Company Title | Full remote position'
      - 'Title - Company - Location'
      - 'Title · Company · Location'
    """
    s = sanitize_header_text(subj, 256)
    # Remove leading alert prefixes
    while _ALERT_PREFIX_RE.match(s):
        s = _ALERT_PREFIX_RE.sub("", s).strip()
    # Strip trailing quote wrappers / LinkedIn branding
    s = re.sub(r"\s*[-|·]\s*linkedin\s*$", "", s, flags=re.IGNORECASE).strip()
    title = s
    company = ""
    location = ""

    # Pipe-separated: e.g. "Randstad Japan AI Engineer | Full remote position"
    if "|" in s:
        parts = [p.strip() for p in s.split("|") if p.strip()]
        if len(parts) >= 2:
            left = parts[0]
            right = " | ".join(parts[1:])
            if _REMOTE_MODE_RE.search(right) or re.search(r"\b(india|japan|tokyo|bengaluru|bangalore|mumbai|hyderabad|delhi|pune|remote|usa|uk|london|berlin|singapore|europe|worldwide)\b", right, re.IGNORECASE):
                location = sanitize_header_text(right, 100)
                title = left
            elif len(parts) == 2:
                title = left
                location = sanitize_header_text(right, 100)
            else:
                title = left
                company = sanitize_header_text(parts[1], 120)
                location = sanitize_header_text(parts[2], 100)

    # "You may be a fit for <Company>'s <Role> role" (handles straight ' and curly ’ apostrophes)
    m_fit = re.search(
        r"^(?:you\s+may\s+be\s+a\s+fit\s+for|new\s+role\s+at)\s+([A-Za-z0-9 &.,'-]+?)['\u2019]s?\s+(.+?)(?:\s+role)?$",
        title,
        re.IGNORECASE,
    )
    if m_fit and not company:
        company = sanitize_header_text(m_fit.group(1), 120)
        title = sanitize_header_text(m_fit.group(2), 180)

    # Legacy "Title at Company" (possibly with "in Location")
    m_tc = re.search(r"^(.*?)\s+at\s+([A-Za-z0-9 &.,'-]{2,60}?)(?:\s+in\s+([A-Za-z ,()-]{2,40}))?$", title, re.IGNORECASE)
    if m_tc and not company:
        title = sanitize_header_text(m_tc.group(1), 180)
        company = sanitize_header_text(m_tc.group(2), 120)
        if m_tc.group(3) and not location:
            location = sanitize_header_text(m_tc.group(3), 100)
    elif " · " in title and not company:
        parts = [p.strip() for p in title.split(" · ") if p.strip()]
        if len(parts) >= 2:
            title = sanitize_header_text(parts[0], 180)
            company = sanitize_header_text(parts[1], 120)
            if len(parts) >= 3 and not location:
                location = sanitize_header_text(parts[2], 100)
    elif " - " in title and not company:
        parts = [p.strip() for p in title.split(" - ") if p.strip()]
        if len(parts) >= 2:
            title = sanitize_header_text(parts[0], 180)
            company = sanitize_header_text(parts[1], 120)
            if len(parts) >= 3 and not location:
                location = sanitize_header_text(parts[2], 100)

    # Heuristic for "Randstad Japan AI Engineer" when no explicit separator was found
    if not company:
        m_role = _ROLE_SPLIT_RE.search(title)
        if m_role and m_role.start() >= 3:
            prefix = title[: m_role.start()].strip(" ,:-·")
            rest = m_role.group(1).strip(" ,:-·")
            if prefix and rest and len(prefix.split()) <= 4:
                company = sanitize_header_text(prefix, 120)
                title = sanitize_header_text(rest, 180)

    return sanitize_header_text(title, 180), sanitize_header_text(company, 120), sanitize_header_text(location, 100)


def _parse_digest_blocks(raw_text: str, fallback_date: str = "") -> list[dict[str, str]]:
    """Extract multiple job cards from an ASSUMED LinkedIn digest alert email body."""
    if not raw_text:
        return []
    # Split lines preserving URLs before sanitization strips them
    lines = [ln.strip() for ln in re.split(r"[\r\n]+", raw_text) if ln.strip()]
    jobs: list[dict[str, str]] = []
    seen_keys: set[str] = set()

    # Anchor on LinkedIn /jobs/view/<id> URLs first (most reliable digest boundary)
    url_indices = [i for i, ln in enumerate(lines) if _LINKEDIN_JOB_URL_RE.search(ln)]
    if len(url_indices) >= 2 or (len(url_indices) == 1 and len(lines) >= 3):
        prev_end = 0
        for idx in url_indices:
            m_u = _LINKEDIN_JOB_URL_RE.search(lines[idx])
            link = _clean_linkedin_job_url(m_u.group(0)) if m_u else ""
            # Collect candidate text lines immediately preceding the URL (bounded window)
            window_start = max(prev_end, idx - 6)
            block_lines = [
                sanitize_job_text(ln, 240)
                for ln in lines[window_start:idx]
                if not _is_generic_digest_line(sanitize_job_text(ln, 240))
            ]
            # Also check inline text on the URL line itself
            url_line_rest = sanitize_job_text(_LINKEDIN_JOB_URL_RE.sub(" ", lines[idx]), 200)
            if url_line_rest and not _is_generic_digest_line(url_line_rest):
                block_lines.append(url_line_rest)
            prev_end = idx + 1
            if not block_lines:
                continue
            title = ""
            company = ""
            location = ""
            posted_at = _extract_posted_date(" ".join(lines[max(0, window_start):min(len(lines), idx + 2)]), fallback_date)

            if len(block_lines) == 1:
                title, company, location = _split_subject_fields(block_lines[0])
            else:
                first = block_lines[0]
                if " · " in first or " | " in first or " at " in first.lower():
                    title, company, location = _split_subject_fields(first)
                else:
                    title = sanitize_header_text(first, 180)
                    meta_line = block_lines[1]
                    if " · " in meta_line:
                        mp = [p.strip() for p in meta_line.split(" · ") if p.strip()]
                        company = sanitize_header_text(mp[0], 120)
                        if len(mp) >= 2:
                            location = sanitize_header_text(mp[1], 100)
                    elif " - " in meta_line:
                        mp = [p.strip() for p in meta_line.split(" - ") if p.strip()]
                        company = sanitize_header_text(mp[0], 120)
                        if len(mp) >= 2:
                            location = sanitize_header_text(mp[1], 100)
                    else:
                        company = sanitize_header_text(meta_line, 120)
                if not location and len(block_lines) >= 3:
                    cand_loc = block_lines[2]
                    if not _REL_DATE_RE.search(cand_loc) and not _ISO_DATE_RE.search(cand_loc):
                        location = sanitize_header_text(re.sub(r"^location\s*:\s*", "", cand_loc, flags=re.IGNORECASE), 100)
                    else:
                        posted_at = _extract_posted_date(cand_loc, fallback_date)

            if not title or len(title) < 3 or _DIGEST_HEADER_RE.match(title):
                continue
            dedupe_k = canonical_job_key(company, title, location)
            if dedupe_k in seen_keys:
                continue
            seen_keys.add(dedupe_k)
            jobs.append({
                "title": title,
                "company": company,
                "location": location,
                "posted_at": posted_at,
                "url_inert": link,
                "trust_level": "untrusted",
            })
        if jobs:
            return jobs

    # Fallback: separator-delimited digest blocks without inline URLs
    sep_blocks = [b.strip() for b in re.split(r"(?:\n\s*[-=_]{3,}\s*\n|\n\s*\n)", raw_text) if b.strip()]
    if len(sep_blocks) >= 2:
        for blk in sep_blocks:
            blines = [sanitize_job_text(ln, 240) for ln in blk.splitlines() if not _is_generic_digest_line(sanitize_job_text(ln, 240))]
            if len(blines) < 2:
                continue
            if not any(_ROLE_SPLIT_RE.search(blines[0]) or _REMOTE_MODE_RE.search(" ".join(blines)) or " at " in blines[0].lower() for _ in (0,)):
                continue
            title = sanitize_header_text(blines[0], 180)
            company = sanitize_header_text(blines[1].split(" · ")[0].split(" - ")[0], 120)
            location = ""
            if " · " in blines[1]:
                location = sanitize_header_text(blines[1].split(" · ", 1)[1], 100)
            elif len(blines) >= 3:
                location = sanitize_header_text(blines[2], 100)
            m_u = _LINKEDIN_JOB_URL_RE.search(blk)
            link = _clean_linkedin_job_url(m_u.group(0)) if m_u else ""
            posted_at = _extract_posted_date(blk, fallback_date)
            dedupe_k = canonical_job_key(company, title, location)
            if dedupe_k in seen_keys or len(title) < 3:
                continue
            seen_keys.add(dedupe_k)
            jobs.append({
                "title": title,
                "company": company,
                "location": location,
                "posted_at": posted_at,
                "url_inert": link,
                "trust_level": "untrusted",
            })
    return jobs


def _extract_single_location(clean_body: str, fallback_loc: str = "") -> str:
    m_loc = re.search(r"\b(?:location|where)\s*:\s*([A-Za-z0-9 ,()/.-]{2,60}?)(?=\s+(?:posted|date|on|http|\||·)|\s*$)", clean_body, re.IGNORECASE)
    if m_loc:
        return sanitize_header_text(m_loc.group(1), 100)
    m_in = re.search(r"\bin\s+([A-Za-z][A-Za-z ,()-]{2,40}?)(?=\s+(?:posted|date|on|http|\||·)|\s*$)", clean_body, re.IGNORECASE)
    if m_in:
        return sanitize_header_text(m_in.group(1), 100)
    m_rm = _REMOTE_MODE_RE.search(clean_body)
    if m_rm:
        return sanitize_header_text(m_rm.group(1), 100)
    return sanitize_header_text(fallback_loc, 100)


def parse_linkedin_job_alerts(subject: str, text: str, fallback_posted_at: str = "") -> list[dict[str, str]]:
    """Parse single-job or digest LinkedIn job-alert emails (untrusted, inert link, zero fetch).
    Returns [] when no meaningful job entry can be extracted (caller records unparsed_job_alert).
    """
    raw_subj = sanitize_header_text(subject, 256)
    clean_subj = sanitize_job_text(raw_subj, 256)
    raw_text = text or ""
    clean_body = sanitize_job_text(raw_text, 8192)
    fallback_date = (fallback_posted_at or "")[:10]

    # 1. Try multi-job digest extraction from body first
    digest_jobs = _parse_digest_blocks(raw_text, fallback_date=fallback_date)
    is_digest_subject = bool(re.search(r"(\d+\s+new\s+jobs?|your\s+job\s+alert|new\s+jobs?\s+matching|jobs?\s+for\s+you|daily\s+job\s+digest|weekly\s+job\s+digest)", clean_subj, re.IGNORECASE))
    if len(digest_jobs) >= 2 or (digest_jobs and is_digest_subject):
        return digest_jobs

    # 2. If digest subject with zero parsed body blocks, report unparsed (never create junk job named "5 new jobs for you")
    if is_digest_subject and not digest_jobs:
        return []

    # 3. Single-job subject + body enrichment (subject is authoritative for title/company; body enriches location/date/link)
    if digest_jobs and len(digest_jobs) == 1:
        dj = dict(digest_jobs[0])
        st, sc, sl = _split_subject_fields(clean_subj)
        if st and sc:
            # Prefer subject's title/company over heuristic body labels like "Location: ..."
            return [{
                "title": st,
                "company": sc,
                "location": sl or _extract_single_location(clean_body, dj.get("location", "")),
                "posted_at": dj.get("posted_at") or _extract_posted_date(clean_body, fallback_date),
                "url_inert": dj.get("url_inert", ""),
                "trust_level": "untrusted",
            }]
        if st and not sc and _ROLE_SPLIT_RE.search(dj["company"]) and not _ROLE_SPLIT_RE.search(dj["title"]):
            dj["title"], dj["company"] = dj["company"], dj["title"]
        if not dj["company"] and sc:
            dj["company"] = sc
        if not dj["location"] and sl:
            dj["location"] = sl
        return [dj]

    # Reject completely empty/generic subjects without a valid LinkedIn job link
    m_url = _LINKEDIN_JOB_URL_RE.search(raw_text)
    link = _clean_linkedin_job_url(m_url.group(0)) if m_url else ""
    if not clean_subj or _DIGEST_HEADER_RE.match(clean_subj) or len(clean_subj) < 4:
        if not link:
            return []

    title, company, location = _split_subject_fields(clean_subj)
    if not title or len(title) < 3 or _DIGEST_HEADER_RE.match(title):
        if not link:
            return []

    # Enrich company / location / posted_at from sanitized body lines
    if not location:
        m_loc = re.search(r"\b(?:location|where)\s*:\s*([A-Za-z0-9 ,()/.-]{2,60})", clean_body, re.IGNORECASE)
        if m_loc:
            location = sanitize_header_text(m_loc.group(1), 100)
        else:
            m_in = re.search(r"\bin\s+([A-Za-z][A-Za-z ,()-]{2,40}?)(?=\s+(?:posted|date|on|http|\||·)|\s*$)", clean_body, re.IGNORECASE)
            if m_in:
                location = sanitize_header_text(m_in.group(1), 100)
            else:
                m_rm = _REMOTE_MODE_RE.search(clean_body)
                if m_rm:
                    location = sanitize_header_text(m_rm.group(1), 100)
    if not company:
        m_co = re.search(r"\b(?:company|employer)\s*:\s*([A-Za-z0-9 &.,'-]{2,80})", clean_body, re.IGNORECASE)
        if m_co:
            company = sanitize_header_text(m_co.group(1), 120)
        else:
            m_at = re.search(r"\bat\s+([A-Z][A-Za-z0-9 &.,'-]{1,50})", clean_body)
            if m_at:
                company = sanitize_header_text(m_at.group(1), 120)

    # Also drop if parsed title looks purely like prompt injection or noise with no company & no link
    if title.replace("[sanitized]", "").strip() == "" and not link:
        return []
    if (not company) and (not location) and (not link) and not _ROLE_SPLIT_RE.search(title):
        return []

    posted_at = _extract_posted_date(clean_body, fallback_date)
    return [{
        "title": title,
        "company": company,
        "location": location,
        "posted_at": posted_at,
        "url_inert": link,
        "trust_level": "untrusted",
    }]


def parse_linkedin_job_alert(subject: str, text: str) -> dict[str, str]:
    """Backwards-compatible single-dict wrapper around parse_linkedin_job_alerts."""
    jobs = parse_linkedin_job_alerts(subject, text)
    if jobs:
        return jobs[0]
    return {
        "title": "",
        "company": "",
        "location": "",
        "posted_at": "",
        "url_inert": "",
        "trust_level": "untrusted",
    }


def extract_job_criteria_from_preferences(
    conn: sqlite3.Connection,
    title: str,
    company: str = "",
    location: str = "",
    text: str = "",
    *,
    max_criteria: int = 8,
) -> list[dict[str, str]]:
    """Deterministically extract soft ('nice') criteria matching job text against user job_preferences.
    NEVER creates rigid 'must' requirements (user policy: maximize recall, no hard skill gating).
    """
    hay_meta = sanitize_job_text(f"{title} {company} {location}", 1024)
    hay_meta_low = hay_meta.lower()
    hay_raw = sanitize_job_text(f"{title} {company} {location} {text or ''}", 4096)
    hay_low = hay_raw.lower()
    if not hay_low:
        return []

    candidates: list[str] = []
    pref_row = conn.execute(
        "SELECT roles_json, keywords_json, nice_to_have_skills_json, locations_json FROM job_preferences WHERE pref_id = 'default'"
    ).fetchone()
    if pref_row:
        for col in ("nice_to_have_skills_json", "roles_json", "keywords_json", "locations_json"):
            try:
                vals = json.loads(pref_row[col] or "[]")
            except Exception:
                vals = []
            for v in vals:
                s = sanitize_header_text(str(v), 80).strip()
                if s and len(s) >= 2:
                    candidates.append(s)
    # Fallback baseline list so criteria still appear even when preferences are empty
    if not candidates:
        candidates = [
            "AI Engineer",
            "Machine Learning",
            "AI Automation",
            "Deep Learning",
            "Python",
            "C++",
            "LLM",
            "RAG",
            "PyTorch",
            "TensorFlow",
            "Backend",
            "Data Science",
            "Data Engineering",
            "MLOps",
            "Robotics",
            "Computer Vision",
            "NLP",
            "Research",
            "Remote",
            "Hybrid",
            "India",
        ]

    # Match longer phrases first, avoid duplicates (case-insensitive)
    seen: set[str] = set()
    unique_cands: list[str] = []
    for c in sorted(candidates, key=lambda x: (-len(x), x.lower())):
        cl = c.lower()
        if cl not in seen:
            seen.add(cl)
            unique_cands.append(c)

    out: list[dict[str, str]] = []
    matched_low: list[str] = []
    for cand in unique_cands:
        cl = cand.lower()
        if len(cl) <= 3:
            found = bool(re.search(rf"(?<![a-z0-9]){re.escape(cl)}(?![a-z0-9])", hay_low))
        else:
            found = cl in hay_low
        if not found:
            continue
        # Skip short substrings already fully covered by a more specific matched phrase (e.g. "ai" inside "ai engineer")
        if any(cl in prev for prev in matched_low):
            continue
        matched_low.append(cl)
        # Never persist raw alert body sentences; quote only metadata (title/company/location)
        if cl in hay_meta_low:
            snip = hay_meta[:120]
        else:
            snip = f"Matched keyword '{cand}' in job alert (source untrusted)."
        out.append({"kind": "nice", "requirement_text": cand, "evidence_snippet": snip})
        if len(out) >= max_criteria:
            break

    # If the title matched nothing specific yet, keep a soft role criterion for visibility
    if not out and title:
        clean_t = sanitize_header_text(title, 120)
        if clean_t:
            out.append({"kind": "nice", "requirement_text": clean_t, "evidence_snippet": clean_t})
    return out


def process_job_alert_message(
    conn: sqlite3.Connection,
    *,
    message_id: str,
    subject: str,
    text: str,
    received_ts: str = "",
    sender_addr: str = "",
) -> dict[str, Any]:
    """Parse a job-alert email transiently into linkedin_alerts, deduped jobs + job_fit, and mail_signals.
    - NEVER stores raw body text.
    - NEVER creates contacts or contact interactions.
    - Records an explicit 'unparsed_job_alert' signal if parsing yields zero jobs.
    """
    from monitor_5f import SIGNAL_RETENTION_DAYS, record_unparsed_job_alert_signal

    mid = sanitize_header_text(message_id, 128)
    safe_subj = sanitize_header_text(subject, 256)
    safe_ts = sanitize_header_text(received_ts, 64)
    now = utc_now_iso()
    fallback_date = safe_ts[:10] if len(safe_ts) >= 10 else now[:10]

    parsed_jobs = parse_linkedin_job_alerts(safe_subj, text or "", fallback_posted_at=fallback_date)
    first_job = parsed_jobs[0] if parsed_jobs else {}

    ex_alert = conn.execute("SELECT alert_id FROM linkedin_alerts WHERE message_id = ?", (mid,)).fetchone()
    if ex_alert:
        alert_id = str(ex_alert["alert_id"])
        alert_dedup = True
    else:
        alert_id = str(uuid.uuid4())
        alert_dedup = False
        conn.execute(
            """
            INSERT INTO linkedin_alerts
            (alert_id, message_id, alert_type, title_sanitized, company_sanitized, link_text_inert, trust_level, received_ts, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'untrusted', ?, ?)
            """,
            (
                alert_id,
                mid,
                "job_alert" if parsed_jobs else "unparsed_job_alert",
                sanitize_header_text(first_job.get("title") or safe_subj, 180),
                sanitize_header_text(first_job.get("company") or "", 120),
                sanitize_header_text(first_job.get("url_inert") or "", 256),
                safe_ts,
                now,
            ),
        )

    if not parsed_jobs:
        sig = record_unparsed_job_alert_signal(
            conn,
            gmail_message_ref=mid,
            subject=safe_subj,
            reason="job_alert_parse_empty",
        )
        return {
            "alert_id": alert_id,
            "deduplicated": alert_dedup,
            "parsed_count": 0,
            "jobs_created": 0,
            "jobs_duplicate": 0,
            "job_ids": [],
            "unparsed_signal": True,
            "signal_id": sig["signal_id"],
            "alert": {"alert_type": "unparsed_job_alert", "title_sanitized": safe_subj, "company_sanitized": "", "link_text_inert": ""},
        }

    created = 0
    dups = 0
    job_ids: list[str] = []
    for idx, jb in enumerate(parsed_jobs):
        src_ref = f"{mid}#{idx + 1}" if len(parsed_jobs) > 1 else mid
        auto_criteria = extract_job_criteria_from_preferences(
            conn,
            title=jb["title"],
            company=jb["company"] or "",
            location=jb["location"] or "",
            text=text or "",
        )
        jr = upsert_job(
            conn,
            source_key="linkedin_alert",
            source_ref=src_ref,
            title=jb["title"],
            company=jb["company"] or "Unknown",
            location=jb["location"],
            posted_at=jb["posted_at"],
            url=jb["url_inert"],
            # Never store raw alert body text!
            description=f"Parsed from job alert {mid} (source untrusted).",
            criteria=auto_criteria,
        )
        jid = str(jr["job_id"])
        job_ids.append(jid)
        if jr.get("status") == "created":
            evaluate_job_fit(conn, jid)
            created += 1
        else:
            dups += 1

    # Ensure mail_signals reflects the parsed job alert cleanly
    ex_sig = conn.execute("SELECT signal_id FROM mail_signals WHERE gmail_message_ref = ?", (mid,)).fetchone()
    sig_status = "actioned" if created > 0 else "seen"
    first_jid = job_ids[0] if job_ids else None
    if ex_sig:
        signal_id = str(ex_sig["signal_id"])
        conn.execute(
            """
            UPDATE mail_signals
            SET category = 'job_alert', reason = ?, title_sanitized = ?, company_sanitized = ?,
                deadline_date = ?, status = ?, related_job_id = ?
            WHERE signal_id = ?
            """,
            (
                f"parsed_{len(parsed_jobs)}_jobs",
                sanitize_header_text(first_job.get("title") or safe_subj, 180),
                sanitize_header_text(first_job.get("company") or "", 80),
                sanitize_header_text(first_job.get("posted_at") or "", 32),
                sig_status,
                first_jid,
                signal_id,
            ),
        )
    else:
        signal_id = str(uuid.uuid4())
        exp = (datetime.now(timezone.utc) + timedelta(days=SIGNAL_RETENTION_DAYS)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        conn.execute(
            """
            INSERT INTO mail_signals
            (signal_id, gmail_message_ref, category, confidence, reason, title_sanitized, company_sanitized, deadline_date, trust_level, status, commitment_proposal_id, related_job_id, created_at, expires_at)
            VALUES (?, ?, 'job_alert', 0.98, ?, ?, ?, ?, 'untrusted', ?, NULL, ?, ?, ?)
            """,
            (
                signal_id,
                mid,
                f"parsed_{len(parsed_jobs)}_jobs",
                sanitize_header_text(first_job.get("title") or safe_subj, 180),
                sanitize_header_text(first_job.get("company") or "", 80),
                sanitize_header_text(first_job.get("posted_at") or "", 32),
                sig_status,
                first_jid,
                now,
                exp,
            ),
        )

    return {
        "alert_id": alert_id,
        "deduplicated": alert_dedup,
        "parsed_count": len(parsed_jobs),
        "jobs_created": created,
        "jobs_duplicate": dups,
        "job_ids": job_ids,
        "unparsed_signal": False,
        "signal_id": signal_id,
        "alert": {
            "alert_type": "job_alert",
            "title_sanitized": sanitize_header_text(first_job.get("title") or safe_subj, 180),
            "company_sanitized": sanitize_header_text(first_job.get("company") or "", 120),
            "link_text_inert": sanitize_header_text(first_job.get("url_inert") or "", 256),
        },
    }
