"""In-memory unit tests for Instagram Layer A (zero Docker, zero file-backed SQLite)."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BROKER_DIR = os.path.join(REPO_ROOT, "services", "broker")
CONSOLE_PATH = os.path.join(REPO_ROOT, "services", "console", "console.py")

if BROKER_DIR not in sys.path:
    sys.path.insert(0, BROKER_DIR)

import instagram_layer_a as ig  # noqa: E402
import schema  # noqa: E402
import validation  # noqa: E402


def _mem_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)"
    )
    for ver, sql in schema.MIGRATIONS:
        conn.executescript(sql)
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations VALUES (?, ?, ?)",
            (ver, hashlib.sha256(sql.encode("utf-8")).hexdigest(), schema.utc_now_iso()),
        )
    return conn


class TestInstagramLayerAMemory(unittest.TestCase):
    def test_validator_valid_and_invalid_cases(self) -> None:
        ok = ig.validate_instagram_post(
            caption="Local-first notes from building CareerOS.",
            hashtags="#localfirst #Engineering #localfirst",
            media_filename="cover.jpg",
            media_mime="image/jpeg",
            media_sha256="a" * 64,
            media_width=1080,
            media_height=1350,
            media_size_bytes=500_000,
            alt_text="Minimal architecture diagram",
        )
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["hashtags"], ["#localfirst", "#Engineering"])
        self.assertEqual(ok["errors"], [])

        # PNG allowed, missing alt warns without failing
        ok_png = ig.validate_instagram_post(
            caption="PNG test",
            media_mime="image/png",
            media_width=1080,
            media_height=1080,
            media_size_bytes=120_000,
        )
        self.assertTrue(ok_png["ok"])
        self.assertTrue(any("alt_text" in w for w in ok_png["warnings"]))

        # Bad MIME rejected
        bad_mime = ig.validate_instagram_post(caption="x", media_mime="image/gif")
        self.assertFalse(bad_mime["ok"])

        # Bad aspect ratio & small width rejected
        bad_dim = ig.validate_instagram_post(caption="x", media_width=200, media_height=1000)
        self.assertFalse(bad_dim["ok"])

        # Oversized file rejected
        bad_sz = ig.validate_instagram_post(caption="x", media_size_bytes=9 * 1024 * 1024)
        self.assertFalse(bad_sz["ok"])

        # Caption > 2200 rejected
        bad_cap = ig.validate_instagram_post(caption="a" * 2201)
        self.assertFalse(bad_cap["ok"])

        # > 30 hashtags rejected
        bad_tags = ig.validate_instagram_post(caption="x", hashtags=" ".join(f"#t{i}" for i in range(31)))
        self.assertFalse(bad_tags["ok"])

        # Bad SHA-256 rejected
        bad_sha = ig.validate_instagram_post(caption="x", media_sha256="not-hex")
        self.assertFalse(bad_sha["ok"])

    def test_url_validation(self) -> None:
        self.assertEqual(ig.validate_posted_url(""), "")
        self.assertEqual(
            ig.validate_posted_url("https://www.instagram.com/p/ABC123/"),
            "https://www.instagram.com/p/ABC123/",
        )
        for bad in (
            "http://instagram.com/p/123",
            "javascript:alert(1)",
            "data:text/html,<script>",
            "https://instagram.com/p/bad url",
            "https://localhost/no-dot",
        ):
            with self.assertRaises(validation.ValidationError, msg=bad):
                ig.validate_posted_url(bad)

    def test_ideas_hashtags_templates(self) -> None:
        conn = _mem_db()
        try:
            tpls = ig.build_caption_templates("SQLite WAL")
            self.assertEqual(len(tpls), 3)
            self.assertIn("SQLite WAL", tpls[0]["caption"])

            idea = ig.add_idea(conn, title="WAL internals", hook="Why local beats cloud", category="lesson")
            self.assertEqual(len(ig.list_ideas(conn)), 1)
            self.assertTrue(ig.delete_idea(conn, idea["id"]))
            self.assertEqual(len(ig.list_ideas(conn)), 0)

            hs = ig.upsert_hashtag_set(conn, name="systems", raw_tags="#SQL #sqlite, #SQL #bad!tag")
            self.assertEqual(hs["tags"], ["#SQL", "#sqlite"])
            self.assertEqual(len(ig.list_hashtag_sets(conn)), 1)
            self.assertTrue(ig.delete_hashtag_set(conn, hs["id"]))
            self.assertEqual(len(ig.list_hashtag_sets(conn)), 0)
        finally:
            conn.close()

    def test_post_pack_and_mark_posted_require_approval(self) -> None:
        conn = _mem_db()
        try:
            now = schema.utc_now_iso()
            did = "11111111-1111-1111-1111-111111111111"
            aid = "22222222-2222-2222-2222-222222222222"
            cap = "Caption with <script>alert(1)</script>"
            bsha = hashlib.sha256(cap.encode("utf-8")).hexdigest()
            conn.execute(
                "INSERT INTO proposed_actions (action_id, idempotency_key, action_type, target_destination, content_json, attachments_json, action_hash, proposer_role, provenance, status, created_at, expires_at, updated_at) "
                "VALUES (?, 'ig-test-1', 'publish_post', 'instagram:primary', '{}', '[]', 'h', 'console-user', 'p', 'pending_approval', ?, '2099-01-01T00:00:00Z', ?)",
                (aid, now, now),
            )
            conn.execute(
                "INSERT INTO drafts (draft_id, kind, channel_key, subject_sanitized, body_text, body_sha256, segments_json, validation_status, status, action_id, planned_date, media_sha256, created_at, updated_at) "
                "VALUES (?, 'post', 'instagram', 'Test Post', ?, ?, '[]', 'valid', 'in_review', ?, '2026-12-25', ?, ?, ?)",
                (did, cap, bsha, aid, "b" * 64, now, now),
            )
            chk = ig.validate_instagram_post(caption=cap, hashtags="#test", media_filename="img.jpg", media_mime="image/jpeg", media_sha256="b" * 64, media_width=1080, media_height=1080, media_size_bytes=200_000, alt_text="Test alt")
            ig.save_post_meta(conn, did, {"media_filename": "img.jpg", "media_mime": "image/jpeg", "media_width": 1080, "media_height": 1080, "media_size_bytes": 200_000, "alt_text": "Test alt", "hashtags": chk["hashtags"], "checklist": chk})

            # Unapproved draft -> pack not ready & mark-posted refused
            dr = dict(conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (did,)).fetchone())
            pk_unappr = ig.build_post_pack(dr, ig.get_post_meta(conn, did), approval_status="pending_approval")
            self.assertFalse(pk_unappr["ready"])
            with self.assertRaises(validation.ValidationError):
                ig.record_manual_post(conn, draft_id=did, posted_date="2026-12-25", posted_url="https://www.instagram.com/p/XYZ/")

            # Approve -> pack ready, plain-text renders, mark-posted succeeds
            conn.execute("UPDATE proposed_actions SET status = 'approved' WHERE action_id = ?", (aid,))
            pk_ok = ig.build_post_pack(dr, ig.get_post_meta(conn, did), approval_status="approved")
            self.assertTrue(pk_ok["ready"])
            txt = ig.render_post_pack_text(pk_ok)
            self.assertIn("CareerOS Instagram Post Pack", txt)
            self.assertIn("img.jpg", txt)
            self.assertIn("#test", txt)
            self.assertIn("2026-12-25", txt)

            # Reject javascript: URL
            with self.assertRaises(validation.ValidationError):
                ig.record_manual_post(conn, draft_id=did, posted_date="2026-12-25", posted_url="javascript:alert(1)")

            res = ig.record_manual_post(conn, draft_id=did, posted_date="2026-12-25", posted_url="https://www.instagram.com/p/XYZ/")
            self.assertEqual(res["status"], "posted_manually")
            self.assertEqual(conn.execute("SELECT status FROM drafts WHERE draft_id = ?", (did,)).fetchone()[0], "posted_manually")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM audit_events WHERE event_type = 'instagram_posted_manually'").fetchone()[0], 1)
        finally:
            conn.close()

    def test_console_xss_escaping_palette_and_csp(self) -> None:
        with open(CONSOLE_PATH, "r", encoding="utf-8") as f:
            con = f.read()
        self.assertIn("Manual mode (API not connected)", con)
        self.assertIn("script-src 'none'", con)
        self.assertIn('<textarea rows="6" readonly>{_esc(pk.get("caption"))}</textarea>', con)
        self.assertIn('href="{_esc(purl)}" target="_blank" rel="noopener noreferrer"', con)
        self.assertIn("_esc(it.get(\"title\"))", con)
        self.assertIn("_esc(hs.get(\"name\"))", con)
        self.assertIn('style="', con) if False else self.assertEqual(len(re.findall(r'style="[^"]*"', con)), 0)
        for hx in ("#525871", "#857c91", "#cd9fa0", "#f2c1a3", "#f8ccaa"):
            self.assertIn(hx, con.lower(), f"Missing palette color {hx}")
        m_css = re.search(r'STYLE_CSS = """(.*?)"""', con, re.S)
        css = m_css.group(1) if m_css else ""
        self.assertNotRegex(css, r"@import|url\s*\(|data:")
        for action in (
            "/instagram/ideas",
            "/instagram/hashtags",
            "/instagram/drafts",
            "/instagram/drafts/{did}/mark-posted",
        ):
            idx = con.find(f'action="{action}"')
            self.assertNotEqual(idx, -1, f"Missing action {action}")
            self.assertIn('name="csrf_token"', con[idx : idx + 220], f"Missing CSRF on {action}")


if __name__ == "__main__":
    unittest.main()
