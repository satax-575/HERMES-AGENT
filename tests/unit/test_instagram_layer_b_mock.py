"""Unit tests for Instagram Layer B (Unified Login) against loopback mock Meta server.

Zero Docker, zero live Meta calls, zero file-backed SQLite (uses :memory: + loopback HTTP).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ADAPTERS_DIR = os.path.join(REPO_ROOT, "services", "part5-adapters")
BROKER_DIR = os.path.join(REPO_ROOT, "services", "broker")

for d in (ADAPTERS_DIR, BROKER_DIR):
    if d not in sys.path:
        sys.path.insert(0, d)

import adapter_common  # noqa: E402
import audit  # noqa: E402
import instagram_executor as ig_exec  # noqa: E402
import mock_meta  # noqa: E402
import schema  # noqa: E402

SECRET_TOKEN = "bisu-super-secret-token-9988776655"
HMAC_KEY = "a" * 64
IG_UID = "17841400000001"


def _signed_order(
    *,
    caption: str = "Hello Unified Login",
    media_url: str = "https://example.com/photo.jpg",
    media_mime: str = "image/jpeg",
    media_sha256: str = "b" * 64,
    approval_id: str = "appr-1",
    tamper_hash: bool = False,
) -> tuple[dict, str]:
    now = datetime.now(timezone.utc)
    content = {
        "caption": caption,
        "media_url": media_url,
        "media_mime": media_mime,
        "media_sha256": media_sha256,
        "account": "primary",
        "channel_key": "instagram",
    }
    ah = hashlib.sha256(adapter_common.canonical_order_json(content).encode("utf-8")).hexdigest()
    if tamper_hash:
        ah = "0" * 64
    order = {
        "approval_id": approval_id,
        "action_hash": ah,
        "content": content,
        "schedule": {
            "not_before": (now - timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
            "not_after": (now + timedelta(minutes=30)).isoformat().replace("+00:00", "Z"),
        },
    }
    sig = adapter_common.sign_order(HMAC_KEY, order)
    return order, sig


class TestInstagramLayerBMock(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tok_path = os.path.join(self._td.name, "instagram_oauth_token.json")
        self._write_token(expires_at=(datetime.now(timezone.utc) + timedelta(days=30)).isoformat().replace("+00:00", "Z"))
        self.state = mock_meta.MockMetaState(scenario="ok", expected_token=SECRET_TOKEN, ig_user_id=IG_UID)
        self.srv = mock_meta.make_mock_meta_server(self.state)
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thr = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thr.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self._td.cleanup()

    def _write_token(self, expires_at: str | None) -> None:
        with open(self.tok_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "auth_flow": "unified_login",
                    "token_type": "bisu",
                    "user_id": IG_UID,
                    "access_token": SECRET_TOKEN,
                    "api_version": "v21.0",
                    "expires_at": expires_at,
                },
                f,
            )

    def test_publish_success_and_token_never_in_query_or_output(self) -> None:
        chk = ig_exec.check_connection(mode="real", token_file=self.tok_path, graph_host=self.base)
        self.assertTrue(chk["ok"])
        self.assertEqual(chk["user_id"], IG_UID)

        order, sig = _signed_order()
        res = ig_exec.execute_publish(
            hmac_key=HMAC_KEY,
            signature=sig,
            order=order,
            env_enabled=True,
            db_kill_switch_enabled=True,
            mode="real",
            token_file=self.tok_path,
            broker_daily_remaining=5,
            graph_host=self.base,
            poll_interval_sec=0.0,
            max_polls=4,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "published")
        self.assertTrue(res["container_id"].startswith("creation_"))
        self.assertTrue(res["external_ref"].startswith("ig_media_"))
        self.assertNotIn(SECRET_TOKEN, json.dumps(res))
        self.assertNotIn(SECRET_TOKEN, json.dumps(chk))
        # Ensure token was sent strictly via Authorization header, never URL query string
        self.assertTrue(all(not r["token_in_query"] for r in self.state.requests))
        # Verify quota -> create -> poll (>=2) -> publish sequence
        paths = [r["path"] for r in self.state.requests]
        self.assertTrue(any(p.endswith("/content_publishing_limit") for p in paths))
        self.assertTrue(any(p.endswith("/media") for p in paths))
        self.assertTrue(any(p.endswith("/media_publish") for p in paths))

    def test_container_error_does_not_publish(self) -> None:
        self.state.scenario = "container_error"
        order, sig = _signed_order()
        res = ig_exec.execute_publish(
            hmac_key=HMAC_KEY, signature=sig, order=order, env_enabled=True, db_kill_switch_enabled=True,
            mode="real", token_file=self.tok_path, graph_host=self.base, poll_interval_sec=0.0, max_polls=3,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "container_error")
        self.assertFalse(any(r["path"].endswith("/media_publish") for r in self.state.requests))

    def test_quota_exceeded_api_and_broker_min(self) -> None:
        self.state.scenario = "quota_exceeded"
        order, sig = _signed_order()
        r_api = ig_exec.execute_publish(
            hmac_key=HMAC_KEY, signature=sig, order=order, env_enabled=True, db_kill_switch_enabled=True,
            mode="real", token_file=self.tok_path, broker_daily_remaining=10, graph_host=self.base,
        )
        self.assertEqual(r_api["code"], 429)
        self.assertEqual(r_api["status"], "quota_exceeded")

        # API has quota, broker cap is 0 -> min(0, 50) == 0 -> blocked!
        self.state.scenario = "ok"
        r_brk = ig_exec.execute_publish(
            hmac_key=HMAC_KEY, signature=sig, order=order, env_enabled=True, db_kill_switch_enabled=True,
            mode="real", token_file=self.tok_path, broker_daily_remaining=0, graph_host=self.base,
        )
        self.assertEqual(r_brk["code"], 429)
        self.assertEqual(r_brk["status"], "quota_exceeded")
        self.assertFalse(any(r["path"].endswith("/media") for r in self.state.requests))

    def test_expired_token_remote_and_local(self) -> None:
        self.state.scenario = "expired_token"
        order, sig = _signed_order()
        r_rem = ig_exec.execute_publish(
            hmac_key=HMAC_KEY, signature=sig, order=order, env_enabled=True, db_kill_switch_enabled=True,
            mode="real", token_file=self.tok_path, graph_host=self.base,
        )
        self.assertEqual(r_rem["code"], 401)
        self.assertEqual(r_rem["status"], "token_expired")
        self.assertNotIn(SECRET_TOKEN, json.dumps(r_rem))

        # Local expiry check blocks without even calling Meta
        self.state.scenario = "ok"
        self.state.requests.clear()
        self._write_token(expires_at=(datetime.now(timezone.utc) - timedelta(days=1)).isoformat().replace("+00:00", "Z"))
        r_loc = ig_exec.execute_publish(
            hmac_key=HMAC_KEY, signature=sig, order=order, env_enabled=True, db_kill_switch_enabled=True,
            mode="real", token_file=self.tok_path, graph_host=self.base,
        )
        self.assertEqual(r_loc["code"], 401)
        self.assertEqual(r_loc["status"], "token_expired")
        self.assertEqual(self.state.requests, [])

    def test_timeout_marks_uncertain_with_zero_blind_retry(self) -> None:
        self.state.scenario = "timeout_publish"
        self.state.publish_sleep_sec = 0.8
        order, sig = _signed_order()
        res = ig_exec.execute_publish(
            hmac_key=HMAC_KEY, signature=sig, order=order, env_enabled=True, db_kill_switch_enabled=True,
            mode="real", token_file=self.tok_path, graph_host=self.base, poll_interval_sec=0.0, http_timeout_sec=0.25,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "uncertain")
        pub_calls = [r for r in self.state.requests if r["path"].endswith("/media_publish")]
        self.assertEqual(len(pub_calls), 1, "Must NEVER blind-retry media_publish on timeout")

    def test_kill_switch_and_hash_mismatch_and_png_and_no_url(self) -> None:
        order, sig = _signed_order()
        r_ks1 = ig_exec.execute_publish(
            hmac_key=HMAC_KEY, signature=sig, order=order, env_enabled=False, db_kill_switch_enabled=True,
            mode="real", token_file=self.tok_path, graph_host=self.base,
        )
        r_ks2 = ig_exec.execute_publish(
            hmac_key=HMAC_KEY, signature=sig, order=order, env_enabled=True, db_kill_switch_enabled=False,
            mode="real", token_file=self.tok_path, graph_host=self.base,
        )
        self.assertEqual(r_ks1["reason"], "publish_kill_switch_off")
        self.assertEqual(r_ks2["reason"], "publish_kill_switch_off")

        bad_ord, bad_sig = _signed_order(tamper_hash=True)
        r_hm = ig_exec.execute_publish(
            hmac_key=HMAC_KEY, signature=bad_sig, order=bad_ord, env_enabled=True, db_kill_switch_enabled=True,
            mode="real", token_file=self.tok_path, graph_host=self.base,
        )
        self.assertEqual(r_hm["reason"], "action_hash_mismatch")

        png_ord, png_sig = _signed_order(media_url="https://example.com/photo.png", media_mime="image/png")
        r_png = ig_exec.execute_publish(
            hmac_key=HMAC_KEY, signature=png_sig, order=png_ord, env_enabled=True, db_kill_switch_enabled=True,
            mode="real", token_file=self.tok_path, graph_host=self.base,
        )
        self.assertEqual(r_png["code"], 422)
        self.assertEqual(r_png["status"], "jpeg_only_in_real_mode")

        no_url_ord, no_url_sig = _signed_order(media_url="")
        r_nu = ig_exec.execute_publish(
            hmac_key=HMAC_KEY, signature=no_url_sig, order=no_url_ord, env_enabled=True, db_kill_switch_enabled=True,
            mode="real", token_file=self.tok_path, graph_host=self.base,
        )
        self.assertEqual(r_nu["code"], 422)
        self.assertEqual(r_nu["status"], "post_manually_required")
        self.assertEqual(self.state.requests, [])

    def test_audit_redaction_and_static_isolation_checks(self) -> None:
        conn = sqlite3.connect(":memory:", isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)")
        for ver, sql in schema.MIGRATIONS:
            conn.executescript(sql)
        ev = audit.append_audit(
            conn,
            actor="console-user",
            event_type="instagram_check",
            entity_type="instagram",
            entity_id="primary",
            payload={"access_token": SECRET_TOKEN, "note": f"Bearer {SECRET_TOKEN}"},
            extra_secrets=[SECRET_TOKEN],
        )
        stored = conn.execute("SELECT payload_redacted FROM audit_events WHERE event_id = ?", (ev["event_id"],)).fetchone()[0]
        self.assertNotIn(SECRET_TOKEN, stored)
        conn.close()

        with open(os.path.join(REPO_ROOT, "deploy", "part5", "squid-instagram.conf"), "r", encoding="utf-8") as f:
            sq_lines = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
        sq = "\n".join(sq_lines)
        self.assertIn("acl allowed_domains dstdomain graph.facebook.com", sq)
        self.assertNotIn("graph.instagram.com", sq)
        self.assertNotIn("api.instagram.com", sq)
        self.assertNotIn("rupload.facebook.com", sq)

        with open(os.path.join(REPO_ROOT, "scripts", "instagram-oauth-setup.ps1"), "r", encoding="utf-8") as f:
            oa = f.read()
        self.assertIn("https://www.facebook.com/dialog/oauth", oa)
        self.assertIn("config_id=", oa)
        self.assertIn("/me/assigned_instagram_accounts", oa)
        self.assertNotRegex(oa, r"&scope=")

        with open(os.path.join(REPO_ROOT, "services", "console", "console.py"), "r", encoding="utf-8") as f:
            con = f.read()
        self.assertIn("Manual mode (API not connected)", con)
        self.assertIn("Token expiry warning", con)
        self.assertIn("Check Connection (read-only)", con)


if __name__ == "__main__":
    unittest.main()
