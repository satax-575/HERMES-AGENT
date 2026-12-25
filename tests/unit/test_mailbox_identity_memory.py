"""In-process tests for mailbox identity binding, migration v13, cursor reset, executor guard, and audited purge."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BROKER_DIR = os.path.join(REPO_ROOT, "services", "broker")
CONN_DIR = os.path.join(REPO_ROOT, "services", "gmail-connector")
EXEC_DIR = os.path.join(REPO_ROOT, "services", "gmail-executor")
for p in (BROKER_DIR, CONN_DIR, EXEC_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import cli  # noqa: E402
import schema  # noqa: E402
import validation  # noqa: E402


class _FakeResp:
    def __init__(self, status_code: int, data: dict) -> None:
        self.status_code = status_code
        self._data = data
        self.headers: dict[str, str] = {}

    def json(self) -> dict:
        return self._data


class _FakeGmail:
    def __init__(self, profile_email: str, history_id: str = "9999") -> None:
        self.profile_email = profile_email
        self.history_id = history_id
        self.calls: list[tuple[str, dict | None]] = []

    def secrets(self) -> list[str]:
        return []

    def get(self, path: str, params: dict | None = None) -> _FakeResp:
        self.calls.append((path, params))
        if path == "/users/me/profile":
            return _FakeResp(200, {"emailAddress": self.profile_email, "historyId": self.history_id})
        if path == "/users/me/messages":
            return _FakeResp(200, {"messages": []})
        if path == "/users/me/history":
            return _FakeResp(200, {"historyId": self.history_id, "history": []})
        return _FakeResp(404, {})


class _FakeBroker:
    def __init__(self, state: dict) -> None:
        self.token = "dummy-broker-token-012345"
        self.state = dict(state)
        self.alerts: list[tuple[str, str, str]] = []
        self.updates: list[dict] = []

    def get_sync_state(self) -> dict:
        return dict(self.state)

    def update_sync_state(self, body: dict) -> None:
        self.updates.append(dict(body))
        self.state.update(body)

    def post_alert(self, alert_type: str, severity: str, detail: str) -> None:
        self.alerts.append((alert_type, severity, detail))


class TestMailboxIdentityAndMigrationV13(unittest.TestCase):
    def test_migration_v12_to_v13_preserves_rows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "m12.db")
            conn = schema.connect_db(db)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)"
            )
            now = schema.utc_now_iso()
            for ver, sql in schema.MIGRATIONS:
                if ver > 12:
                    continue
                conn.executescript(sql)
                conn.execute(
                    "INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (?, ?, ?)",
                    (ver, hashlib.sha256(sql.encode("utf-8")).hexdigest(), now),
                )
            conn.execute("UPDATE email_sync_state SET last_history_id = '2565' WHERE account_key = 'primary'")
            conn.execute(
                "INSERT INTO email_alerts (alert_id, alert_type, severity, detail_redacted, created_at) "
                "VALUES ('a1', 'history_expired', 'warning', 'old alert', ?)",
                (now,),
            )
            conn.close()

            res = schema.migrate(db)
            self.assertEqual(res["current_version"], 14)
            self.assertEqual(res["applied"], [13, 14])

            c2 = schema.connect_db(db)
            try:
                ss = dict(c2.execute("SELECT * FROM email_sync_state WHERE account_key = 'primary'").fetchone())
                self.assertEqual(ss["last_history_id"], "2565")
                self.assertIsNone(ss["mailbox_email"])
                self.assertEqual(c2.execute("SELECT COUNT(*) FROM email_alerts WHERE alert_id = 'a1'").fetchone()[0], 1)
                c2.execute(
                    "INSERT INTO email_alerts (alert_id, alert_type, severity, detail_redacted, created_at) "
                    "VALUES ('a2', 'mailbox_mismatch', 'critical', 'mismatch', ?)",
                    (now,),
                )
                v = validation.validate_alert({"alert_type": "mailbox_mismatch", "severity": "critical", "detail_redacted": "ok"})
                self.assertEqual(v["alert_type"], "mailbox_mismatch")
            finally:
                c2.close()

    def test_purge_dry_run_tombstones_and_preserves_real_rows(self) -> None:
        conn = schema.connect_db(":memory:")
        try:
            conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)")
            now = schema.utc_now_iso()
            for ver, sql in schema.MIGRATIONS:
                conn.executescript(sql)
                conn.execute("INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (?, ?, ?)", (ver, hashlib.sha256(sql.encode("utf-8")).hexdigest(), now))

            # Seed throwaway + real email threads/messages/entities/fts/signals/alerts/jobs/embeddings
            conn.execute("UPDATE email_sync_state SET last_history_id = '2565', last_success_at = ? WHERE account_key = 'primary'", (now,))
            conn.execute("INSERT INTO email_threads (thread_id, subject_sanitized, latest_message_ts, updated_at) VALUES ('t-old', 'old', ?, ?)", (now, now))
            conn.execute("INSERT INTO email_threads (thread_id, subject_sanitized, latest_message_ts, updated_at) VALUES ('t-real', 'real', ?, ?)", (now, now))
            conn.execute(
                "INSERT INTO email_messages (message_id, thread_id, sender_addr, recipient_addrs, received_ts, subject_sanitized, body_sha256, ingested_at) "
                "VALUES ('m-old', 't-old', 's@x.test', 'throwaway@gmail.com', ?, 'old', ?, '2026-12-23T07:00:00Z')",
                (now, "a" * 64),
            )
            conn.execute(
                "INSERT INTO email_messages (message_id, thread_id, sender_addr, recipient_addrs, received_ts, subject_sanitized, body_sha256, ingested_at) "
                "VALUES ('m-real', 't-real', 's@x.test', 'real@gmail.com', ?, 'real', ?, '2026-12-23T12:00:00Z')",
                (now, "b" * 64),
            )
            conn.execute("INSERT INTO email_entities (entity_id, message_id, entity_type, value_text) VALUES ('e-old', 'm-old', 'company', 'OldCo')")
            conn.execute("INSERT INTO email_fts (message_id, subject_sanitized, sender_addr, summary_short, entities_text) VALUES ('m-old', 'old', 's@x.test', '', '')")
            conn.execute("INSERT INTO mail_signals (signal_id, gmail_message_ref, category, created_at, expires_at) VALUES ('sig-old', 'm-old', 'job_alert', ?, ?)", (now, now))
            conn.execute("INSERT INTO linkedin_alerts (alert_id, message_id, created_at) VALUES ('li-old', 'm-old', ?)", (now,))
            conn.execute(
                "INSERT INTO jobs (job_id, source_key, source_ref, canonical_key, title, company, fetched_at, expires_at) "
                "VALUES ('j-old', 'linkedin_alert', 'm-old', 'ck-old', 'Old Job', 'OldCo', ?, ?)",
                (now, now),
            )
            conn.execute(
                "INSERT INTO embeddings (emb_id, entity_type, entity_id, model_name, model_digest, dimensions, normalization, vector_blob, chunk_index, source_sha256, created_at) "
                "VALUES ('emb-1', 'email_summary', 'm-old', 'm', 'd', 2, 'l2', X'0000000000000000', 0, 'h1', ?)",
                (now,),
            )

            # Refuse purging the real mailbox
            with self.assertRaises(ValueError):
                cli.reset_mailbox_and_purge(conn, expected_mailbox="real@gmail.com", purge_recipient="real@gmail.com", dry_run=True)

            # Dry run reports counts without deleting anything
            dr = cli.reset_mailbox_and_purge(conn, expected_mailbox="real@gmail.com", purge_recipient="throwaway@gmail.com", dry_run=True)
            self.assertTrue(dr["dry_run"])
            self.assertEqual(dr["counts"]["email_messages"], 1)
            self.assertEqual(dr["counts"]["jobs_from_alerts"], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM email_messages").fetchone()[0], 2)

            # Real purge removes throwaway + derived rows, leaves real row, writes HMAC tombstone & resets cursor
            tkey = "tombstone-secret-key-0123456789abcdef"
            pr = cli.reset_mailbox_and_purge(conn, expected_mailbox="real@gmail.com", purge_recipient="throwaway@gmail.com", tombstone_key=tkey, clear_cursor=True, dry_run=False)
            self.assertFalse(pr["dry_run"])
            self.assertEqual(pr["tombstones_written"], 1)
            self.assertTrue(pr["hermes_pending"])
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM email_messages").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT message_id FROM email_messages").fetchone()[0], "m-real")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM email_threads WHERE thread_id='t-old'").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM email_entities").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM email_fts").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM mail_signals").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM linkedin_alerts").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM embeddings").fetchone()[0], 0)

            expected_hmac = hmac.new(tkey.encode("utf-8"), b"email_message:m-old", hashlib.sha256).hexdigest()
            got_hmac = conn.execute("SELECT value_hmac FROM memory_deletion_tombstones WHERE entity_id='m-old'").fetchone()[0]
            self.assertEqual(got_hmac, expected_hmac)

            ss = dict(conn.execute("SELECT * FROM email_sync_state WHERE account_key='primary'").fetchone())
            self.assertEqual(ss["mailbox_email"], "real@gmail.com")
            self.assertEqual(ss["last_history_id"], "")
        finally:
            conn.close()

    def test_connector_mismatch_and_first_sync_cap(self) -> None:
        try:
            import connector  # type: ignore
        except ModuleNotFoundError:
            self.skipTest("google-auth not installed in host Python (installed in connector container)")
            return

        # 1. Mismatch refused + alert posted + zero messages/history calls
        fg = _FakeGmail("throwaway@gmail.com")
        fb = _FakeBroker({"mailbox_email": "real@gmail.com", "last_history_id": "2565"})
        res = connector.run_sync_once(fg, fb, skip_worker=True, allow_auto_bind=False)
        self.assertEqual(res["status"], "mailbox_mismatch")
        self.assertEqual(fb.alerts[0][0], "mailbox_mismatch")
        self.assertEqual([c[0] for c in fg.calls], ["/users/me/profile"])

        # 2. Unset mailbox refused when allow_auto_bind=False
        fg2 = _FakeGmail("real@gmail.com")
        fb2 = _FakeBroker({"mailbox_email": None, "last_history_id": ""})
        res2 = connector.run_sync_once(fg2, fb2, skip_worker=True, allow_auto_bind=False)
        self.assertEqual(res2["status"], "mailbox_unbound")

        # 3. Cleared cursor triggers 30d / 100-msg first-sync cap
        fg3 = _FakeGmail("real@gmail.com", history_id="7777")
        fb3 = _FakeBroker({"mailbox_email": "real@gmail.com", "last_history_id": ""})
        res3 = connector.run_sync_once(fg3, fb3, skip_worker=True, allow_auto_bind=False)
        self.assertEqual(res3["status"], "ok")
        self.assertTrue(res3["first_sync_cap_applied"])
        msg_calls = [p for path, p in fg3.calls if path == "/users/me/messages"]
        self.assertEqual(len(msg_calls), 1)
        self.assertEqual(msg_calls[0]["maxResults"], 100)
        self.assertEqual(fb3.state["last_history_id"], "7777")

    def test_executor_mismatch_refuses_fail_closed(self) -> None:
        try:
            import executor  # type: ignore
        except ModuleNotFoundError:
            self.skipTest("google-auth not installed in host Python (installed in executor container)")
            return

        class _FakeSender:
            def __init__(self) -> None:
                self.sent = False

            def get_profile_email(self) -> tuple[int, str]:
                return 200, "throwaway@gmail.com"

            def send(self, payload: dict, action_id: str) -> tuple[int, dict]:
                self.sent = True
                return 200, {"id": "gm1", "threadId": "t1"}

        fs = _FakeSender()
        hkey = "exec-hmac-key-0123456789abcdef"
        srv = http.server.HTTPServer(("127.0.0.1", 0), executor.make_handler(hkey, fs))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            payload = executor.canonical_send_envelope({
                "from": "real@gmail.com", "to": "dest@example.com", "subject": "Hi", "body": "Test"
            })
            ahash = executor.compute_send_action_hash("dest@example.com", payload)
            order = {
                "action_hash": ahash, "action_id": "act-1", "execution_id": "ex-1",
                "expires_at": "2099-01-01T00:00:00Z", "payload": payload, "target_destination": "dest@example.com",
            }
            sig = hmac.new(hkey.encode("utf-8"), executor.canonical_json(order).encode("utf-8"), hashlib.sha256).hexdigest()
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/execute/send",
                data=json.dumps({"order": order, "signature": sig}).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "X-CareerOS-Expected-Mailbox": "real@gmail.com"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=10)
            self.assertEqual(ctx.exception.code, 403)
            self.assertFalse(fs.sent)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
