"""In-memory unit tests for Part 2.8 local email evaluation and headers-first connector."""

from __future__ import annotations

import os
import sys
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BROKER_DIR = os.path.join(REPO_ROOT, "services", "broker")
CONN_DIR = os.path.join(REPO_ROOT, "services", "gmail-connector")
if BROKER_DIR not in sys.path:
    sys.path.insert(0, BROKER_DIR)
if CONN_DIR not in sys.path:
    sys.path.insert(0, CONN_DIR)

import email_eval  # noqa: E402
import schema  # noqa: E402
from sanitizer import parse_gmail_message  # noqa: E402


def _make_memory_db():
    conn = schema.connect_db(":memory:")
    schema.migrate_conn(conn) if hasattr(schema, "migrate_conn") else None
    return conn


class TestEmailEvalMemory(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = schema.connect_db(":memory:")
        # Apply schema migrations via schema's SQL list if available
        if hasattr(schema, "MIGRATIONS"):
            import hashlib
            for ver, sql in schema.MIGRATIONS:
                self.conn.executescript(sql)
                chk = hashlib.sha256(sql.encode("utf-8")).hexdigest()
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (?, ?, ?)",
                    (ver, chk, schema.utc_now_iso()),
                )
        else:
            # Fallback: create minimal tables required by email_eval
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS settings (setting_key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS email_messages (
                    message_id TEXT PRIMARY KEY,
                    sender_addr TEXT,
                    sender_display TEXT,
                    subject_sanitized TEXT,
                    received_ts TEXT,
                    classification TEXT,
                    is_important INTEGER,
                    priority_score REAL,
                    extraction_status TEXT,
                    body_sha256 TEXT
                );
                """
            )
        now = schema.utc_now_iso()
        for tid, subj, ts in [
            ("t1", "Interview invitation", "2026-12-20T10:00:00Z"),
            ("t2", "Screening call", "2026-12-20T11:00:00Z"),
            ("t3", "Weekly digest", "2026-12-20T12:00:00Z"),
            ("t4", "Sale today", "2026-12-20T13:00:00Z"),
        ]:
            self.conn.execute(
                "INSERT INTO email_threads (thread_id, subject_sanitized, latest_message_ts, updated_at) "
                "VALUES (?, ?, ?, ?)",
                (tid, subj, ts, now),
            )
        rows = [
            ("m1", "t1", "hr@acme.test", "HR", "Interview invitation", "2026-12-20T10:00:00Z", "interview", 1, 0.9, "validated", "a" * 64, now),
            ("m2", "t2", "recruiter@beta.test", "Rec", "Screening call", "2026-12-20T11:00:00Z", "other", 0, 0.2, "validated", "b" * 64, now),
            ("m3", "t3", "news@spam.test", "News", "Weekly digest", "2026-12-20T12:00:00Z", "newsletter", 1, 0.7, "validated", "c" * 64, now),
            ("m4", "t4", "promo@shop.test", "Shop", "Sale today", "2026-12-20T13:00:00Z", "newsletter", 0, 0.1, "pre_classified", "d" * 64, now),
        ]
        self.conn.executemany(
            "INSERT INTO email_messages (message_id, thread_id, sender_addr, sender_display, subject_sanitized, "
            "received_ts, classification, is_important, priority_score, extraction_status, body_sha256, ingested_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )

    def tearDown(self) -> None:
        self.conn.close()

    def test_metrics_precision_recall_and_clear(self) -> None:
        email_eval.save_eval_label(self.conn, "m1", True, "interview")   # TP
        email_eval.save_eval_label(self.conn, "m2", True, "recruiter")   # FN
        email_eval.save_eval_label(self.conn, "m3", False, "newsletter") # FP
        email_eval.save_eval_label(self.conn, "m4", False, "newsletter") # TN

        res = email_eval.compute_eval_metrics(self.conn)
        m = res["metrics"]
        self.assertEqual((m["tp"], m["fp"], m["fn"], m["tn"]), (1, 1, 1, 1))
        self.assertAlmostEqual(m["precision"], 0.5)
        self.assertAlmostEqual(m["recall"], 0.5)
        self.assertAlmostEqual(m["f1"], 0.5)
        self.assertEqual(m["fn_by_category"], {"recruiter": 1})
        self.assertFalse(m["meets_gate_2_0"])

        # Confirm stored JSON contains IDs + labels only (zero subjects/bodies)
        raw_json = self.conn.execute(
            "SELECT value_json FROM settings WHERE setting_key = ?", (email_eval.EVAL_SETTINGS_KEY,)
        ).fetchone()[0]
        self.assertNotIn("Interview invitation", raw_json)
        self.assertNotIn("Weekly digest", raw_json)

        cleared = email_eval.clear_eval_labels(self.conn)
        self.assertEqual(cleared["cleared"], 4)
        self.assertEqual(email_eval.compute_eval_metrics(self.conn)["metrics"]["labeled_total"], 0)

    def test_validation_guards(self) -> None:
        with self.assertRaises(LookupError):
            email_eval.save_eval_label(self.conn, "missing-id", True, "other")
        with self.assertRaises(ValueError):
            email_eval.save_eval_label(self.conn, "m1", True, "bad_category")


class TestHeadersFirstAndCap(unittest.TestCase):
    def test_headers_first_bulk_skips_body_and_keeps_interview(self) -> None:
        # Import connector only after checking optional google-auth dependency
        try:
            import connector  # type: ignore
        except ModuleNotFoundError:
            self.skipTest("google-auth not installed in host Python (installed in connector container)")
            return

        self.assertEqual(connector.FIRST_SYNC_DAYS, 30)
        self.assertEqual(connector.FIRST_SYNC_MAX_MESSAGES, 100)

        bulk_msg = {
            "id": "b1",
            "threadId": "t1",
            "internalDate": "1766000000000",
            "payload": {
                "headers": [
                    {"name": "From", "value": "newsletter@example.com"},
                    {"name": "Subject", "value": "Monthly Tech Digest"},
                    {"name": "List-Unsubscribe", "value": "<mailto:unsub@example.com>"},
                ]
            },
        }
        parsed_bulk = parse_gmail_message(bulk_msg)
        cls_bulk = connector.pre_classify_headers(parsed_bulk)
        self.assertIsNotNone(cls_bulk)
        self.assertEqual(cls_bulk["extraction_status"], "headers_only")

        imp_msg = {
            "id": "i1",
            "threadId": "t2",
            "internalDate": "1766000000000",
            "payload": {
                "headers": [
                    {"name": "From", "value": "noreply@company.com"},
                    {"name": "Subject", "value": "Your Technical Interview Schedule"},
                    {"name": "List-Unsubscribe", "value": "<mailto:unsub@company.com>"},
                ]
            },
        }
        parsed_imp = parse_gmail_message(imp_msg)
        self.assertIsNone(connector.pre_classify_headers(parsed_imp))


if __name__ == "__main__":
    unittest.main()
