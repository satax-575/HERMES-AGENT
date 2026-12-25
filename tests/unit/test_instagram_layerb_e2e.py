"""In-process end-to-end tests for Instagram Layer B automation (broker :8004 pull + mock Meta).

Exercises the real Broker HTTP handler (ig_adapter role), real SQLite schema (v14),
real HMAC signing + broker approval-record verification, InstagramAdapterClient,
run_poll_cycle, entrypoint mode resolution, and loopback mock_meta.py.
Zero external network calls, zero real secrets, zero Docker required.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BROKER_DIR = os.path.join(REPO_ROOT, "services", "broker")
ADAPTER_DIR = os.path.join(REPO_ROOT, "services", "part5-adapters")
for p in (BROKER_DIR, ADAPTER_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import adapter_common  # noqa: E402
import entrypoint  # noqa: E402
import instagram_dispatch  # noqa: E402
import instagram_executor as ig  # noqa: E402
import mock_meta  # noqa: E402
import schema  # noqa: E402
import server  # noqa: E402
from part5 import set_setting  # noqa: E402
from validation import canonical_json, compute_action_hash  # noqa: E402


def _iso_offset(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class _EnvHarness:
    def __init__(self, td: str) -> None:
        self.td = td
        self.db_path = os.path.join(td, "careeros.db")
        self.anchor_dir = os.path.join(td, "anchors")
        os.makedirs(self.anchor_dir, exist_ok=True)
        schema.migrate(self.db_path)

        self.agent_tok = "agent-tok-0123456789abcdef"
        self.console_tok = "console-tok-0123456789abcdef"
        self.conn_tok = "connector-tok-0123456789abcdef"
        self.chat_tok = "chat-tok-0123456789abcdef"
        self.ig_tok = "ig-adapter-tok-0123456789abcdef"
        self.ig_hmac = "ig-hmac-key-0123456789abcdef012345"
        self.tomb_key = "tombstone-key-0123456789abcdef"

        self.state = server.BrokerState(
            self.db_path,
            self.agent_tok,
            self.console_tok,
            self.anchor_dir,
            connector_token=self.conn_tok,
            chat_token=self.chat_tok,
            tombstone_key=self.tomb_key,
            ig_adapter_token=self.ig_tok,
            ig_executor_hmac_key=self.ig_hmac,
        )
        self.broker_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(self.state, "ig_adapter"))
        self.broker_url = f"http://127.0.0.1:{self.broker_srv.server_address[1]}"
        self.broker_thread = threading.Thread(target=self.broker_srv.serve_forever, daemon=True)
        self.broker_thread.start()

        self.meta_token = "mock-bisu-token-secret-999999"
        self.meta_state = mock_meta.MockMetaState(scenario="ok", expected_token=self.meta_token, ig_user_id="17841400007221")
        self.meta_srv = mock_meta.make_mock_meta_server(self.meta_state)
        self.meta_url = f"http://127.0.0.1:{self.meta_srv.server_address[1]}"
        self.meta_thread = threading.Thread(target=self.meta_srv.serve_forever, daemon=True)
        self.meta_thread.start()

        self.token_file = os.path.join(td, "ig_token.json")
        with open(self.token_file, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "access_token": self.meta_token,
                    "user_id": "17841400007221",
                    "api_version": "v21.0",
                    "expires_at": _iso_offset(86400 * 30),
                },
                f,
            )

        self.client = ig.InstagramAdapterClient(self.broker_url, self.ig_tok, timeout=5.0)
        self.configure_mode(enabled=True, mode="real", daily_cap=10)

    def configure_mode(self, *, enabled: bool, mode: str = "real", daily_cap: int = 10) -> None:
        conn = self.state.open_db()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            set_setting(conn, "publish_enabled_instagram", enabled, actor="test")
            set_setting(conn, "instagram_mode", mode, actor="test")
            set_setting(conn, "publish_post_daily_cap", daily_cap, actor="test")
            conn.execute("COMMIT;")
        finally:
            conn.close()

    def seed_approved_post(
        self,
        *,
        caption: str = "Scheduled CareerOS post",
        media_url: str = "https://cdn.example/photo.jpg",
        not_before: str = "",
        not_after: str = "",
        approval_expires_in_sec: int = 3600,
        segments: list[dict] | None = None,
        fact_id: str | None = None,
    ) -> dict[str, str]:
        import uuid
        aid = str(uuid.uuid4())
        apid = str(uuid.uuid4())
        did = str(uuid.uuid4())
        now = schema.utc_now_iso()
        exp = _iso_offset(approval_expires_in_sec)
        content = {
            "caption": caption,
            "media_url": media_url,
            "media_mime": "image/jpeg",
            "media_sha256": "a" * 64,
            "account": "primary",
            "channel_key": "instagram",
            "mode": "real",
            "schedule": {"not_before": not_before, "not_after": not_after},
        }
        ah = compute_action_hash("publish_post", "instagram:primary", content, [])
        conn = self.state.open_db()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                "INSERT INTO proposed_actions (action_id, idempotency_key, action_type, target_destination, content_json, attachments_json, action_hash, proposer_role, provenance, status, created_at, expires_at, updated_at) "
                "VALUES (?, ?, 'publish_post', 'instagram:primary', ?, '[]', ?, 'console-user', ?, 'approved', ?, ?, ?)",
                (aid, f"ik-{aid}", canonical_json(content), ah, f"instagram_draft:{did}", now, exp, now),
            )
            conn.execute(
                "INSERT INTO approvals (approval_id, action_id, action_hash, decision, decided_by, decided_at, expires_at) "
                "VALUES (?, ?, ?, 'approved', 'console-user', ?, ?)",
                (apid, aid, ah, now, exp),
            )
            conn.execute(
                "INSERT INTO drafts (draft_id, kind, channel_key, subject_sanitized, body_text, body_sha256, segments_json, validation_status, status, action_id, schedule_not_before, schedule_not_after, created_at, updated_at) "
                "VALUES (?, 'post', 'instagram', 'Test IG Post', ?, ?, ?, 'valid', 'in_review', ?, ?, ?, ?, ?)",
                (did, caption, hashlib.sha256(caption.encode()).hexdigest(), canonical_json(segments or []), aid, not_before, not_after, now, now),
            )
            conn.execute("COMMIT;")
        finally:
            conn.close()
        return {"action_id": aid, "approval_id": apid, "draft_id": did, "action_hash": ah}

    def poll(self, *, env_enabled: bool = True, http_timeout_sec: float = 2.0) -> dict:
        return ig.run_poll_cycle(
            self.client,
            hmac_key=self.ig_hmac,
            env_enabled=env_enabled,
            token_file=self.token_file,
            graph_host=self.meta_url,
            api_version="v21.0",
            poll_interval_sec=0.02,
            max_polls=4,
            http_timeout_sec=http_timeout_sec,
        )

    def close(self) -> None:
        self.broker_srv.shutdown()
        self.broker_srv.server_close()
        self.meta_srv.shutdown()
        self.meta_srv.server_close()


class TestInstagramLayerBE2E(unittest.TestCase):
    def test_end_to_end_approved_scheduled_post(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _EnvHarness(td)
            try:
                ids = h.seed_approved_post(not_before=_iso_offset(-60), not_after=_iso_offset(600))
                res = h.poll()
                self.assertTrue(res["processed"])
                self.assertEqual(res["status"], "published")
                self.assertTrue(res["result"]["external_ref"].startswith("ig_media_"))

                # DB state updated cleanly; token never stored or put in query string
                conn = h.state.open_db()
                try:
                    pa = conn.execute("SELECT status FROM proposed_actions WHERE action_id=?", (ids["action_id"],)).fetchone()
                    dr = conn.execute("SELECT status FROM drafts WHERE draft_id=?", (ids["draft_id"],)).fetchone()
                    ap = conn.execute("SELECT consumed_at FROM approvals WHERE approval_id=?", (ids["approval_id"],)).fetchone()
                    cl = conn.execute("SELECT state FROM outbound_cap_ledger WHERE action_id=?", (ids["action_id"],)).fetchone()
                    self.assertEqual(pa["status"], "succeeded")
                    self.assertEqual(dr["status"], "published")
                    self.assertIsNotNone(ap["consumed_at"])
                    self.assertEqual(cl["state"], "succeeded")
                    # Zero token leakage in audit_events
                    aud_hits = conn.execute("SELECT COUNT(*) FROM audit_events WHERE payload_redacted LIKE ?", (f"%{h.meta_token}%",)).fetchone()[0]
                    self.assertEqual(aud_hits, 0)
                finally:
                    conn.close()

                # Zero token in query strings on mock Meta
                self.assertTrue(h.meta_state.requests)
                self.assertTrue(all(not r["token_in_query"] for r in h.meta_state.requests))

                # Subsequent poll returns idle (no double publish)
                res2 = h.poll()
                self.assertFalse(res2["processed"])
                self.assertEqual(h.meta_state.publish_calls, 1)
            finally:
                h.close()

    def test_window_not_yet_open(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _EnvHarness(td)
            try:
                ids = h.seed_approved_post(not_before=_iso_offset(3600), not_after=_iso_offset(7200))
                res = h.poll()
                self.assertFalse(res["processed"])
                self.assertEqual(h.meta_state.publish_calls, 0)
                conn = h.state.open_db()
                try:
                    self.assertEqual(conn.execute("SELECT status FROM proposed_actions WHERE action_id=?", (ids["action_id"],)).fetchone()[0], "approved")
                    self.assertIsNone(conn.execute("SELECT consumed_at FROM approvals WHERE approval_id=?", (ids["approval_id"],)).fetchone()[0])
                finally:
                    conn.close()
            finally:
                h.close()

    def test_expired_approval_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _EnvHarness(td)
            try:
                ids = h.seed_approved_post(approval_expires_in_sec=-60)
                res = h.poll()
                self.assertFalse(res["processed"])
                self.assertEqual(h.meta_state.publish_calls, 0)
                conn = h.state.open_db()
                try:
                    self.assertEqual(conn.execute("SELECT status FROM proposed_actions WHERE action_id=?", (ids["action_id"],)).fetchone()[0], "expired")
                finally:
                    conn.close()
            finally:
                h.close()

    def test_kill_switches_block_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _EnvHarness(td)
            try:
                ids = h.seed_approved_post()
                # DB kill switch OFF
                h.configure_mode(enabled=False, mode="real")
                r1 = h.poll(env_enabled=True)
                self.assertFalse(r1["processed"])
                self.assertEqual(r1["reason"], "db_kill_switch_off")

                # Env kill switch OFF
                h.configure_mode(enabled=True, mode="real")
                r2 = h.poll(env_enabled=False)
                self.assertFalse(r2["processed"])
                self.assertEqual(r2["status"], "disabled_env")
                self.assertEqual(h.meta_state.publish_calls, 0)
                conn = h.state.open_db()
                try:
                    self.assertEqual(conn.execute("SELECT status FROM proposed_actions WHERE action_id=?", (ids["action_id"],)).fetchone()[0], "approved")
                finally:
                    conn.close()
            finally:
                h.close()

    def test_hash_mismatch_blocked_at_broker_and_adapter(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _EnvHarness(td)
            try:
                ids = h.seed_approved_post()
                conn = h.state.open_db()
                try:
                    # Tamper with content_json after approval
                    bad_cnt = {"caption": "TAMPERED!", "media_url": "https://cdn.example/photo.jpg", "media_mime": "image/jpeg"}
                    conn.execute("UPDATE proposed_actions SET content_json=? WHERE action_id=?", (canonical_json(bad_cnt), ids["action_id"]))
                finally:
                    conn.close()
                res = h.poll()
                self.assertFalse(res["processed"])
                self.assertEqual(h.meta_state.publish_calls, 0)

                # Direct adapter call with forged/bogus execution_id fails broker approval verification
                order = {
                    "action_id": ids["action_id"],
                    "execution_id": "00000000-0000-0000-0000-000000000000",
                    "approval_id": ids["approval_id"],
                    "action_type": "publish_post",
                    "attachments": [],
                    "target_destination": "instagram:primary",
                    "content": {"caption": "X", "media_url": "https://cdn.example/photo.jpg", "media_mime": "image/jpeg"},
                    "action_hash": compute_action_hash("publish_post", "instagram:primary", {"caption": "X", "media_url": "https://cdn.example/photo.jpg", "media_mime": "image/jpeg"}, []),
                    "schedule": {},
                }
                sig = adapter_common.sign_order(h.ig_hmac, order)
                vr = ig.execute_publish(
                    hmac_key=h.ig_hmac,
                    signature=sig,
                    order=order,
                    env_enabled=True,
                    db_kill_switch_enabled=True,
                    mode="real",
                    token_file=h.token_file,
                    graph_host=h.meta_url,
                    broker_verify_fn=lambda: h.client.verify_order_approval(order["execution_id"], order["action_id"], order["approval_id"]),
                )
                self.assertFalse(vr["ok"])
                self.assertEqual(vr["status"], "broker_approval_denied")
                self.assertEqual(h.meta_state.publish_calls, 0)
            finally:
                h.close()

    def test_quota_exceeded_meta_and_broker_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _EnvHarness(td)
            try:
                # 1. Meta API quota exceeded
                h.meta_state.scenario = "quota_exceeded"
                ids1 = h.seed_approved_post(caption="Quota test 1")
                r1 = h.poll()
                self.assertTrue(r1["processed"])
                self.assertEqual(r1["status"], "failed_definitive")
                self.assertEqual(r1["result"]["error_redacted"], "quota_exceeded")
                self.assertEqual(h.meta_state.publish_calls, 0)

                # 2. Broker daily cap == 0 blocks dispatch
                h.meta_state.scenario = "ok"
                h.configure_mode(enabled=True, mode="real", daily_cap=0)
                ids2 = h.seed_approved_post(caption="Cap test 2")
                r2 = h.poll()
                self.assertFalse(r2["processed"])
                self.assertEqual(h.meta_state.publish_calls, 0)
                conn = h.state.open_db()
                try:
                    self.assertEqual(conn.execute("SELECT status FROM proposed_actions WHERE action_id=?", (ids1["action_id"],)).fetchone()[0], "failed_definitive")
                    self.assertEqual(conn.execute("SELECT status FROM proposed_actions WHERE action_id=?", (ids2["action_id"],)).fetchone()[0], "approved")
                finally:
                    conn.close()
            finally:
                h.close()

    def test_timeout_marks_uncertain_and_never_retries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _EnvHarness(td)
            try:
                h.meta_state.scenario = "timeout_publish"
                h.meta_state.publish_sleep_sec = 0.6
                ids = h.seed_approved_post(caption="Timeout post")
                r1 = h.poll(http_timeout_sec=0.15)
                self.assertTrue(r1["processed"])
                self.assertEqual(r1["status"], "uncertain")
                self.assertEqual(h.meta_state.publish_calls, 1)

                # Subsequent poll MUST NOT retry
                h.meta_state.scenario = "ok"
                r2 = h.poll(http_timeout_sec=2.0)
                self.assertFalse(r2["processed"])
                self.assertEqual(h.meta_state.publish_calls, 1)
                conn = h.state.open_db()
                try:
                    self.assertEqual(conn.execute("SELECT status FROM proposed_actions WHERE action_id=?", (ids["action_id"],)).fetchone()[0], "uncertain")
                finally:
                    conn.close()
            finally:
                h.close()

    def test_restart_recovery_without_double_publish(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _EnvHarness(td)
            try:
                ids = h.seed_approved_post(caption="Restart recovery post")
                # Claim order (simulates crash right after claiming before posting result)
                pending = h.client.fetch_pending_order()
                self.assertIsNotNone(pending["order"])
                exec_id = pending["order"]["execution_id"]

                # Simulate broker restart recovery
                h.state.recover_stale_executing()
                conn = h.state.open_db()
                try:
                    ex_st = conn.execute("SELECT state FROM action_executions WHERE execution_id=?", (exec_id,)).fetchone()[0]
                    pa_st = conn.execute("SELECT status FROM proposed_actions WHERE action_id=?", (ids["action_id"],)).fetchone()[0]
                    self.assertEqual(ex_st, "uncertain")
                    self.assertEqual(pa_st, "uncertain")
                finally:
                    conn.close()

                # Next poll MUST NOT re-claim or double-publish
                r2 = h.poll()
                self.assertFalse(r2["processed"])
                self.assertEqual(h.meta_state.publish_calls, 0)
            finally:
                h.close()

    def test_role_isolation_and_grounding_revalidation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h = _EnvHarness(td)
            try:
                # Non-ig_adapter tokens MUST get 403 on ig_adapter listener
                for tok in (h.agent_tok, h.console_tok, h.conn_tok, h.chat_tok):
                    req = urllib.request.Request(
                        f"{h.broker_url}/v1/ig-adapter/orders/pending",
                        headers={"Authorization": f"Bearer {tok}"},
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req, timeout=5)
                    self.assertEqual(ctx.exception.code, 403)

                # Grounding re-validation: delete cited approved fact after approval -> dispatch denied
                now = schema.utc_now_iso()
                conn = h.state.open_db()
                try:
                    conn.execute(
                        "INSERT INTO profile_facts (fact_id, fact_key, value_json, proposer_role, source_trust, confidence, status, version, created_at, updated_at) "
                        "VALUES ('f-1', 'skill', '\"Python\"', 'console-user', 'user_typed', 1.0, 'approved', 1, ?, ?)",
                        (now, now),
                    )
                finally:
                    conn.close()
                ids = h.seed_approved_post(
                    caption="Built using Python.",
                    segments=[{"segment_id": "s1", "kind": "claim", "text": "Built using Python.", "citations": ["fact:f-1"]}],
                )
                conn = h.state.open_db()
                try:
                    conn.execute("UPDATE profile_facts SET status='rejected' WHERE fact_id='f-1'")
                finally:
                    conn.close()
                r = h.poll()
                self.assertFalse(r["processed"])
                self.assertEqual(h.meta_state.publish_calls, 0)
                conn = h.state.open_db()
                try:
                    ev = conn.execute(
                        "SELECT event_type FROM audit_events WHERE entity_id=? ORDER BY seq DESC LIMIT 1",
                        (ids["action_id"],),
                    ).fetchone()
                    self.assertEqual(ev["event_type"], "exec_denied_grounding_stale")
                finally:
                    conn.close()

                # Entrypoint mode resolver honors broker_configured honestly
                m = entrypoint.resolve_adapter_mode({
                    "ADAPTER_PLATFORM": "instagram",
                    "ADAPTER_ENABLED": "true",
                    "HTTPS_PROXY": "http://instagram-egress:3128",
                    "BROKER_IG_URL": "http://broker-ig:8004",
                    "ADAPTER_BROKER_TOKEN_FILE": "/run/secrets/ig_adapter_broker_token",
                })
                self.assertTrue(m["enabled"])
                self.assertTrue(m["broker_configured"])
            finally:
                h.close()


if __name__ == "__main__":
    unittest.main()
