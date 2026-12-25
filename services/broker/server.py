"""Dual-listener CareerOS DB & Approval Broker (Part 1.5, 1.6, 1.8, 1.9).

- Agent listener (:8001) binds strictly to careeros_agent_internal IP (broker-agent).
- Console listener (:8002) binds strictly to careeros_console_internal IP (broker-console).
- NO listener is bound on careeros_worker_internal (broker only calls out to worker:8090).
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import re
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any

from audit import ANCHOR_DIR, append_audit, verify_chain_and_anchors, write_daily_anchor
from ask_5f import answer_grounded_question
from jobs_5e import evaluate_job_fit, parse_linkedin_job_alerts, process_job_alert_message, purge_expired_jobs, upsert_job, validate_job_url
from monitor_5f import ingest_mail_signal, is_job_alert_sender_addr, purge_expired_signals, record_unparsed_job_alert_signal
from part8 import (
    build_readiness_checklist,
    create_opportunity,
    outcome_feedback_summary,
    record_outcome,
    record_submitted_material,
    rescore_all_opportunities,
    score_opportunity,
    transition_opportunity_status,
    update_checklist_item_status,
)
from part7_ext import (
    ALLOWED_WORKFLOW_KINDS,
    create_workflow_template,
    productivity_evaluation,
    recover_stale_workflow_runs,
    run_scoped_workflow,
    set_workflow_enabled,
    suggest_priorities,
)
from part6 import (
    add_curriculum_item,
    compute_gap_analysis,
    create_learning_goal,
    create_project,
    growth_dashboard_summary,
    link_project_skill,
    log_practice,
    record_growth_review,
    upsert_target_role,
)
from instagram_dispatch import (
    IG_STAGING_DIR,
    claim_pending_instagram_order,
    delete_staged_ig_jpeg,
    record_instagram_order_result,
    verify_instagram_order_approval,
)
from instagram_layer_a import (
    DISPLAY_MODE_MANUAL,
    add_idea as ig_add_idea,
    build_caption_templates as ig_caption_templates,
    build_post_pack as ig_build_post_pack,
    delete_hashtag_set as ig_delete_hashtag_set,
    delete_idea as ig_delete_idea,
    get_post_meta as ig_get_post_meta,
    list_hashtag_sets as ig_list_hashtag_sets,
    list_ideas as ig_list_ideas,
    record_manual_post as ig_record_manual_post,
    render_post_pack_text as ig_render_post_pack_text,
    save_post_meta as ig_save_post_meta,
    upsert_hashtag_set as ig_upsert_hashtag_set,
    validate_instagram_post as ig_validate_post,
)
from email_eval import (
    VALID_EVAL_CATEGORIES,
    clear_eval_labels,
    compute_eval_metrics,
    save_eval_label,
)
from productivity_p7 import (
    VALID_JOB_STATUSES,
    VALID_TASK_PRIORITIES,
    VALID_TASK_STATUSES,
    check_due_reminders,
    create_chat_conversation,
    delete_chat_conversation_secure,
    generate_daily_briefing,
    is_quiet_hours,
    local_today_str,
    start_scheduler_thread,
)
from part5 import (
    DEFAULT_COOLDOWN_DAYS,
    DEFAULT_PUBLISH_POST_CAP,
    DEFAULT_SEND_EMAIL_CAP,
    PUBLISH_POST_HARD_CEILING,
    SEND_EMAIL_HARD_CEILING,
    approved_facts_snapshot_hash,
    cascade_delete_contact,
    check_and_reserve_cap,
    expire_stale_candidates,
    finalize_cap_ledger,
    get_setting,
    list_redacted_contacts_for_hermes,
    local_day_str,
    merge_contacts,
    parse_linkedin_alert_deterministic,
    set_setting,
    upsert_contact_candidate,
    validate_draft_grounding,
)
from memory import (
    ACTIVE_EMBED_DIGEST,
    ACTIVE_EMBED_DIMS,
    ACTIVE_EMBED_MODEL,
    MAX_EMBEDDING_VECTORS,
    append_fact_history,
    cascade_delete_fact,
    cascade_delete_knowledge,
    detect_conflicts,
    hybrid_search,
    keyed_hmac,
    reindex_memory,
    secure_vacuum,
    upsert_embedding,
)
from reconciler import MockExecutor, MockReconciler
from schema import DEFAULT_DB_PATH, connect_db, get_pragmas, migrate, utc_now_iso
from validation import (
    ValidationError,
    assert_transition,
    canonical_json,
    canonical_send_envelope,
    compute_action_hash,
    sanitize_header_text,
    validate_action_proposal,
    validate_alert,
    validate_decision,
    validate_email_ingest,
    validate_execute,
    validate_fact_proposal,
    validate_reconcile_result,
)

MAX_BODY_BYTES = 65536
AGENT_PORT = int(os.environ.get("CAREEROS_AGENT_PORT", "8001"))
CONSOLE_PORT = int(os.environ.get("CAREEROS_CONSOLE_PORT", "8002"))
CONNECTOR_PORT = int(os.environ.get("CAREEROS_CONNECTOR_PORT", "8003"))
IG_ADAPTER_PORT = int(os.environ.get("CAREEROS_IG_ADAPTER_PORT", "8004"))
MAX_PENDING_PER_ROLE = int(os.environ.get("CAREEROS_MAX_PENDING_PER_ROLE", "50"))
PROPOSAL_RATE_LIMIT = int(os.environ.get("CAREEROS_PROPOSAL_RATE_LIMIT", "10"))
PROPOSAL_RATE_WINDOW_SEC = int(os.environ.get("CAREEROS_PROPOSAL_RATE_WINDOW_SEC", "60"))
WORKER_URL = os.environ.get("CAREEROS_WORKER_URL", "http://worker:8090/v1/analyze")
WORKER_DRAFT_URL = os.environ.get("CAREEROS_WORKER_DRAFT_URL", "http://worker:8090/v1/draft/generate")
WORKER_EMBED_URL = os.environ.get("CAREEROS_WORKER_EMBED_URL", "http://worker:8090/v1/embed")
WORKER_KNOWLEDGE_URL = os.environ.get("CAREEROS_WORKER_KNOWLEDGE_URL", "http://worker:8090/v1/analyze/knowledge")
EXECUTOR_URL = os.environ.get("CAREEROS_EXECUTOR_URL", "http://gmail-executor:8095/v1/execute/send")
MAX_KNOWLEDGE_ITEMS = int(os.environ.get("CAREEROS_MAX_KNOWLEDGE_ITEMS", "500"))
MAX_KNOWLEDGE_BYTES = 65536


def _read_secret(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        val = f.read().strip()
    if not val or len(val) < 16:
        raise RuntimeError(f"Secret file '{path}' is empty or too short.")
    return val


def _resolve_bind_ip(env_var: str, hostname: str) -> str:
    override = os.environ.get(env_var, "").strip()
    if override:
        return override
    # Wait briefly for Docker embedded DNS on container start
    for _ in range(10):
        try:
            infos = socket.getaddrinfo(hostname, None, socket.AF_INET)
            if infos:
                return infos[0][4][0]
        except socket.gaierror:
            time.sleep(0.5)
    raise RuntimeError(f"Could not resolve interface IP for '{hostname}' (fail closed).")


class BrokerState:
    def __init__(
        self,
        db_path: str,
        agent_token: str,
        console_token: str,
        anchor_dir: str,
        connector_token: str = "",
        executor_hmac_key: str = "",
        executor_url: str = "",
        tombstone_key: str = "",
        worker_embed_url: str = WORKER_EMBED_URL,
        worker_knowledge_url: str = WORKER_KNOWLEDGE_URL,
        chat_token: str = "",
        ig_adapter_token: str = "",
        ig_executor_hmac_key: str = "",
    ) -> None:
        self.db_path = db_path
        self.agent_token = agent_token
        self.console_token = console_token
        self.connector_token = connector_token
        self.chat_token = chat_token
        self.ig_adapter_token = ig_adapter_token
        self.ig_executor_hmac_key = ig_executor_hmac_key
        self.executor_hmac_key = executor_hmac_key
        self.executor_url = executor_url
        self.tombstone_key = tombstone_key
        self.worker_embed_url = worker_embed_url
        self.worker_knowledge_url = worker_knowledge_url
        self.anchor_dir = anchor_dir
        self.secrets_list = [s for s in (agent_token, console_token, connector_token, chat_token, ig_adapter_token, ig_executor_hmac_key, executor_hmac_key, tombstone_key) if s]
        self.rate_lock = threading.Lock()
        self.proposal_times: dict[str, deque[float]] = defaultdict(deque)
        self.executor = MockExecutor()
        self.reconciler = MockReconciler()

    def sign_executor_order(self, order: dict[str, Any]) -> str:
        msg = canonical_json(order).encode("utf-8")
        return hmac.new(self.executor_hmac_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()

    def call_worker_embed(self, text: str) -> dict[str, Any]:
        body = json.dumps({"text": text[:8000]}).encode("utf-8")
        req = urllib.request.Request(
            self.worker_embed_url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def call_worker_knowledge(self, source_type: str, source_id: str, title: str, text: str) -> tuple[int, dict[str, Any]]:
        body = json.dumps({
            "source_type": source_type,
            "source_id": source_id,
            "title": title,
            "text": text,
        }).encode("utf-8")
        req = urllib.request.Request(
            self.worker_knowledge_url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, {"error": raw[:300]}
        except Exception as exc:
            return 503, {"error": f"Worker unavailable: {type(exc).__name__}"}

    def require_tombstone_key(self) -> str:
        if not self.tombstone_key or len(self.tombstone_key) < 16:
            raise RuntimeError("memory_tombstone_key is not configured (fail closed).")
        return self.tombstone_key

    def call_real_executor(self, exec_id: str, action: dict[str, Any], *, simulate_timeout_after_send: bool = False) -> dict[str, Any]:
        if not self.executor_hmac_key or not self.executor_url:
            return {"state": "failed_definitive", "external_ref": None, "error": "executor_not_configured"}
        content = json.loads(action["content_json"])
        payload = canonical_send_envelope(content)
        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        order = {
            "action_hash": action["action_hash"],
            "action_id": action["action_id"],
            "execution_id": exec_id,
            "expires_at": expires_at,
            "payload": payload,
            "target_destination": action["target_destination"],
        }
        sig = self.sign_executor_order(order)
        body = json.dumps({"order": order, "signature": sig}).encode("utf-8")
        order_hdrs = {"Content-Type": "application/json"}
        try:
            c_mb = self.open_db()
            try:
                mb_row = c_mb.execute("SELECT mailbox_email FROM email_sync_state WHERE account_key = 'primary'").fetchone()
                if mb_row and mb_row["mailbox_email"]:
                    order_hdrs["X-CareerOS-Expected-Mailbox"] = str(mb_row["mailbox_email"]).strip().lower()
            finally:
                c_mb.close()
        except Exception:
            pass
        req = urllib.request.Request(
            self.executor_url,
            data=body,
            method="POST",
            headers=order_hdrs,
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                rj = json.loads(resp.read().decode("utf-8"))
                if simulate_timeout_after_send:
                    return {"state": "uncertain", "external_ref": rj.get("gmail_message_id"), "error": "timeout_after_send"}
                if resp.status == 200 and rj.get("status") == "sent":
                    return {"state": "succeeded", "external_ref": rj.get("gmail_message_id"), "error": None}
                return {"state": "failed_definitive", "external_ref": None, "error": str(rj.get("error") or "executor_rejected")}
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            if e.code == 403 and "mailbox_mismatch" in raw:
                try:
                    c_al = self.open_db()
                    try:
                        c_al.execute("BEGIN IMMEDIATE;")
                        aid = str(uuid.uuid4())
                        c_al.execute(
                            "INSERT INTO email_alerts (alert_id, alert_type, severity, detail_redacted, created_at) VALUES (?, 'mailbox_mismatch', 'critical', ?, ?)",
                            (aid, sanitize_header_text("Send executor refused send due to mailbox_mismatch.", 500), utc_now_iso()),
                        )
                        append_audit(c_al, actor="broker", event_type="alert_mailbox_mismatch", entity_type="alert", entity_id=aid, payload={"source": "gmail-executor"}, extra_secrets=self.secrets_list)
                        c_al.execute("COMMIT;")
                    finally:
                        c_al.close()
                except Exception:
                    pass
            if e.code in (400, 401, 403, 409, 422):
                return {"state": "failed_definitive", "external_ref": None, "error": f"executor_http_{e.code}:{raw[:120]}"}
            return {"state": "uncertain", "external_ref": None, "error": f"executor_http_{e.code}"}
        except Exception as exc:
            return {"state": "uncertain", "external_ref": None, "error": f"executor_transport_{type(exc).__name__}"}

    def open_db(self) -> sqlite3.Connection:
        if not os.path.exists(self.db_path):
            raise sqlite3.OperationalError("Database file unavailable.")
        return connect_db(self.db_path)

    def check_rate_limit(self, role: str) -> bool:
        now = time.monotonic()
        with self.rate_lock:
            dq = self.proposal_times[role]
            while dq and now - dq[0] > PROPOSAL_RATE_WINDOW_SEC:
                dq.popleft()
            if len(dq) >= PROPOSAL_RATE_LIMIT:
                return False
            dq.append(now)
            return True

    def recover_stale_executing(self) -> None:
        conn = self.open_db()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            rows = conn.execute(
                "SELECT execution_id, action_id FROM action_executions WHERE state = 'executing'"
            ).fetchall()
            for r in rows:
                conn.execute(
                    "UPDATE action_executions SET state = 'uncertain', last_error = 'broker_restart_during_executing' WHERE execution_id = ?",
                    (r["execution_id"],),
                )
                conn.execute(
                    "UPDATE proposed_actions SET status = 'uncertain', updated_at = ? WHERE action_id = ?",
                    (utc_now_iso(), r["action_id"]),
                )
                append_audit(
                    conn,
                    actor="system",
                    event_type="execution_recovered_uncertain",
                    entity_type="action",
                    entity_id=r["action_id"],
                    payload={"execution_id": r["execution_id"], "reason": "broker_restart"},
                    extra_secrets=self.secrets_list,
                )
            conn.execute("COMMIT;")
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()


def _parse_iso(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return datetime.fromisoformat(ts)


def _send_json(handler: http.server.BaseHTTPRequestHandler, status: int, body: dict[str, Any]) -> None:
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.end_headers()
    handler.wfile.write(raw)


def _read_json_body(handler: http.server.BaseHTTPRequestHandler) -> tuple[int, Any]:
    cl_raw = handler.headers.get("Content-Length")
    if cl_raw is None:
        return 400, {"error": "Missing Content-Length header."}
    try:
        cl = int(cl_raw)
    except ValueError:
        return 400, {"error": "Invalid Content-Length header."}
    if cl > MAX_BODY_BYTES:
        return 413, {"error": f"Request body exceeds {MAX_BODY_BYTES} bytes."}
    if cl < 0:
        return 400, {"error": "Negative Content-Length."}
    raw = handler.rfile.read(cl) if cl > 0 else b""
    try:
        return 0, json.loads(raw.decode("utf-8"))
    except Exception:
        return 400, {"error": "Invalid UTF-8 JSON body."}


def _auth_role(handler: http.server.BaseHTTPRequestHandler, state: BrokerState) -> str | None:
    auth = handler.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    tok = auth[7:].strip()
    if hmac.compare_digest(tok, state.console_token):
        return "console"
    if hmac.compare_digest(tok, state.agent_token):
        return "agent"
    if state.connector_token and hmac.compare_digest(tok, state.connector_token):
        return "connector"
    if state.chat_token and hmac.compare_digest(tok, state.chat_token):
        return "chat"
    if state.ig_adapter_token and hmac.compare_digest(tok, state.ig_adapter_token):
        return "ig_adapter"
    return None


def _safe_audit_denial(state: BrokerState, actor: str, event_type: str, path: str, reason: str) -> None:
    try:
        conn = state.open_db()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            append_audit(
                conn,
                actor=actor,
                event_type=event_type,
                entity_type="http",
                entity_id=path[:128],
                payload={"reason": reason},
                extra_secrets=state.secrets_list,
            )
            conn.execute("COMMIT;")
        finally:
            conn.close()
    except Exception:
        pass


def _format_email_row(r: sqlite3.Row, entities: list[dict[str, Any]] | None = None, *, include_body: bool = False) -> dict[str, Any]:
    out = {
        "message_id": r["message_id"],
        "thread_id": r["thread_id"],
        "rfc_message_id": r["rfc_message_id"],
        "sender_addr": sanitize_header_text(r["sender_addr"], 256),
        "sender_display": sanitize_header_text(r["sender_display"], 128),
        "received_ts": r["received_ts"],
        "subject_sanitized": sanitize_header_text(r["subject_sanitized"], 256),
        "snippet_sanitized": sanitize_header_text(r["snippet_sanitized"], 240),
        "attachment_meta": json.loads(r["attachment_meta_json"]),
        "has_attachments": bool(r["has_attachments"]),
        "trust_level": "untrusted",
        "classification": r["classification"],
        "priority_score": float(r["priority_score"]),
        "is_important": bool(r["is_important"]),
        "summary_short": sanitize_header_text(r["summary_short"], 500),
        "action_required": bool(r["action_required"]),
        "extraction_status": r["extraction_status"],
        "uncertainty": sanitize_header_text(r["uncertainty"], 500),
        "entities": entities or [],
    }
    if include_body:
        out["body_text"] = str(r["body_text"] or "") if "body_text" in r.keys() else ""
    return out


def make_handler(state: BrokerState, listener_kind: str):
    assert listener_kind in ("agent", "console", "connector", "ig_adapter")

    class BrokerHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 15

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            sys.stdout.write(f"[{listener_kind}] {format % args}\n")
            sys.stdout.flush()

        def _handle(self, method: str) -> None:
            path = self.path.split("?", 1)[0]
            if method == "GET" and path == "/health":
                try:
                    conn = state.open_db()
                    pragmas = get_pragmas(conn)
                    conn.execute("SELECT 1").fetchone()
                    conn.close()
                    _send_json(self, 200, {"status": "ok", "listener": listener_kind, "pragmas": pragmas})
                except sqlite3.Error:
                    _send_json(self, 503, {"error": "Database unavailable (fail closed)."})
                return

            role = _auth_role(self, state)
            if role is None:
                _safe_audit_denial(state, "anonymous", "auth_denied", path, "missing_or_invalid_token")
                _send_json(self, 401, {"error": "Unauthorized."})
                return

            if listener_kind == "agent":
                self._handle_agent(method, path, role)
            elif listener_kind == "console":
                self._handle_console(method, path, role)
            elif listener_kind == "ig_adapter":
                self._handle_ig_adapter(method, path, role)
            else:
                self._handle_connector(method, path, role)

        def _handle_agent(self, method: str, path: str, role: str) -> None:
            # --- Read-only 'chat' role (careeros-chat container ONLY) ---
            if role == "chat":
                if method != "GET" or not path.startswith("/v1/chat/context/"):
                    _safe_audit_denial(state, "chat", "privilege_denied", path, "chat_role_read_only_context_only")
                    _send_json(self, 403, {"error": "Forbidden for chat role (read-only context routes only)."})
                    return
                try:
                    conn = state.open_db()
                    try:
                        if path == "/v1/chat/context/overview":
                            today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
                            em_tot = int(conn.execute("SELECT COUNT(*) FROM email_messages").fetchone()[0])
                            em_today = int(conn.execute("SELECT COUNT(*) FROM email_messages WHERE received_ts LIKE ?", (f"{today_utc}%",)).fetchone()[0])
                            em_att = int(conn.execute("SELECT COUNT(*) FROM email_messages WHERE has_attachments = 1").fetchone()[0])
                            jobs_cnt = int(conn.execute("SELECT COUNT(*) FROM jobs WHERE status != 'expired'").fetchone()[0])
                            tasks_open = int(conn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'open'").fetchone()[0])
                            comm_conf = int(conn.execute("SELECT COUNT(*) FROM commitments WHERE status = 'confirmed'").fetchone()[0])
                            comm_cand = int(conn.execute("SELECT COUNT(*) FROM commitments WHERE status = 'candidate'").fetchone()[0])
                            appr_pend = int(conn.execute("SELECT COUNT(*) FROM proposed_actions WHERE status = 'pending_approval'").fetchone()[0])
                            facts_cnt = int(conn.execute("SELECT COUNT(*) FROM profile_facts WHERE status = 'approved' AND deleted_at IS NULL").fetchone()[0])
                            contacts_cnt = int(conn.execute("SELECT COUNT(*) FROM contacts WHERE status != 'deleted'").fetchone()[0])
                            drafts_cnt = int(conn.execute("SELECT COUNT(*) FROM drafts").fetchone()[0])
                            goals_cnt = int(conn.execute("SELECT COUNT(*) FROM learning_goals").fetchone()[0])
                            ig_row = conn.execute("SELECT mode, status FROM instagram_connections WHERE conn_id = 'primary'").fetchone()
                            _send_json(self, 200, {
                                "today_utc": today_utc,
                                "emails_total": em_tot,
                                "emails_today": em_today,
                                "emails_with_attachments": em_att,
                                "jobs_active": jobs_cnt,
                                "tasks_open": tasks_open,
                                "commitments_confirmed": comm_conf,
                                "commitments_candidate": comm_cand,
                                "approvals_pending": appr_pend,
                                "facts_approved": facts_cnt,
                                "contacts_active": contacts_cnt,
                                "drafts_total": drafts_cnt,
                                "learning_goals": goals_cnt,
                                "instagram_mode": str(ig_row["mode"]) if ig_row else "mock",
                                "instagram_status": str(ig_row["status"]) if ig_row else "unknown",
                            })
                            return
                        if path == "/v1/chat/context/facts":
                            rows = [dict(r) for r in conn.execute("SELECT fact_id, fact_key, value_json, source_trust, updated_at FROM profile_facts WHERE status = 'approved' AND deleted_at IS NULL ORDER BY updated_at DESC LIMIT 100").fetchall()]
                            _send_json(self, 200, {"facts": rows})
                            return
                        if path == "/v1/chat/context/jobs":
                            rows = [dict(r) for r in conn.execute("SELECT job_id, source_key, title, company, location, status, posted_at, opportunity_type, deadline_at, url_inert, description_text FROM jobs WHERE status != 'expired' ORDER BY fetched_at DESC LIMIT 50").fetchall()]
                            _send_json(self, 200, {"jobs": rows})
                            return
                        if path == "/v1/chat/context/tasks":
                            rows = [dict(r) for r in conn.execute("SELECT task_id, title, notes, due_at, priority, status FROM tasks WHERE status = 'open' ORDER BY due_at ASC LIMIT 50").fetchall()]
                            _send_json(self, 200, {"tasks": rows})
                            return
                        if path == "/v1/chat/context/commitments":
                            rows = [dict(r) for r in conn.execute("SELECT commitment_id, title_sanitized, counterparty, due_date, status FROM commitments WHERE status IN ('confirmed', 'candidate') ORDER BY status DESC, due_date ASC LIMIT 50").fetchall()]
                            _send_json(self, 200, {"commitments": rows})
                            return
                        if path == "/v1/chat/context/emails":
                            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                            q_txt = (qs.get("q") or [""])[0].strip()
                            try:
                                lim = max(1, min(40, int((qs.get("limit") or ["25"])[0])))
                            except ValueError:
                                lim = 25
                            if q_txt:
                                pat = f"%{q_txt[:100]}%"
                                rows_q = conn.execute(
                                    "SELECT message_id, thread_id, sender_display, sender_addr, subject_sanitized, summary_short, "
                                    "body_text, classification, is_important, received_ts, has_attachments, attachment_meta_json, "
                                    "uncertainty, 'untrusted' AS trust_level "
                                    "FROM email_messages "
                                    "WHERE subject_sanitized LIKE ? OR sender_display LIKE ? OR sender_addr LIKE ? "
                                    "OR body_text LIKE ? OR classification LIKE ? OR received_ts LIKE ? "
                                    "ORDER BY received_ts DESC LIMIT ?",
                                    (pat, pat, pat, pat, pat, pat, lim),
                                ).fetchall()
                            else:
                                rows_q = conn.execute(
                                    "SELECT message_id, thread_id, sender_display, sender_addr, subject_sanitized, summary_short, "
                                    "body_text, classification, is_important, received_ts, has_attachments, attachment_meta_json, "
                                    "uncertainty, 'untrusted' AS trust_level "
                                    "FROM email_messages ORDER BY received_ts DESC LIMIT ?",
                                    (lim,),
                                ).fetchall()
                            out_em = []
                            for r in rows_q:
                                d = dict(r)
                                d["body_text"] = str(d.get("body_text") or "")[:700]
                                try:
                                    d["attachments"] = [str(a.get("name") or "") for a in (json.loads(d.pop("attachment_meta_json", "[]") or "[]")) if isinstance(a, dict)]
                                except Exception:
                                    d.pop("attachment_meta_json", None)
                                    d["attachments"] = []
                                out_em.append(d)
                            _send_json(self, 200, {"trust_level": "untrusted", "emails": out_em})
                            return
                        if path == "/v1/chat/context/contacts":
                            rows = [dict(r) for r in conn.execute("SELECT contact_id, display_name, status, relationship_label, notes_sanitized FROM contacts WHERE status != 'deleted' ORDER BY updated_at DESC LIMIT 30").fetchall()]
                            _send_json(self, 200, {"contacts": rows})
                            return
                        if path == "/v1/chat/context/approvals":
                            rows = [dict(r) for r in conn.execute("SELECT action_id, action_type, target_destination, status, created_at, expires_at FROM proposed_actions ORDER BY created_at DESC LIMIT 15").fetchall()]
                            _send_json(self, 200, {"actions": rows})
                            return
                        if path == "/v1/chat/context/growth":
                            goals = [dict(r) for r in conn.execute("SELECT title, skill_area, current_level, target_level, status FROM learning_goals ORDER BY updated_at DESC LIMIT 15").fetchall()]
                            projs = [dict(r) for r in conn.execute("SELECT title, status, planned_milestone, due_date FROM growth_projects ORDER BY updated_at DESC LIMIT 15").fetchall()]
                            mins = int(conn.execute("SELECT COALESCE(SUM(minutes), 0) FROM practice_logs").fetchone()[0])
                            _send_json(self, 200, {"goals": goals, "projects": projs, "total_practice_minutes": mins})
                            return
                        if path == "/v1/chat/context/knowledge":
                            rows = [dict(r) for r in conn.execute("SELECT item_id, title_sanitized, kind, body_normalized, updated_at FROM knowledge_items WHERE deleted_at IS NULL ORDER BY updated_at DESC LIMIT 20").fetchall()]
                            _send_json(self, 200, {"items": rows})
                            return
                        if path == "/v1/chat/context/drafts":
                            rows = [dict(r) for r in conn.execute("SELECT draft_id, kind, channel_key, subject_sanitized, status, planned_date FROM drafts ORDER BY updated_at DESC LIMIT 20").fetchall()]
                            _send_json(self, 200, {"drafts": rows})
                            return
                        if path == "/v1/chat/context/search":
                            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                            q_txt = (qs.get("q") or [""])[0].strip()
                            res = answer_grounded_question(conn, q_txt, log_question=False)
                            _send_json(self, 200, res)
                            return
                        _send_json(self, 404, {"error": "Not found."})
                    finally:
                        conn.close()
                except sqlite3.Error:
                    _send_json(self, 503, {"error": "Database unavailable (fail closed)."})
                return

            if role != "agent":
                _safe_audit_denial(state, role, "role_denied", path, "wrong_listener_role")
                _send_json(self, 403, {"error": "Forbidden."})
                return

            # Part 7-lite: Hermes may read tasks and propose tasks (approval required), NEVER write tasks directly.
            if method == "GET" and path == "/v1/tasks":
                conn = state.open_db()
                try:
                    rows = [dict(r) for r in conn.execute("SELECT task_id, title, due_at, priority, status, source_ref FROM tasks ORDER BY status ASC, due_at ASC LIMIT 200").fetchall()]
                    _send_json(self, 200, {"tasks": rows})
                finally:
                    conn.close()
                return
            if method == "POST" and path == "/v1/tasks/propose":
                err_status, payload = _read_json_body(self)
                if err_status:
                    _send_json(self, err_status, payload)
                    return
                title = sanitize_header_text(payload.get("title") or "", 200)
                if not title:
                    _send_json(self, 422, {"error": "title is required."})
                    return
                prio = str(payload.get("priority") or "medium").lower()
                if prio not in VALID_TASK_PRIORITIES:
                    prio = "medium"
                pid = str(uuid.uuid4())
                now_iso = utc_now_iso()
                conn = state.open_db()
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                    conn.execute(
                        "INSERT INTO task_proposals (proposal_id, title, notes, due_at, priority, source_ref, proposer_role, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'agent', 'pending', ?)",
                        (pid, title, sanitize_header_text(payload.get("notes") or "", 1000), sanitize_header_text(payload.get("due_at") or "", 32), prio, sanitize_header_text(payload.get("source_ref") or "", 200), now_iso),
                    )
                    append_audit(conn, actor="agent", event_type="task_proposed", entity_type="task_proposal", entity_id=pid, payload={"priority": prio})
                    conn.execute("COMMIT;")
                    _send_json(self, 201, {"proposal_id": pid, "status": "pending"})
                finally:
                    conn.close()
                return

            # Explicitly return 403 if agent attempts privileged routes
            if (
                path.startswith("/v1/console/")
                or path.startswith("/v1/audit")
                or path.endswith("/decide")
                or path.endswith("/approve")
                or path.endswith("/confirm")
                or path.endswith("/execute")
                or path.endswith("/reconcile")
                or path.endswith("/delete")
                or path in ("/v1/memory/knowledge", "/v1/memory/reindex", "/v1/memory/export", "/v1/memory/complete-purge")
            ):
                _safe_audit_denial(state, "agent", "privilege_denied", path, "agent_blocked_from_privileged_route")
                _send_json(self, 403, {"error": "Forbidden for agent role."})
                return

            try:
                if method == "GET" and path == "/v1/facts":
                    conn = state.open_db()
                    try:
                        rows = conn.execute(
                            "SELECT fact_id, fact_key, value_json, status, proposer_role, source_trust, confidence, uncertainty, version, conflict_group_id, updated_at "
                            "FROM profile_facts WHERE status = 'approved' AND deleted_at IS NULL ORDER BY updated_at DESC LIMIT 200"
                        ).fetchall()
                        data = [
                            {
                                "fact_id": r["fact_id"],
                                "fact_key": r["fact_key"],
                                "value": json.loads(r["value_json"]),
                                "status": r["status"],
                                "source_trust": r["source_trust"],
                                "confidence": float(r["confidence"]),
                                "uncertainty": r["uncertainty"],
                                "version": int(r["version"]),
                                "updated_at": r["updated_at"],
                            }
                            for r in rows
                        ]
                        _send_json(self, 200, {"facts": data})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/memory/snapshot":
                    conn = state.open_db()
                    try:
                        facts_rows = conn.execute(
                            "SELECT fact_id, fact_key, value_json, source_trust, confidence, uncertainty, version, updated_at "
                            "FROM profile_facts WHERE status = 'approved' AND deleted_at IS NULL ORDER BY fact_key ASC LIMIT 200"
                        ).fetchall()
                        comm_rows = conn.execute(
                            "SELECT commitment_id, title_sanitized, counterparty, due_date, owner, source_type, source_ref, source_trust, confirmed_at "
                            "FROM commitments WHERE status = 'confirmed' ORDER BY due_date ASC, updated_at DESC LIMIT 100"
                        ).fetchall()
                        open_conflicts = conn.execute(
                            "SELECT COUNT(*) FROM fact_conflicts WHERE status = 'open'"
                        ).fetchone()[0]
                        hermes_pending = conn.execute(
                            "SELECT COUNT(*) FROM deletion_cascades WHERE state IN ('db_done', 'hermes_pending')"
                        ).fetchone()[0]
                        _send_json(
                            self,
                            200,
                            {
                                "live_pull": True,
                                "snapshot_file": False,
                                "generated_at": utc_now_iso(),
                                "approved_facts": [
                                    {
                                        "fact_id": r["fact_id"],
                                        "fact_key": r["fact_key"],
                                        "value": json.loads(r["value_json"]),
                                        "source_trust": r["source_trust"],
                                        "confidence": float(r["confidence"]),
                                        "uncertainty": r["uncertainty"],
                                        "version": int(r["version"]),
                                        "updated_at": r["updated_at"],
                                    }
                                    for r in facts_rows
                                ],
                                "confirmed_commitments": [dict(c) for c in comm_rows],
                                "open_conflict_count": int(open_conflicts),
                                "hermes_pending_deletions": int(hermes_pending),
                            },
                        )
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/memory/search":
                    qs = urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
                    q = (qs.get("q") or [""])[0].strip()
                    try:
                        limit = min(30, max(1, int((qs.get("limit") or ["10"])[0])))
                    except ValueError:
                        limit = 10
                    qvec = None
                    embed_used = False
                    embed_err = ""
                    if q:
                        try:
                            er = state.call_worker_embed(q)
                            qvec = er.get("vector")
                            embed_used = isinstance(qvec, list) and len(qvec) > 0
                        except Exception as exc:
                            embed_err = type(exc).__name__
                    conn = state.open_db()
                    try:
                        hits = hybrid_search(conn, query=q, query_vector=qvec, limit=limit)
                        _send_json(
                            self,
                            200,
                            {
                                "query": q,
                                "embedding_used": embed_used,
                                "embedding_fallback_reason": embed_err,
                                "active_embed_model": ACTIVE_EMBED_MODEL,
                                "active_embed_digest": ACTIVE_EMBED_DIGEST,
                                "results": hits,
                            },
                        )
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/commitments":
                    conn = state.open_db()
                    try:
                        rows = conn.execute(
                            "SELECT commitment_id, title_sanitized, counterparty, due_date, owner, source_type, source_ref, source_trust, status, uncertainty, confirmed_at "
                            "FROM commitments WHERE status = 'confirmed' ORDER BY due_date ASC, updated_at DESC LIMIT 200"
                        ).fetchall()
                        _send_json(self, 200, {"commitments": [dict(r) for r in rows]})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/commitments/propose":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    if not isinstance(payload, dict):
                        raise ValidationError("JSON body must be an object.")
                    allowed_ck = {"title", "counterparty", "due_date", "owner", "source_type", "source_ref", "source_trust", "uncertainty"}
                    extra_ck = set(payload.keys()) - allowed_ck
                    if extra_ck:
                        raise ValidationError(f"Unknown commitment field(s): {sorted(extra_ck)}")
                    if "title" not in payload or not isinstance(payload["title"], str) or not (1 <= len(payload["title"].strip()) <= 256):
                        raise ValidationError("Field 'title' must be a non-empty string <= 256 chars.")
                    src_type = str(payload.get("source_type") or "email").strip()
                    if src_type not in ("email", "user", "note"):
                        raise ValidationError(f"Invalid source_type: {src_type}")
                    src_trust = str(payload.get("source_trust") or ("email_derived" if src_type == "email" else "user_typed")).strip()
                    if src_trust not in ("user_typed", "email_derived", "web"):
                        raise ValidationError(f"Invalid source_trust: {src_trust}")
                    if src_type == "email":
                        src_trust = "email_derived"
                    if not state.check_rate_limit("agent:commitments"):
                        _send_json(self, 429, {"error": "Rate limit exceeded."})
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        pending_c = conn.execute("SELECT COUNT(*) FROM commitments WHERE status = 'candidate'").fetchone()[0]
                        if pending_c >= MAX_PENDING_PER_ROLE:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 429, {"error": "Pending candidate commitment cap reached."})
                            return
                        cid = str(uuid.uuid4())
                        now = utc_now_iso()
                        conn.execute(
                            """
                            INSERT INTO commitments
                                (commitment_id, title_sanitized, counterparty, due_date, owner, source_type, source_ref, source_trust, status, uncertainty, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'candidate', ?, ?, ?)
                            """,
                            (
                                cid,
                                sanitize_header_text(payload["title"], 256),
                                sanitize_header_text(payload.get("counterparty", ""), 160),
                                sanitize_header_text(payload.get("due_date", ""), 64),
                                sanitize_header_text(payload.get("owner", "user"), 64),
                                src_type,
                                sanitize_header_text(payload.get("source_ref", ""), 256),
                                src_trust,
                                sanitize_header_text(payload.get("uncertainty", ""), 300),
                                now,
                                now,
                            ),
                        )
                        append_audit(
                            conn,
                            actor="agent",
                            event_type="commitment_proposed",
                            entity_type="commitment",
                            entity_id=cid,
                            payload={"source_type": src_type, "source_trust": src_trust, "status": "candidate"},
                            extra_secrets=state.secrets_list,
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 201, {"commitment_id": cid, "status": "candidate", "source_trust": src_trust})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/facts/propose":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    v = validate_fact_proposal(payload)
                    if not state.check_rate_limit("agent:facts"):
                        _send_json(self, 429, {"error": "Rate limit exceeded."})
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        pending = conn.execute(
                            "SELECT COUNT(*) FROM profile_facts WHERE proposer_role = 'agent' AND status = 'proposed' AND deleted_at IS NULL"
                        ).fetchone()[0]
                        if pending >= MAX_PENDING_PER_ROLE:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 429, {"error": "Pending fact proposal cap reached."})
                            return
                        fact_id = str(uuid.uuid4())
                        now = utc_now_iso()
                        conn.execute(
                            "INSERT INTO profile_facts (fact_id, fact_key, value_json, status, proposer_role, source_trust, confidence, uncertainty, version, created_at, updated_at) "
                            "VALUES (?, ?, ?, 'proposed', 'agent', ?, ?, ?, 1, ?, ?)",
                            (fact_id, v["fact_key"], v["value_json"], v["source_trust"], v["confidence"], v["uncertainty"], now, now),
                        )
                        append_fact_history(
                            conn,
                            fact_id=fact_id,
                            version=1,
                            previous_value_json=None,
                            new_value_json=v["value_json"],
                            change_type="proposed",
                            changed_by="agent",
                            reason=v["provenance"],
                            source_ref=v["source_ref"],
                        )
                        conflicts = detect_conflicts(conn, fact_id, v["fact_key"], v["value_json"])
                        if conflicts:
                            conn.execute("UPDATE profile_facts SET conflict_group_id = ? WHERE fact_id = ?", (conflicts[0], fact_id))
                        append_audit(
                            conn,
                            actor="agent",
                            event_type="fact_proposed",
                            entity_type="fact",
                            entity_id=fact_id,
                            payload={"fact_key": v["fact_key"], "source_trust": v["source_trust"], "provenance": v["provenance"], "conflicts": conflicts},
                            extra_secrets=state.secrets_list,
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 201, {"fact_id": fact_id, "status": "proposed", "source_trust": v["source_trust"], "conflicts": conflicts})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/actions/propose":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    v = validate_action_proposal(payload)
                    conn = state.open_db()
                    try:
                        # Deduplicate by idempotency_key BEFORE rate limiting
                        existing = conn.execute(
                            "SELECT action_id, action_hash, status, expires_at FROM proposed_actions WHERE idempotency_key = ?",
                            (v["idempotency_key"],),
                        ).fetchone()
                        if existing:
                            _send_json(
                                self,
                                200,
                                {
                                    "action_id": existing["action_id"],
                                    "action_hash": existing["action_hash"],
                                    "status": existing["status"],
                                    "expires_at": existing["expires_at"],
                                    "deduplicated": True,
                                },
                            )
                            return

                        if not state.check_rate_limit("agent:actions"):
                            _send_json(self, 429, {"error": "Proposal rate limit exceeded."})
                            return

                        conn.execute("BEGIN IMMEDIATE;")
                        pending = conn.execute(
                            "SELECT COUNT(*) FROM proposed_actions WHERE proposer_role = 'agent' AND status = 'pending_approval'"
                        ).fetchone()[0]
                        if pending >= MAX_PENDING_PER_ROLE:
                            conn.execute("ROLLBACK;")
                            _safe_audit_denial(state, "agent", "proposal_cap_hit", path, f"pending={pending}")
                            _send_json(self, 429, {"error": "Pending proposal cap reached for agent role."})
                            return

                        action_id = str(uuid.uuid4())
                        now_dt = datetime.now(timezone.utc)
                        now = now_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                        expires = (now_dt + timedelta(seconds=v["ttl_seconds"])).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                        action_hash = compute_action_hash(
                            v["action_type"], v["target_destination"], v["content"], v["attachments"]
                        )
                        conn.execute(
                            """
                            INSERT INTO proposed_actions
                                (action_id, idempotency_key, action_type, target_destination, content_json,
                                 attachments_json, action_hash, proposer_role, provenance, status,
                                 created_at, expires_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, 'agent', ?, 'pending_approval', ?, ?, ?)
                            """,
                            (
                                action_id,
                                v["idempotency_key"],
                                v["action_type"],
                                v["target_destination"],
                                canonical_json(v["content"]),
                                canonical_json(v["attachments"]),
                                action_hash,
                                v["provenance"],
                                now,
                                expires,
                                now,
                            ),
                        )
                        append_audit(
                            conn,
                            actor="agent",
                            event_type="action_proposed",
                            entity_type="action",
                            entity_id=action_id,
                            payload={
                                "action_type": v["action_type"],
                                "action_hash": action_hash,
                                "idempotency_key": v["idempotency_key"],
                                "provenance": v["provenance"],
                            },
                            extra_secrets=state.secrets_list,
                        )
                        conn.execute("COMMIT;")
                        _send_json(
                            self,
                            201,
                            {
                                "action_id": action_id,
                                "action_hash": action_hash,
                                "status": "pending_approval",
                                "expires_at": expires,
                                "deduplicated": False,
                            },
                        )
                    finally:
                        conn.close()
                    return

                m = re.fullmatch(r"/v1/actions/([0-9a-fA-F\-]{8,64})/status", path)
                if method == "GET" and m:
                    action_id = m.group(1)
                    conn = state.open_db()
                    try:
                        row = conn.execute(
                            "SELECT action_id, action_hash, status, expires_at, updated_at FROM proposed_actions WHERE action_id = ?",
                            (action_id,),
                        ).fetchone()
                        if not row:
                            _send_json(self, 404, {"error": "Action not found."})
                            return
                        _send_json(self, 200, dict(row))
                    finally:
                        conn.close()
                    return

                # Part 2.5 read-only email triage/search routes for Hermes (all stamped trust_level='untrusted', zero raw bodies)
                if method == "GET" and path == "/v1/emails/search":
                    qs = urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
                    q = (qs.get("q") or [""])[0].strip()
                    limit = min(50, max(1, int((qs.get("limit") or ["20"])[0])))
                    conn = state.open_db()
                    try:
                        if q:
                            safe_q = re.sub(r'[^A-Za-z0-9@._\-\s]', ' ', q).strip()
                            rows = conn.execute(
                                "SELECT m.* FROM email_fts f JOIN email_messages m ON m.message_id = f.message_id "
                                "WHERE email_fts MATCH ? ORDER BY m.received_ts DESC LIMIT ?",
                                (safe_q, limit),
                            ).fetchall() if safe_q else []
                        else:
                            rows = conn.execute(
                                "SELECT * FROM email_messages ORDER BY received_ts DESC LIMIT ?", (limit,)
                            ).fetchall()
                        items = [_format_email_row(r) for r in rows]
                        _send_json(self, 200, {"trust_level": "untrusted", "emails": items})
                    finally:
                        conn.close()
                    return

                m_es = re.fullmatch(r"/v1/emails/([A-Za-z0-9._\-]{1,128})/summary", path)
                if method == "GET" and m_es:
                    mid = m_es.group(1)
                    conn = state.open_db()
                    try:
                        r = conn.execute("SELECT * FROM email_messages WHERE message_id = ?", (mid,)).fetchone()
                        if not r:
                            _send_json(self, 404, {"error": "Email not found."})
                            return
                        ents = [dict(e) for e in conn.execute("SELECT entity_type, value_text, confidence, uncertainty FROM email_entities WHERE message_id = ?", (mid,)).fetchall()]
                        _send_json(self, 200, _format_email_row(r, ents))
                    finally:
                        conn.close()
                    return

                m_th = re.fullmatch(r"/v1/threads/([A-Za-z0-9._\-]{1,128})", path)
                if method == "GET" and m_th:
                    tid = m_th.group(1)
                    conn = state.open_db()
                    try:
                        tr = conn.execute("SELECT * FROM email_threads WHERE thread_id = ?", (tid,)).fetchone()
                        if not tr:
                            _send_json(self, 404, {"error": "Thread not found."})
                            return
                        msgs = conn.execute("SELECT * FROM email_messages WHERE thread_id = ? ORDER BY received_ts ASC", (tid,)).fetchall()
                        _send_json(self, 200, {"trust_level": "untrusted", "thread": dict(tr), "messages": [_format_email_row(r) for r in msgs]})
                    finally:
                        conn.close()
                    return

                # --- Part 5 Agent routes (:8001, redacted — NO POST /v1/contacts/candidates!) ---
                if method == "GET" and path == "/v1/contacts/summary":
                    conn = state.open_db()
                    try:
                        _send_json(self, 200, {"contacts": list_redacted_contacts_for_hermes(conn)})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/drafts/propose":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    dkind = str(payload.get("kind") or "")
                    if dkind not in ("outreach", "follow_up", "post"):
                        _send_json(self, 422, {"error": "Invalid draft kind (allowed: outreach, follow_up, post)."})
                        return
                    ch_key = str(payload.get("channel_key") or "email")
                    cid = payload.get("contact_id")
                    comm_id = payload.get("commitment_id")
                    segments = payload.get("segments") or []
                    subj = sanitize_header_text(payload.get("subject") or "", 256)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        if cid:
                            crow = conn.execute("SELECT status FROM contacts WHERE contact_id = ?", (str(cid),)).fetchone()
                            if not crow or crow["status"] != "confirmed":
                                conn.execute("ROLLBACK;")
                                _send_json(self, 403, {"error": "Hermes may only propose drafts for confirmed contact_id."})
                                return
                        gv = validate_draft_grounding(conn, segments)
                        body_text = "\n".join(str(s.get("text") or "").strip() for s in segments if isinstance(s, dict))
                        bsha = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
                        did = str(uuid.uuid4())
                        now_iso = utc_now_iso()
                        vstat = "valid" if gv["valid"] else "invalid"
                        dstat = "validated" if gv["valid"] else "draft"
                        conn.execute(
                            """
                            INSERT INTO drafts
                            (draft_id, kind, channel_key, contact_id, commitment_id, subject_sanitized, body_text,
                             body_sha256, segments_json, snapshot_hash, validation_status, validation_errors_json,
                             status, planned_date, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (did, dkind, ch_key, cid, comm_id, subj, body_text, bsha, canonical_json(segments),
                             gv["snapshot_hash"], vstat, canonical_json(gv["errors"]), dstat,
                             sanitize_header_text(payload.get("planned_date") or "", 32), now_iso, now_iso),
                        )
                        append_audit(conn, actor=role, event_type="draft_proposed", entity_type="draft", entity_id=did, payload={"kind": dkind, "valid": gv["valid"], "body_sha256": bsha[:16]})
                        conn.execute("COMMIT;")
                        _send_json(self, 201 if gv["valid"] else 422, {"draft_id": did, "validation": gv, "body_sha256": bsha, "status": dstat})
                    finally:
                        conn.close()
                    return

                m_dr = re.fullmatch(r"/v1/drafts/([0-9a-fA-F\-]{8,64})", path)
                if method == "GET" and m_dr:
                    conn = state.open_db()
                    try:
                        r = conn.execute("SELECT draft_id, kind, channel_key, contact_id, commitment_id, subject_sanitized, body_sha256, validation_status, status, planned_date, created_at FROM drafts WHERE draft_id = ?", (m_dr.group(1),)).fetchone()
                        if not r:
                            _send_json(self, 404, {"error": "Draft not found."})
                            return
                        _send_json(self, 200, dict(r))
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/calendar":
                    conn = state.open_db()
                    try:
                        rows = conn.execute(
                            "SELECT draft_id, kind, channel_key, subject_sanitized, status, planned_date, body_sha256 FROM drafts WHERE planned_date != '' ORDER BY planned_date ASC LIMIT 200"
                        ).fetchall()
                        _send_json(self, 200, {"items": [dict(r) for r in rows]})
                    finally:
                        conn.close()
                    return

                _send_json(self, 404, {"error": "Not found."})
            except ValidationError as exc:
                _send_json(self, 422, {"error": str(exc)})
            except sqlite3.IntegrityError:
                _send_json(self, 409, {"error": "Conflict."})
            except sqlite3.Error:
                _send_json(self, 503, {"error": "Database unavailable (fail closed)."})

        def _handle_console(self, method: str, path: str, role: str) -> None:
            if role != "console":
                _safe_audit_denial(state, role, "role_denied", path, "console_route_requires_console_role")
                _send_json(self, 403, {"error": "Forbidden for agent role."})
                return

            try:
                if method == "GET" and path == "/v1/console/actions":
                    conn = state.open_db()
                    try:
                        rows = conn.execute(
                            "SELECT pa.action_id, pa.idempotency_key, pa.action_type, pa.target_destination, pa.content_json, "
                            "pa.attachments_json, pa.action_hash, pa.proposer_role, pa.provenance, pa.status, pa.created_at, pa.expires_at, pa.updated_at, "
                            "(SELECT ap.approval_id FROM approvals ap WHERE ap.action_id = pa.action_id ORDER BY ap.decided_at DESC LIMIT 1) AS approval_id, "
                            "(SELECT ap.consumed_at FROM approvals ap WHERE ap.action_id = pa.action_id ORDER BY ap.decided_at DESC LIMIT 1) AS approval_consumed_at, "
                            "(SELECT dr.draft_id FROM drafts dr WHERE dr.action_id = pa.action_id LIMIT 1) AS draft_id "
                            "FROM proposed_actions pa ORDER BY pa.created_at DESC LIMIT 200"
                        ).fetchall()
                        items = []
                        for r in rows:
                            d = dict(r)
                            d["content"] = json.loads(d.pop("content_json"))
                            d["attachments"] = json.loads(d.pop("attachments_json"))
                            items.append(d)
                        _send_json(self, 200, {"actions": items})
                    finally:
                        conn.close()
                    return

                m_get = re.fullmatch(r"/v1/console/actions/([0-9a-fA-F\-]{8,64})", path)
                if method == "GET" and m_get:
                    action_id = m_get.group(1)
                    conn = state.open_db()
                    try:
                        r = conn.execute("SELECT * FROM proposed_actions WHERE action_id = ?", (action_id,)).fetchone()
                        if not r:
                            _send_json(self, 404, {"error": "Action not found."})
                            return
                        d = dict(r)
                        d["content"] = json.loads(d.pop("content_json"))
                        d["attachments"] = json.loads(d.pop("attachments_json"))
                        appr = conn.execute(
                            "SELECT approval_id, decision, action_hash, decided_by, decided_at, expires_at, consumed_at "
                            "FROM approvals WHERE action_id = ? ORDER BY decided_at DESC",
                            (action_id,),
                        ).fetchall()
                        execs = conn.execute(
                            "SELECT * FROM action_executions WHERE action_id = ? ORDER BY started_at DESC",
                            (action_id,),
                        ).fetchall()
                        d["approvals"] = [dict(a) for a in appr]
                        d["executions"] = [dict(e) for e in execs]
                        _send_json(self, 200, d)
                    finally:
                        conn.close()
                    return

                m_dec = re.fullmatch(r"/v1/console/actions/([0-9a-fA-F\-]{8,64})/decide", path)
                if method == "POST" and m_dec:
                    action_id = m_dec.group(1)
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    v = validate_decision(payload)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        row = conn.execute("SELECT * FROM proposed_actions WHERE action_id = ?", (action_id,)).fetchone()
                        if not row:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Action not found."})
                            return
                        now_dt = datetime.now(timezone.utc)
                        if now_dt >= _parse_iso(row["expires_at"]):
                            if row["status"] == "pending_approval":
                                conn.execute(
                                    "UPDATE proposed_actions SET status = 'expired', updated_at = ? WHERE action_id = ?",
                                    (utc_now_iso(), action_id),
                                )
                            append_audit(conn, actor=v["decided_by"], event_type="approval_denied_expired", entity_type="action", entity_id=action_id, payload={"reason": "action_expired"}, extra_secrets=state.secrets_list)
                            conn.execute("COMMIT;")
                            _send_json(self, 409, {"error": "Action expired."})
                            return
                        live_hash = compute_action_hash(
                            row["action_type"],
                            row["target_destination"],
                            json.loads(row["content_json"]),
                            json.loads(row["attachments_json"]),
                        )
                        if v["action_hash"] != live_hash or live_hash != row["action_hash"]:
                            append_audit(conn, actor=v["decided_by"], event_type="approval_denied_hash_mismatch", entity_type="action", entity_id=action_id, payload={"provided_hash": v["action_hash"][:16], "live_hash": live_hash[:16]}, extra_secrets=state.secrets_list)
                            conn.execute("COMMIT;")
                            _send_json(self, 409, {"error": "Action hash mismatch; content or attachments changed."})
                            return
                        assert_transition(row["status"], v["decision"])
                        # Part 5: Reserve outbound cap slot at APPROVAL (inside BEGIN IMMEDIATE)
                        if v["decision"] == "approved" and row["action_type"] in ("send_email", "publish_post"):
                            cnt_obj = json.loads(row["content_json"])
                            rcpt = str(cnt_obj.get("to") or "") if row["action_type"] == "send_email" else ""
                            is_reply = False
                            if row["action_type"] == "send_email":
                                tid = str(cnt_obj.get("thread_id") or "").strip()
                                if tid:
                                    tr = conn.execute("SELECT 1 FROM email_threads WHERE thread_id = ?", (tid,)).fetchone()
                                    is_reply = tr is not None
                            cap_chk = check_and_reserve_cap(
                                conn,
                                state.tombstone_key,
                                action_id=action_id,
                                action_type=row["action_type"],
                                recipient=rcpt,
                                channel_key="email" if row["action_type"] == "send_email" else str(cnt_obj.get("channel_key") or "linkedin"),
                                is_thread_reply=is_reply,
                                mode="reserve",
                            )
                            if not cap_chk["allowed"]:
                                append_audit(conn, actor=v["decided_by"], event_type="approval_denied_cap", entity_type="action", entity_id=action_id, payload={"reason": cap_chk["reason"]}, extra_secrets=state.secrets_list)
                                conn.execute("COMMIT;")
                                _send_json(self, 429, {"error": f"Outbound cap/cooldown blocked: {cap_chk['reason']}"})
                                return
                        approval_id = str(uuid.uuid4())
                        now_iso = utc_now_iso()
                        conn.execute(
                            "INSERT INTO approvals (approval_id, action_id, action_hash, decision, decided_by, decided_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (approval_id, action_id, live_hash, v["decision"], v["decided_by"], now_iso, row["expires_at"]),
                        )
                        conn.execute(
                            "UPDATE proposed_actions SET status = ?, updated_at = ? WHERE action_id = ?",
                            (v["decision"], now_iso, action_id),
                        )
                        append_audit(
                            conn,
                            actor=v["decided_by"],
                            event_type=f"action_{v['decision']}",
                            entity_type="action",
                            entity_id=action_id,
                            payload={"approval_id": approval_id, "action_hash": live_hash},
                            extra_secrets=state.secrets_list,
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"approval_id": approval_id, "action_id": action_id, "decision": v["decision"], "action_hash": live_hash})
                    finally:
                        conn.close()
                    return

                m_exec = re.fullmatch(r"/v1/console/actions/([0-9a-fA-F\-]{8,64})/execute", path)
                if method == "POST" and m_exec:
                    action_id = m_exec.group(1)
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    v = validate_execute(payload)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        action = conn.execute("SELECT * FROM proposed_actions WHERE action_id = ?", (action_id,)).fetchone()
                        if not action:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Action not found."})
                            return
                        appr = conn.execute(
                            "SELECT * FROM approvals WHERE approval_id = ? AND action_id = ?",
                            (v["approval_id"], action_id),
                        ).fetchone()
                        if not appr:
                            append_audit(conn, actor="console", event_type="exec_denied_missing_approval", entity_type="action", entity_id=action_id, payload={"approval_id": v["approval_id"]}, extra_secrets=state.secrets_list)
                            conn.execute("COMMIT;")
                            _send_json(self, 403, {"error": "Missing or invalid approval."})
                            return
                        if appr["decision"] != "approved":
                            append_audit(conn, actor="console", event_type="exec_denied_rejected", entity_type="action", entity_id=action_id, payload={"approval_id": v["approval_id"]}, extra_secrets=state.secrets_list)
                            conn.execute("COMMIT;")
                            _send_json(self, 403, {"error": "Action was rejected."})
                            return
                        if appr["consumed_at"] is not None:
                            append_audit(conn, actor="console", event_type="exec_denied_replayed", entity_type="action", entity_id=action_id, payload={"approval_id": v["approval_id"]}, extra_secrets=state.secrets_list)
                            conn.execute("COMMIT;")
                            _send_json(self, 409, {"error": "Approval already consumed (one-time use)."})
                            return
                        now_dt = datetime.now(timezone.utc)
                        if now_dt >= _parse_iso(appr["expires_at"]) or now_dt >= _parse_iso(action["expires_at"]):
                            conn.execute("UPDATE proposed_actions SET status = 'expired', updated_at = ? WHERE action_id = ?", (utc_now_iso(), action_id))
                            append_audit(conn, actor="console", event_type="exec_denied_expired", entity_type="action", entity_id=action_id, payload={"approval_id": v["approval_id"]}, extra_secrets=state.secrets_list)
                            conn.execute("COMMIT;")
                            _send_json(self, 409, {"error": "Approval expired."})
                            return
                        live_hash = compute_action_hash(
                            action["action_type"],
                            action["target_destination"],
                            json.loads(action["content_json"]),
                            json.loads(action["attachments_json"]),
                        )
                        if live_hash != appr["action_hash"] or live_hash != action["action_hash"]:
                            append_audit(conn, actor="console", event_type="exec_denied_tampered", entity_type="action", entity_id=action_id, payload={"approval_hash": appr["action_hash"][:16], "live_hash": live_hash[:16]}, extra_secrets=state.secrets_list)
                            conn.execute("COMMIT;")
                            _send_json(self, 409, {"error": "Action tampered since approval."})
                            return
                        assert_transition(action["status"], "executing")
                        # Part 5: Re-check & consume outbound cap inside BEGIN IMMEDIATE
                        if action["action_type"] in ("send_email", "publish_post"):
                            cnt_obj = json.loads(action["content_json"])
                            rcpt = str(cnt_obj.get("to") or "") if action["action_type"] == "send_email" else ""
                            is_reply = False
                            if action["action_type"] == "send_email":
                                tid = str(cnt_obj.get("thread_id") or "").strip()
                                if tid:
                                    tr = conn.execute("SELECT 1 FROM email_threads WHERE thread_id = ?", (tid,)).fetchone()
                                    is_reply = tr is not None
                            cap_chk = check_and_reserve_cap(
                                conn,
                                state.tombstone_key,
                                action_id=action_id,
                                action_type=action["action_type"],
                                recipient=rcpt,
                                channel_key="email" if action["action_type"] == "send_email" else str(cnt_obj.get("channel_key") or "linkedin"),
                                is_thread_reply=is_reply,
                                mode="consume",
                            )
                            if not cap_chk["allowed"]:
                                append_audit(conn, actor="broker", event_type="exec_denied_cap", entity_type="action", entity_id=action_id, payload={"reason": cap_chk["reason"]}, extra_secrets=state.secrets_list)
                                conn.execute("COMMIT;")
                                _send_json(self, 429, {"error": f"Outbound cap/cooldown blocked: {cap_chk['reason']}"})
                                return
                        # Part 5: Re-validate linked draft grounding against current approved facts
                        dr_row = conn.execute("SELECT draft_id, segments_json FROM drafts WHERE action_id = ?", (action_id,)).fetchone()
                        if dr_row:
                            gv = validate_draft_grounding(conn, json.loads(dr_row["segments_json"]))
                            if not gv["valid"]:
                                append_audit(conn, actor="broker", event_type="exec_denied_grounding_stale", entity_type="action", entity_id=action_id, payload={"draft_id": dr_row["draft_id"], "errors": gv["errors"][:5]}, extra_secrets=state.secrets_list)
                                conn.execute("COMMIT;")
                                _send_json(self, 409, {"error": "Draft grounding invalidated by fact change/deletion.", "errors": gv["errors"]})
                                return
                        now_iso = utc_now_iso()
                        exec_id = str(uuid.uuid4())
                        conn.execute("UPDATE approvals SET consumed_at = ? WHERE approval_id = ?", (now_iso, v["approval_id"]))
                        conn.execute("UPDATE proposed_actions SET status = 'executing', updated_at = ? WHERE action_id = ?", (now_iso, action_id))
                        conn.execute(
                            "INSERT INTO action_executions (execution_id, action_id, approval_id, state, started_at) VALUES (?, ?, ?, 'executing', ?)",
                            (exec_id, action_id, v["approval_id"], now_iso),
                        )
                        if action["action_type"] == "send_email":
                            res = state.call_real_executor(
                                exec_id,
                                dict(action),
                                simulate_timeout_after_send=(v["mock_mode"] == "timeout_after_send"),
                            )
                        else:
                            res = state.executor.execute(conn, dict(action), mock_mode=v["mock_mode"])
                        fin_state = res["state"]
                        fin_time = None if fin_state == "executing" else utc_now_iso()
                        conn.execute(
                            "UPDATE action_executions SET state = ?, external_ref = ?, finished_at = ?, last_error = ? WHERE execution_id = ?",
                            (fin_state, res["external_ref"], fin_time, res["error"], exec_id),
                        )
                        conn.execute(
                            "UPDATE proposed_actions SET status = ?, updated_at = ? WHERE action_id = ?",
                            (fin_state, utc_now_iso(), action_id),
                        )
                        if action["action_type"] in ("send_email", "publish_post"):
                            finalize_cap_ledger(conn, action_id, fin_state)
                        if action["action_type"] == "send_email" and fin_state == "uncertain":
                            cnt = json.loads(action["content_json"])
                            from validation import compute_body_sha256
                            bsha = cnt.get("body_sha256") or compute_body_sha256(cnt.get("body", ""))
                            now_ep = int(time.time())
                            conn.execute(
                                "INSERT OR REPLACE INTO sent_message_reconciliation "
                                "(execution_id, action_id, rfc_message_id, recipient_to, subject_sanitized, body_sha256, sent_after_epoch, state, created_at) "
                                "VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)",
                                (exec_id, action_id, cnt.get("rfc_message_id", ""), cnt.get("to", ""), sanitize_header_text(cnt.get("subject", ""), 256), bsha, now_ep - 120, utc_now_iso()),
                            )
                        append_audit(
                            conn,
                            actor="broker",
                            event_type=f"execution_{fin_state}",
                            entity_type="action",
                            entity_id=action_id,
                            payload={"execution_id": exec_id, "external_ref": res["external_ref"], "error": res["error"]},
                            extra_secrets=state.secrets_list,
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"execution_id": exec_id, "action_id": action_id, "state": fin_state, "external_ref": res["external_ref"], "error": res["error"]})
                    finally:
                        conn.close()
                    return

                m_rec = re.fullmatch(r"/v1/console/actions/([0-9a-fA-F\-]{8,64})/reconcile", path)
                if method == "POST" and m_rec:
                    action_id = m_rec.group(1)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        action = conn.execute("SELECT * FROM proposed_actions WHERE action_id = ?", (action_id,)).fetchone()
                        ex = conn.execute(
                            "SELECT * FROM action_executions WHERE action_id = ? ORDER BY started_at DESC LIMIT 1",
                            (action_id,),
                        ).fetchone()
                        if not action or not ex:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Execution not found."})
                            return
                        if ex["state"] not in ("uncertain", "executing"):
                            conn.execute("ROLLBACK;")
                            _send_json(self, 409, {"error": f"Cannot reconcile execution in state {ex['state']}."})
                            return
                        outcome = state.reconciler.reconcile(conn, dict(action), dict(ex))
                        new_state = {
                            "confirmed_sent": "succeeded",
                            "confirmed_absent": "failed_definitive",
                            "still_uncertain": "uncertain",
                        }[outcome]
                        now_iso = utc_now_iso()
                        conn.execute(
                            "UPDATE action_executions SET state = ?, reconciled_at = ?, reconciliation_outcome = ?, finished_at = COALESCE(finished_at, ?) WHERE execution_id = ?",
                            (new_state, now_iso, outcome, now_iso, ex["execution_id"]),
                        )
                        conn.execute(
                            "UPDATE proposed_actions SET status = ?, updated_at = ? WHERE action_id = ?",
                            (new_state, now_iso, action_id),
                        )
                        append_audit(
                            conn,
                            actor="reconciler",
                            event_type=f"reconciled_{outcome}",
                            entity_type="action",
                            entity_id=action_id,
                            payload={"execution_id": ex["execution_id"], "new_state": new_state},
                            extra_secrets=state.secrets_list,
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"action_id": action_id, "execution_id": ex["execution_id"], "outcome": outcome, "state": new_state})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/facts":
                    conn = state.open_db()
                    try:
                        rows = conn.execute(
                            "SELECT fact_id, fact_key, value_json, status, proposer_role, approved_by, source_trust, confidence, uncertainty, version, superseded_by, conflict_group_id, created_at, updated_at, deleted_at "
                            "FROM profile_facts ORDER BY updated_at DESC LIMIT 300"
                        ).fetchall()
                        conflicts = conn.execute(
                            "SELECT c.*, a.value_json AS value_a_json, a.source_trust AS trust_a, a.status AS status_a, "
                            "b.value_json AS value_b_json, b.source_trust AS trust_b, b.status AS status_b "
                            "FROM fact_conflicts c "
                            "JOIN profile_facts a ON a.fact_id = c.fact_id_a "
                            "JOIN profile_facts b ON b.fact_id = c.fact_id_b "
                            "ORDER BY c.detected_at DESC LIMIT 100"
                        ).fetchall()
                        history = conn.execute(
                            "SELECT history_id, fact_id, version, previous_value_json, new_value_json, change_type, changed_by, reason, source_ref, created_at "
                            "FROM fact_history ORDER BY created_at DESC LIMIT 150"
                        ).fetchall()
                        hermes_pending = conn.execute(
                            "SELECT COUNT(*) FROM deletion_cascades WHERE state IN ('db_done', 'hermes_pending')"
                        ).fetchone()[0]
                        _send_json(
                            self,
                            200,
                            {
                                "facts": [dict(r) for r in rows],
                                "conflicts": [dict(c) for c in conflicts],
                                "history": [dict(h) for h in history],
                                "hermes_pending_count": int(hermes_pending),
                            },
                        )
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/facts/propose":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    if not isinstance(payload, dict):
                        raise ValidationError("JSON body must be an object.")
                    approve_now = bool(payload.pop("approve_now", False))
                    if "source_trust" not in payload:
                        payload["source_trust"] = "user_typed"
                    v = validate_fact_proposal(payload)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        fact_id = str(uuid.uuid4())
                        now = utc_now_iso()
                        st = "proposed"
                        conflicts: list[str] = []
                        conn.execute(
                            "INSERT INTO profile_facts (fact_id, fact_key, value_json, status, proposer_role, approved_by, source_trust, confidence, uncertainty, version, created_at, updated_at) "
                            "VALUES (?, ?, ?, ?, 'console-user', NULL, ?, ?, ?, 1, ?, ?)",
                            (fact_id, v["fact_key"], v["value_json"], st, v["source_trust"], v["confidence"], v["uncertainty"], now, now),
                        )
                        append_fact_history(conn, fact_id=fact_id, version=1, previous_value_json=None, new_value_json=v["value_json"], change_type="proposed", changed_by="console-user", reason=v["provenance"], source_ref=v["source_ref"])
                        conflicts = detect_conflicts(conn, fact_id, v["fact_key"], v["value_json"])
                        if approve_now and not conflicts:
                            st = "approved"
                            conn.execute("UPDATE profile_facts SET status = 'approved', approved_by = 'console-user', updated_at = ? WHERE fact_id = ?", (now, fact_id))
                            append_fact_history(conn, fact_id=fact_id, version=1, previous_value_json=v["value_json"], new_value_json=v["value_json"], change_type="approved", changed_by="console-user", reason="user_created_approved", source_ref=v["source_ref"])
                            conn.execute("INSERT INTO knowledge_fts (entity_type, entity_id, title, content_text, source_trust) VALUES ('fact', ?, ?, ?, ?)", (fact_id, v["fact_key"], v["value_json"], v["source_trust"]))
                        elif conflicts:
                            conn.execute("UPDATE profile_facts SET conflict_group_id = ? WHERE fact_id = ?", (conflicts[0], fact_id))
                        append_audit(conn, actor="console-user", event_type="fact_created", entity_type="fact", entity_id=fact_id, payload={"fact_key": v["fact_key"], "status": st, "source_trust": v["source_trust"], "conflicts": conflicts}, extra_secrets=state.secrets_list)
                        conn.execute("COMMIT;")
                    finally:
                        conn.close()
                    if st == "approved":
                        try:
                            er = state.call_worker_embed(f"{v['fact_key']}: {v['value_json']}")
                            c2 = state.open_db()
                            try:
                                c2.execute("BEGIN IMMEDIATE;")
                                upsert_embedding(c2, entity_type="fact", entity_id=fact_id, model_name=er["model_name"], model_digest=er["model_digest"], dimensions=int(er["dimensions"]), vector=er["vector"], source_sha256=hashlib.sha256(v["value_json"].encode("utf-8")).hexdigest())
                                c2.execute("COMMIT;")
                            finally:
                                c2.close()
                        except Exception:
                            pass
                    _send_json(self, 201, {"fact_id": fact_id, "status": st, "conflicts": conflicts})
                    return

                m_fa = re.fullmatch(r"/v1/console/facts/([0-9a-fA-F\-]{8,64})/approve", path)
                if method == "POST" and m_fa:
                    fact_id = m_fa.group(1)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        row = conn.execute("SELECT * FROM profile_facts WHERE fact_id = ? AND deleted_at IS NULL", (fact_id,)).fetchone()
                        if not row:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Fact not found."})
                            return
                        # Conflict protection: existing approved value stays authoritative until resolved!
                        conflicts = detect_conflicts(conn, fact_id, row["fact_key"], row["value_json"])
                        if conflicts:
                            existing_open = conn.execute(
                                "SELECT conflict_id FROM fact_conflicts WHERE fact_key = ? AND status = 'open' AND (fact_id_a = ? OR fact_id_b = ?)",
                                (row["fact_key"], fact_id, fact_id),
                            ).fetchone()
                            cid = existing_open["conflict_id"] if existing_open else conflicts[0]
                            conn.execute("UPDATE profile_facts SET conflict_group_id = ? WHERE fact_id = ?", (cid, fact_id))
                            append_audit(conn, actor="console-user", event_type="fact_approval_blocked_conflict", entity_type="fact", entity_id=fact_id, payload={"fact_key": row["fact_key"], "conflict_id": cid}, extra_secrets=state.secrets_list)
                            conn.execute("COMMIT;")
                            _send_json(self, 409, {"error": "Conflict with existing approved fact; resolve conflict in console first.", "conflict_id": cid, "status": row["status"]})
                            return
                        now = utc_now_iso()
                        conn.execute(
                            "UPDATE profile_facts SET status = 'approved', approved_by = 'console-user', updated_at = ? WHERE fact_id = ?",
                            (now, fact_id),
                        )
                        append_fact_history(conn, fact_id=fact_id, version=int(row["version"]), previous_value_json=row["value_json"], new_value_json=row["value_json"], change_type="approved", changed_by="console-user", reason="console_approve")
                        conn.execute("DELETE FROM knowledge_fts WHERE entity_type = 'fact' AND entity_id = ?", (fact_id,))
                        conn.execute("INSERT INTO knowledge_fts (entity_type, entity_id, title, content_text, source_trust) VALUES ('fact', ?, ?, ?, ?)", (fact_id, row["fact_key"], row["value_json"], row["source_trust"]))
                        append_audit(conn, actor="console-user", event_type="fact_approved", entity_type="fact", entity_id=fact_id, payload={"fact_key": row["fact_key"], "source_trust": row["source_trust"]}, extra_secrets=state.secrets_list)
                        conn.execute("COMMIT;")
                    finally:
                        conn.close()
                    # Best-effort embedding generation outside DB lock
                    try:
                        txt = f"{row['fact_key']}: {row['value_json']}"
                        er = state.call_worker_embed(txt)
                        c2 = state.open_db()
                        try:
                            c2.execute("BEGIN IMMEDIATE;")
                            upsert_embedding(c2, entity_type="fact", entity_id=fact_id, model_name=er["model_name"], model_digest=er["model_digest"], dimensions=int(er["dimensions"]), vector=er["vector"], source_sha256=hashlib.sha256(txt.encode("utf-8")).hexdigest())
                            c2.execute("COMMIT;")
                        finally:
                            c2.close()
                    except Exception:
                        pass
                    _send_json(self, 200, {"fact_id": fact_id, "status": "approved"})
                    return

                m_fe = re.fullmatch(r"/v1/console/facts/([0-9a-fA-F\-]{8,64})/edit", path)
                if method == "POST" and m_fe:
                    fact_id = m_fe.group(1)
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    if not isinstance(payload, dict) or "value" not in payload:
                        raise ValidationError("Edit payload must include 'value'.")
                    new_val_json = canonical_json(payload["value"])
                    if len(new_val_json) > 16384:
                        raise ValidationError("Edited value exceeds 16KB.")
                    reason = sanitize_header_text(payload.get("reason", "console_edit"), 200)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        row = conn.execute("SELECT * FROM profile_facts WHERE fact_id = ? AND deleted_at IS NULL", (fact_id,)).fetchone()
                        if not row:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Fact not found."})
                            return
                        new_ver = int(row["version"]) + 1
                        now = utc_now_iso()
                        conn.execute(
                            "UPDATE profile_facts SET value_json = ?, version = ?, source_trust = 'user_typed', updated_at = ? WHERE fact_id = ?",
                            (new_val_json, new_ver, now, fact_id),
                        )
                        append_fact_history(conn, fact_id=fact_id, version=new_ver, previous_value_json=row["value_json"], new_value_json=new_val_json, change_type="edited", changed_by="console-user", reason=reason)
                        if row["status"] == "approved":
                            conn.execute("DELETE FROM knowledge_fts WHERE entity_type = 'fact' AND entity_id = ?", (fact_id,))
                            conn.execute("INSERT INTO knowledge_fts (entity_type, entity_id, title, content_text, source_trust) VALUES ('fact', ?, ?, ?, 'user_typed')", (fact_id, row["fact_key"], new_val_json))
                        append_audit(conn, actor="console-user", event_type="fact_edited", entity_type="fact", entity_id=fact_id, payload={"fact_key": row["fact_key"], "version": new_ver}, extra_secrets=state.secrets_list)
                        conn.execute("COMMIT;")
                    finally:
                        conn.close()
                    if row["status"] == "approved":
                        try:
                            txt = f"{row['fact_key']}: {new_val_json}"
                            er = state.call_worker_embed(txt)
                            c2 = state.open_db()
                            try:
                                c2.execute("BEGIN IMMEDIATE;")
                                upsert_embedding(c2, entity_type="fact", entity_id=fact_id, model_name=er["model_name"], model_digest=er["model_digest"], dimensions=int(er["dimensions"]), vector=er["vector"], source_sha256=hashlib.sha256(txt.encode("utf-8")).hexdigest())
                                c2.execute("COMMIT;")
                            finally:
                                c2.close()
                        except Exception:
                            pass
                    _send_json(self, 200, {"fact_id": fact_id, "version": new_ver, "status": row["status"]})
                    return

                m_fr = re.fullmatch(r"/v1/console/facts/([0-9a-fA-F\-]{8,64})/reject", path)
                if method == "POST" and m_fr:
                    fact_id = m_fr.group(1)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        row = conn.execute("SELECT * FROM profile_facts WHERE fact_id = ? AND deleted_at IS NULL", (fact_id,)).fetchone()
                        if not row:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Fact not found."})
                            return
                        now = utc_now_iso()
                        conn.execute("UPDATE profile_facts SET status = 'rejected', updated_at = ? WHERE fact_id = ?", (now, fact_id))
                        append_fact_history(conn, fact_id=fact_id, version=int(row["version"]), previous_value_json=row["value_json"], new_value_json=None, change_type="rejected", changed_by="console-user", reason="console_reject")
                        append_audit(conn, actor="console-user", event_type="fact_rejected", entity_type="fact", entity_id=fact_id, payload={"fact_key": row["fact_key"]}, extra_secrets=state.secrets_list)
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"fact_id": fact_id, "status": "rejected"})
                    finally:
                        conn.close()
                    return

                m_fd = re.fullmatch(r"/v1/console/facts/([0-9a-fA-F\-]{8,64})/delete", path)
                if method == "POST" and m_fd:
                    fact_id = m_fd.group(1)
                    tkey = state.require_tombstone_key()
                    reason = "user_delete"
                    try:
                        cl = int(self.headers.get("Content-Length") or "0")
                        if 0 < cl <= 4096:
                            p = json.loads(self.rfile.read(cl).decode("utf-8"))
                            if isinstance(p, dict) and p.get("reason"):
                                reason = sanitize_header_text(p["reason"], 200)
                    except Exception:
                        pass
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        try:
                            res = cascade_delete_fact(conn, fact_id=fact_id, actor="console-user", reason=reason, tombstone_key=tkey, extra_secrets=state.secrets_list)
                        except KeyError:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Fact not found."})
                            return
                        conn.execute("COMMIT;")
                        # Secure erase outside transaction
                        secure_vacuum(conn)
                        _send_json(self, 200, res)
                    finally:
                        conn.close()
                    return

                m_cf = re.fullmatch(r"/v1/console/facts/conflicts/([0-9a-fA-F\-]{8,64})/resolve", path)
                if method == "POST" and m_cf:
                    conflict_id = m_cf.group(1)
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    resolution = str((payload or {}).get("resolution") or "").strip()
                    if resolution not in ("keep_a", "keep_b", "keep_both", "dismiss"):
                        raise ValidationError("resolution must be keep_a, keep_b, keep_both, or dismiss.")
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        cf = conn.execute("SELECT * FROM fact_conflicts WHERE conflict_id = ?", (conflict_id,)).fetchone()
                        if not cf:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Conflict not found."})
                            return
                        now = utc_now_iso()
                        fa = conn.execute("SELECT * FROM profile_facts WHERE fact_id = ?", (cf["fact_id_a"],)).fetchone()
                        fb = conn.execute("SELECT * FROM profile_facts WHERE fact_id = ?", (cf["fact_id_b"],)).fetchone()
                        if resolution == "keep_a":
                            conn.execute("UPDATE profile_facts SET status = 'rejected', updated_at = ? WHERE fact_id = ?", (now, cf["fact_id_b"]))
                            append_fact_history(conn, fact_id=cf["fact_id_b"], version=int(fb["version"]), previous_value_json=fb["value_json"], new_value_json=None, change_type="rejected", changed_by="console-user", reason=f"conflict:{conflict_id}:keep_a")
                            st_val = "resolved_keep_a"
                        elif resolution == "keep_b":
                            conn.execute("UPDATE profile_facts SET status = 'rejected', superseded_by = ?, updated_at = ? WHERE fact_id = ?", (cf["fact_id_b"], now, cf["fact_id_a"]))
                            conn.execute("UPDATE profile_facts SET status = 'approved', approved_by = 'console-user', updated_at = ? WHERE fact_id = ?", (now, cf["fact_id_b"]))
                            conn.execute("DELETE FROM knowledge_fts WHERE entity_type = 'fact' AND entity_id = ?", (cf["fact_id_a"],))
                            conn.execute("DELETE FROM embeddings WHERE entity_type = 'fact' AND entity_id = ?", (cf["fact_id_a"],))
                            conn.execute("DELETE FROM knowledge_fts WHERE entity_type = 'fact' AND entity_id = ?", (cf["fact_id_b"],))
                            conn.execute("INSERT INTO knowledge_fts (entity_type, entity_id, title, content_text, source_trust) VALUES ('fact', ?, ?, ?, ?)", (cf["fact_id_b"], fb["fact_key"], fb["value_json"], fb["source_trust"]))
                            append_fact_history(conn, fact_id=cf["fact_id_a"], version=int(fa["version"]), previous_value_json=fa["value_json"], new_value_json=None, change_type="superseded", changed_by="console-user", reason=f"conflict:{conflict_id}:keep_b")
                            append_fact_history(conn, fact_id=cf["fact_id_b"], version=int(fb["version"]), previous_value_json=fb["value_json"], new_value_json=fb["value_json"], change_type="approved", changed_by="console-user", reason=f"conflict:{conflict_id}:keep_b")
                            st_val = "resolved_keep_b"
                        elif resolution == "keep_both":
                            conn.execute("UPDATE profile_facts SET status = 'approved', approved_by = 'console-user', updated_at = ? WHERE fact_id = ?", (now, cf["fact_id_b"]))
                            conn.execute("DELETE FROM knowledge_fts WHERE entity_type = 'fact' AND entity_id = ?", (cf["fact_id_b"],))
                            conn.execute("INSERT INTO knowledge_fts (entity_type, entity_id, title, content_text, source_trust) VALUES ('fact', ?, ?, ?, ?)", (cf["fact_id_b"], fb["fact_key"], fb["value_json"], fb["source_trust"]))
                            st_val = "resolved_both"
                        else:
                            st_val = "dismissed"
                        conn.execute("UPDATE fact_conflicts SET status = ?, resolved_at = ?, resolved_by = 'console-user' WHERE conflict_id = ?", (st_val, now, conflict_id))
                        append_audit(conn, actor="console-user", event_type="fact_conflict_resolved", entity_type="conflict", entity_id=conflict_id, payload={"resolution": st_val, "fact_key": cf["fact_key"]}, extra_secrets=state.secrets_list)
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"conflict_id": conflict_id, "status": st_val})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/commitments":
                    conn = state.open_db()
                    try:
                        rows = conn.execute("SELECT * FROM commitments ORDER BY updated_at DESC LIMIT 200").fetchall()
                        _send_json(self, 200, {"commitments": [dict(r) for r in rows]})
                    finally:
                        conn.close()
                    return

                m_cd = re.fullmatch(r"/v1/console/commitments/([0-9a-fA-F\-]{8,64})/decide", path)
                if method == "POST" and m_cd:
                    cid = m_cd.group(1)
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    dec = str((payload or {}).get("decision") or "").strip()
                    if dec not in ("confirmed", "rejected", "completed", "cancelled"):
                        raise ValidationError("decision must be confirmed, rejected, completed, or cancelled.")
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        row = conn.execute("SELECT * FROM commitments WHERE commitment_id = ?", (cid,)).fetchone()
                        if not row:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Commitment not found."})
                            return
                        now = utc_now_iso()
                        conn.execute(
                            "UPDATE commitments SET status = ?, confirmed_by = 'console-user', confirmed_at = CASE WHEN ? = 'confirmed' THEN ? ELSE confirmed_at END, updated_at = ? WHERE commitment_id = ?",
                            (dec, dec, now, now, cid),
                        )
                        append_audit(conn, actor="console-user", event_type=f"commitment_{dec}", entity_type="commitment", entity_id=cid, payload={"source_trust": row["source_trust"]}, extra_secrets=state.secrets_list)
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"commitment_id": cid, "status": dec})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/memory":
                    conn = state.open_db()
                    try:
                        items = conn.execute(
                            "SELECT item_id, kind, title_sanitized, body_normalized, body_sha256, source_trust, extraction_status, tags_json, uncertainty, created_at, updated_at "
                            "FROM knowledge_items WHERE deleted_at IS NULL ORDER BY updated_at DESC LIMIT 200"
                        ).fetchall()
                        emb_stats = conn.execute(
                            "SELECT model_name, model_digest, dimensions, COUNT(*) AS cnt FROM embeddings GROUP BY model_name, model_digest, dimensions"
                        ).fetchall()
                        total_embs = conn.execute("SELECT COUNT(*) FROM embeddings").fetchone()[0]
                        cascades = conn.execute("SELECT * FROM deletion_cascades ORDER BY created_at DESC LIMIT 50").fetchall()
                        tomb_cnt = conn.execute("SELECT COUNT(*) FROM memory_deletion_tombstones").fetchone()[0]
                        hermes_pending = conn.execute("SELECT COUNT(*) FROM deletion_cascades WHERE state IN ('db_done', 'hermes_pending')").fetchone()[0]
                        _send_json(
                            self,
                            200,
                            {
                                "knowledge_items": [dict(i) for i in items],
                                "embeddings": {
                                    "total_count": int(total_embs),
                                    "cap": MAX_EMBEDDING_VECTORS,
                                    "active_model": ACTIVE_EMBED_MODEL,
                                    "active_digest": ACTIVE_EMBED_DIGEST,
                                    "active_dims": ACTIVE_EMBED_DIMS,
                                    "breakdown": [dict(e) for e in emb_stats],
                                },
                                "deletion_cascades": [dict(c) for c in cascades],
                                "tombstone_count": int(tomb_cnt),
                                "hermes_pending_count": int(hermes_pending),
                            },
                        )
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/memory/knowledge":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    if not isinstance(payload, dict):
                        raise ValidationError("JSON body must be an object.")
                    defer_embed = bool(payload.get("defer_embed", False))
                    kind = str(payload.get("kind") or "user_note").strip()
                    if kind not in ("user_note", "project_description"):
                        raise ValidationError("kind must be 'user_note' or 'project_description' (no CV/cover letters).")
                    title = sanitize_header_text(payload.get("title", ""), 256)
                    text = str(payload.get("text") or "")
                    if not title or not text.strip():
                        raise ValidationError("title and text are required.")
                    if len(text.encode("utf-8")) > MAX_KNOWLEDGE_BYTES:
                        _send_json(self, 413, {"error": f"Knowledge note exceeds {MAX_KNOWLEDGE_BYTES} bytes."})
                        return
                    conn = state.open_db()
                    try:
                        cnt = conn.execute("SELECT COUNT(*) FROM knowledge_items WHERE deleted_at IS NULL").fetchone()[0]
                        if cnt >= MAX_KNOWLEDGE_ITEMS:
                            _send_json(self, 429, {"error": f"Knowledge item cap ({MAX_KNOWLEDGE_ITEMS}) reached."})
                            return
                    finally:
                        conn.close()
                    item_id = str(uuid.uuid4())
                    w_status, w_res = state.call_worker_knowledge(kind, item_id, title, text)
                    if w_status != 200 or w_res.get("status") != "validated":
                        _send_json(self, w_status if w_status >= 400 else 422, {"error": "Worker rejected knowledge note.", "detail": w_res})
                        return
                    wr = w_res["result"]
                    body_norm = text.replace("\r\n", "\n").replace("\r", "\n").strip()
                    body_sha = hashlib.sha256(body_norm.encode("utf-8")).hexdigest()
                    now = utc_now_iso()
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute(
                            """
                            INSERT INTO knowledge_items
                                (item_id, kind, title_sanitized, body_normalized, body_sha256, source_trust, extraction_status, tags_json, uncertainty, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, 'user_typed', 'validated', ?, ?, ?, ?)
                            """,
                            (item_id, kind, title, body_norm, body_sha, canonical_json(wr.get("tags") or []), wr.get("uncertainty", ""), now, now),
                        )
                        conn.execute(
                            "INSERT INTO knowledge_fts (entity_type, entity_id, title, content_text, source_trust) VALUES ('knowledge', ?, ?, ?, 'user_typed')",
                            (item_id, title, body_norm),
                        )
                        append_audit(conn, actor="console-user", event_type="knowledge_ingested", entity_type="knowledge", entity_id=item_id, payload={"kind": kind, "body_sha256": body_sha, "tags": wr.get("tags") or [], "defer_embed": defer_embed}, extra_secrets=state.secrets_list)
                        conn.execute("COMMIT;")
                    finally:
                        conn.close()
                    emb_meta = None
                    if not defer_embed:
                        try:
                            er = state.call_worker_embed(f"{title}\n{body_norm[:4000]}")
                            c2 = state.open_db()
                            try:
                                c2.execute("BEGIN IMMEDIATE;")
                                upsert_embedding(c2, entity_type="knowledge", entity_id=item_id, model_name=er["model_name"], model_digest=er["model_digest"], dimensions=int(er["dimensions"]), vector=er["vector"], source_sha256=body_sha)
                                c2.execute("COMMIT;")
                                emb_meta = {"model_name": er["model_name"], "model_digest": er["model_digest"], "dimensions": er["dimensions"]}
                            finally:
                                c2.close()
                        except Exception:
                            pass
                    _send_json(self, 201, {"item_id": item_id, "kind": kind, "summary": wr.get("summary", ""), "tags": wr.get("tags") or [], "embedding": emb_meta, "embed_deferred": defer_embed})
                    return

                if method == "POST" and path == "/v1/console/memory/embed-pending":
                    conn = state.open_db()
                    try:
                        k_rows = conn.execute(
                            "SELECT k.item_id, k.title_sanitized, k.body_normalized, k.body_sha256 "
                            "FROM knowledge_items k WHERE k.deleted_at IS NULL AND NOT EXISTS ("
                            "SELECT 1 FROM embeddings e WHERE e.entity_type = 'knowledge' AND e.entity_id = k.item_id AND e.model_digest = ?)",
                            (ACTIVE_EMBED_DIGEST,),
                        ).fetchall()
                        f_rows = conn.execute(
                            "SELECT f.fact_id, f.fact_key, f.value_json "
                            "FROM profile_facts f WHERE f.status = 'approved' AND f.deleted_at IS NULL AND NOT EXISTS ("
                            "SELECT 1 FROM embeddings e WHERE e.entity_type = 'fact' AND e.entity_id = f.fact_id AND e.model_digest = ?)",
                            (ACTIVE_EMBED_DIGEST,),
                        ).fetchall()
                    finally:
                        conn.close()
                    embedded_k = 0
                    embedded_f = 0
                    failed = 0
                    # Batch all embeddings together while qwen3-embedding:0.6b stays loaded in VRAM
                    for kr in k_rows:
                        try:
                            er = state.call_worker_embed(f"{kr['title_sanitized']}\n{kr['body_normalized'][:4000]}")
                            c2 = state.open_db()
                            try:
                                c2.execute("BEGIN IMMEDIATE;")
                                upsert_embedding(c2, entity_type="knowledge", entity_id=kr["item_id"], model_name=er["model_name"], model_digest=er["model_digest"], dimensions=int(er["dimensions"]), vector=er["vector"], source_sha256=kr["body_sha256"])
                                c2.execute("COMMIT;")
                                embedded_k += 1
                            finally:
                                c2.close()
                        except Exception:
                            failed += 1
                    for fr in f_rows:
                        try:
                            txt = f"{fr['fact_key']}: {fr['value_json']}"
                            er = state.call_worker_embed(txt)
                            c2 = state.open_db()
                            try:
                                c2.execute("BEGIN IMMEDIATE;")
                                upsert_embedding(c2, entity_type="fact", entity_id=fr["fact_id"], model_name=er["model_name"], model_digest=er["model_digest"], dimensions=int(er["dimensions"]), vector=er["vector"], source_sha256=hashlib.sha256(txt.encode("utf-8")).hexdigest())
                                c2.execute("COMMIT;")
                                embedded_f += 1
                            finally:
                                c2.close()
                        except Exception:
                            failed += 1
                    _send_json(self, 200, {"embedded_knowledge": embedded_k, "embedded_facts": embedded_f, "failed": failed, "model_digest": ACTIVE_EMBED_DIGEST})
                    return

                if method == "POST" and path == "/v1/console/memory/knowledge/batch":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    items_in = (payload or {}).get("items") if isinstance(payload, dict) else None
                    if not isinstance(items_in, list) or not (1 <= len(items_in) <= 20):
                        raise ValidationError("Batch requires 'items' list of 1..20 notes.")
                    t_start = time.monotonic()
                    staged: list[dict[str, Any]] = []
                    rejected: list[dict[str, Any]] = []
                    # Pass 1: run ALL notes through 4B model first (zero swap between notes!)
                    for idx, it in enumerate(items_in):
                        if not isinstance(it, dict):
                            rejected.append({"index": idx, "error": "item must be object"})
                            continue
                        kind = str(it.get("kind") or "user_note").strip()
                        if kind not in ("user_note", "project_description"):
                            rejected.append({"index": idx, "error": "invalid kind"})
                            continue
                        title = sanitize_header_text(it.get("title", ""), 256)
                        text = str(it.get("text") or "")
                        if not title or not text.strip() or len(text.encode("utf-8")) > MAX_KNOWLEDGE_BYTES:
                            rejected.append({"index": idx, "error": "invalid or oversize text"})
                            continue
                        item_id = str(uuid.uuid4())
                        w_status, w_res = state.call_worker_knowledge(kind, item_id, title, text)
                        if w_status != 200 or w_res.get("status") != "validated":
                            rejected.append({"index": idx, "status": w_status, "error": "worker_rejected"})
                            continue
                        wr = w_res["result"]
                        body_norm = text.replace("\r\n", "\n").replace("\r", "\n").strip()
                        body_sha = hashlib.sha256(body_norm.encode("utf-8")).hexdigest()
                        now = utc_now_iso()
                        conn = state.open_db()
                        try:
                            conn.execute("BEGIN IMMEDIATE;")
                            conn.execute(
                                "INSERT INTO knowledge_items (item_id, kind, title_sanitized, body_normalized, body_sha256, source_trust, extraction_status, tags_json, uncertainty, created_at, updated_at) "
                                "VALUES (?, ?, ?, ?, ?, 'user_typed', 'validated', ?, ?, ?, ?)",
                                (item_id, kind, title, body_norm, body_sha, canonical_json(wr.get("tags") or []), wr.get("uncertainty", ""), now, now),
                            )
                            conn.execute("INSERT INTO knowledge_fts (entity_type, entity_id, title, content_text, source_trust) VALUES ('knowledge', ?, ?, ?, 'user_typed')", (item_id, title, body_norm))
                            append_audit(conn, actor="console-user", event_type="knowledge_ingested", entity_type="knowledge", entity_id=item_id, payload={"kind": kind, "body_sha256": body_sha, "batch": True}, extra_secrets=state.secrets_list)
                            conn.execute("COMMIT;")
                        finally:
                            conn.close()
                        staged.append({"item_id": item_id, "title": title, "body_norm": body_norm, "body_sha": body_sha})
                    t_llm_done = time.monotonic()
                    # Pass 2: embed ALL staged notes in ONE batch (single swap to qwen3-embedding:0.6b!)
                    embedded = 0
                    for s in staged:
                        try:
                            er = state.call_worker_embed(f"{s['title']}\n{s['body_norm'][:4000]}")
                            c2 = state.open_db()
                            try:
                                c2.execute("BEGIN IMMEDIATE;")
                                upsert_embedding(c2, entity_type="knowledge", entity_id=s["item_id"], model_name=er["model_name"], model_digest=er["model_digest"], dimensions=int(er["dimensions"]), vector=er["vector"], source_sha256=s["body_sha"])
                                c2.execute("COMMIT;")
                                embedded += 1
                            finally:
                                c2.close()
                        except Exception:
                            pass
                    t_end = time.monotonic()
                    _send_json(self, 201, {
                        "ingested_count": len(staged),
                        "embedded_count": embedded,
                        "rejected": rejected,
                        "item_ids": [s["item_id"] for s in staged],
                        "timings_sec": {
                            "llm_pass_sec": round(t_llm_done - t_start, 2),
                            "embed_batch_sec": round(t_end - t_llm_done, 2),
                            "total_sec": round(t_end - t_start, 2),
                        },
                    })
                    return

                m_kd = re.fullmatch(r"/v1/console/memory/knowledge/([0-9a-fA-F\-]{8,64})/delete", path)
                if method == "POST" and m_kd:
                    item_id = m_kd.group(1)
                    tkey = state.require_tombstone_key()
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        try:
                            res = cascade_delete_knowledge(conn, item_id=item_id, actor="console-user", tombstone_key=tkey, extra_secrets=state.secrets_list)
                        except KeyError:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Knowledge item not found."})
                            return
                        conn.execute("COMMIT;")
                        secure_vacuum(conn)
                        _send_json(self, 200, res)
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/memory/reindex":
                    active_model = ACTIVE_EMBED_MODEL
                    active_digest = ACTIVE_EMBED_DIGEST
                    try:
                        cl = int(self.headers.get("Content-Length") or "0")
                        if 0 < cl <= 4096:
                            p = json.loads(self.rfile.read(cl).decode("utf-8"))
                            if isinstance(p, dict):
                                if p.get("active_model"):
                                    active_model = str(p["active_model"])
                                if p.get("active_digest"):
                                    active_digest = str(p["active_digest"])
                    except Exception:
                        pass
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = reindex_memory(conn, embed_fn=state.call_worker_embed, active_model=active_model, active_digest=active_digest)
                        append_audit(conn, actor="console-user", event_type="memory_reindexed", entity_type="memory", entity_id="all", payload=res, extra_secrets=state.secrets_list)
                        conn.execute("COMMIT;")
                        _send_json(self, 200, res)
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/memory/search":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    q = str((payload or {}).get("q") or "").strip()
                    limit = min(30, max(1, int((payload or {}).get("limit") or 10)))
                    qvec = None
                    embed_used = False
                    if q:
                        try:
                            er = state.call_worker_embed(q)
                            qvec = er.get("vector")
                            embed_used = isinstance(qvec, list) and len(qvec) > 0
                        except Exception:
                            pass
                    conn = state.open_db()
                    try:
                        hits = hybrid_search(conn, query=q, query_vector=qvec, limit=limit)
                        _send_json(self, 200, {"query": q, "embedding_used": embed_used, "results": hits})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/memory/export":
                    conn = state.open_db()
                    try:
                        facts = [dict(r) for r in conn.execute("SELECT fact_id, fact_key, value_json, status, source_trust, confidence, uncertainty, version, updated_at FROM profile_facts WHERE deleted_at IS NULL ORDER BY fact_key ASC").fetchall()]
                        comms = [dict(r) for r in conn.execute("SELECT * FROM commitments WHERE status != 'deleted' ORDER BY updated_at DESC").fetchall()]
                        items = [dict(r) for r in conn.execute("SELECT item_id, kind, title_sanitized, body_normalized, body_sha256, source_trust, tags_json, uncertainty, created_at, updated_at FROM knowledge_items WHERE deleted_at IS NULL ORDER BY created_at DESC").fetchall()]
                        tombs = [dict(r) for r in conn.execute("SELECT tombstone_id, entity_type, entity_id, value_hmac, deleted_by, deleted_at FROM memory_deletion_tombstones ORDER BY deleted_at DESC").fetchall()]
                        cascades = [dict(r) for r in conn.execute("SELECT * FROM deletion_cascades ORDER BY created_at DESC").fetchall()]
                        embs = [dict(r) for r in conn.execute("SELECT model_name, model_digest, dimensions, COUNT(*) AS count FROM embeddings GROUP BY model_name, model_digest, dimensions").fetchall()]
                        _send_json(
                            self,
                            200,
                            {
                                "exported_at": utc_now_iso(),
                                "schema_note": "CareerOS Memory Export (requires no Hermes runtime)",
                                "facts": facts,
                                "commitments": comms,
                                "knowledge_items": items,
                                "embeddings_summary": embs,
                                "tombstones": tombs,
                                "deletion_cascades": cascades,
                            },
                        )
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/memory/complete-purge":
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        now = utc_now_iso()
                        cur = conn.execute("UPDATE deletion_cascades SET state = 'complete', completed_at = ? WHERE state IN ('db_done', 'hermes_pending')", (now,))
                        append_audit(conn, actor="host-purge", event_type="hermes_purge_completed", entity_type="cascade", entity_id="all", payload={"completed_count": cur.rowcount}, extra_secrets=state.secrets_list)
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"completed_count": cur.rowcount, "state": "complete"})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/audit":
                    conn = state.open_db()
                    try:
                        rows = conn.execute(
                            "SELECT seq, event_id, actor, event_type, entity_type, entity_id, payload_redacted, prev_hash, event_hash, created_at "
                            "FROM audit_events ORDER BY seq DESC LIMIT 200"
                        ).fetchall()
                        _send_json(self, 200, {"events": [dict(r) for r in rows]})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/audit/verify":
                    conn = state.open_db()
                    try:
                        res = verify_chain_and_anchors(conn, state.anchor_dir)
                        _send_json(self, 200 if res.get("valid") else 409, res)
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/audit/anchor":
                    conn = state.open_db()
                    try:
                        res = write_daily_anchor(conn, state.anchor_dir)
                        _send_json(self, 200, res)
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/emails":
                    conn = state.open_db()
                    try:
                        rows = conn.execute("SELECT * FROM email_messages ORDER BY received_ts DESC LIMIT 200").fetchall()
                        _send_json(self, 200, {"emails": [_format_email_row(r) for r in rows]})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/email-eval":
                    qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                    try:
                        lim = int((qs.get("limit") or ["100"])[0])
                    except ValueError:
                        lim = 100
                    conn = state.open_db()
                    try:
                        _send_json(self, 200, compute_eval_metrics(conn, limit=lim))
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/email-eval/label":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    mid = str(payload.get("message_id") or "").strip()
                    cat = str(payload.get("category") or "other").strip().lower()
                    raw_imp = payload.get("important")
                    if isinstance(raw_imp, bool):
                        imp = raw_imp
                    elif str(raw_imp).lower() in ("1", "true", "yes", "important"):
                        imp = True
                    elif str(raw_imp).lower() in ("0", "false", "no", "not_important"):
                        imp = False
                    else:
                        _send_json(self, 422, {"error": "important must be boolean."})
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = save_eval_label(conn, mid, imp, cat)
                        append_audit(
                            conn,
                            actor="console",
                            event_type="email_eval_labeled",
                            entity_type="email_eval",
                            entity_id=mid,
                            payload={"message_id": mid, "important": imp, "category": cat},
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 200, res)
                    except LookupError as exc:
                        conn.execute("ROLLBACK;")
                        _send_json(self, 404, {"error": str(exc)})
                    except ValueError as exc:
                        conn.execute("ROLLBACK;")
                        _send_json(self, 422, {"error": str(exc)})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/email-eval/clear":
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = clear_eval_labels(conn)
                        append_audit(
                            conn,
                            actor="console",
                            event_type="email_eval_cleared",
                            entity_type="email_eval",
                            entity_id="email_eval_labels_v1",
                            payload={"cleared": res["cleared"]},
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 200, res)
                    finally:
                        conn.close()
                    return

                m_ct = re.fullmatch(r"/v1/console/threads/([A-Za-z0-9._\-]{1,128})", path)
                if method == "GET" and m_ct:
                    tid = m_ct.group(1)
                    conn = state.open_db()
                    try:
                        tr = conn.execute("SELECT * FROM email_threads WHERE thread_id = ?", (tid,)).fetchone()
                        if not tr:
                            _send_json(self, 404, {"error": "Thread not found."})
                            return
                        msgs = conn.execute("SELECT * FROM email_messages WHERE thread_id = ? ORDER BY received_ts ASC", (tid,)).fetchall()
                        _send_json(self, 200, {"thread": dict(tr), "messages": [_format_email_row(r, include_body=True) for r in msgs]})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/sync-health":
                    conn = state.open_db()
                    try:
                        st_row = conn.execute("SELECT * FROM email_sync_state WHERE account_key = 'primary'").fetchone()
                        alerts = [dict(a) for a in conn.execute("SELECT * FROM email_alerts ORDER BY created_at DESC LIMIT 50").fetchall()]
                        recs = [dict(rc) for rc in conn.execute("SELECT * FROM sent_message_reconciliation ORDER BY created_at DESC LIMIT 50").fetchall()]
                        _send_json(self, 200, {"sync_state": dict(st_row) if st_row else {}, "alerts": alerts, "reconciliations": recs})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/analyze":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    req = urllib.request.Request(
                        WORKER_URL,
                        data=json.dumps(payload).encode("utf-8"),
                        method="POST",
                        headers={"Content-Type": "application/json"},
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=300) as resp:
                            raw = resp.read().decode("utf-8", errors="replace")
                            _send_json(self, resp.status, json.loads(raw))
                    except urllib.error.HTTPError as e:
                        raw = e.read().decode("utf-8", errors="replace")
                        _send_json(self, e.code, json.loads(raw) if raw.startswith("{") else {"error": raw[:500]})
                    except Exception as exc:
                        _send_json(self, 503, {"error": f"Worker unavailable: {type(exc).__name__}"})
                    return

                # --- Part 5 Console routes (:8002) ---
                if method == "GET" and path == "/v1/console/contacts":
                    conn = state.open_db()
                    try:
                        rows = conn.execute(
                            "SELECT * FROM contacts WHERE status != 'deleted' ORDER BY updated_at DESC LIMIT 500"
                        ).fetchall()
                        items = []
                        for r in rows:
                            d = dict(r)
                            d["channels"] = [dict(c) for c in conn.execute("SELECT channel_id, channel_key, handle_normalized, is_primary FROM contact_channels WHERE contact_id = ?", (d["contact_id"],)).fetchall()]
                            items.append(d)
                        _send_json(self, 200, {"contacts": items})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/contacts":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = upsert_contact_candidate(
                            conn,
                            state.tombstone_key,
                            channel_key=str(payload.get("channel_key") or "email"),
                            handle=str(payload.get("handle") or ""),
                            display_name=str(payload.get("display_name") or ""),
                            source_trust="user_typed",
                            force_confirm=bool(payload.get("confirm", True)),
                            actor="console-user",
                        )
                        if res.get("status") == "created" and payload.get("relationship_label"):
                            conn.execute("UPDATE contacts SET relationship_label = ? WHERE contact_id = ?", (sanitize_header_text(payload["relationship_label"], 64), res["contact_id"]))
                        conn.execute("COMMIT;")
                        _send_json(self, 201 if res.get("status") == "created" else 200, res)
                    finally:
                        conn.close()
                    return

                m_ca = re.fullmatch(r"/v1/console/contacts/([0-9a-fA-F\-]{8,64})/approve", path)
                if method == "POST" and m_ca:
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute("UPDATE contacts SET status = 'confirmed', expires_at = NULL, updated_at = ? WHERE contact_id = ? AND status = 'candidate'", (utc_now_iso(), m_ca.group(1)))
                        append_audit(conn, actor="console-user", event_type="contact_confirmed", entity_type="contact", entity_id=m_ca.group(1), payload={})
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"contact_id": m_ca.group(1), "status": "confirmed"})
                    finally:
                        conn.close()
                    return

                m_cd = re.fullmatch(r"/v1/console/contacts/([0-9a-fA-F\-]{8,64})/delete", path)
                if method == "POST" and m_cd:
                    conn = state.open_db()
                    try:
                        res = cascade_delete_contact(conn, state.tombstone_key, m_cd.group(1), actor="console-user")
                        _send_json(self, 200 if res.get("deleted") else 404, res)
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/contacts/merge":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = merge_contacts(conn, str(payload.get("keep_id") or ""), str(payload.get("merge_id") or ""), actor="console-user")
                        conn.execute("COMMIT;")
                        _send_json(self, 200, res)
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/drafts":
                    conn = state.open_db()
                    try:
                        rows = [dict(r) for r in conn.execute("SELECT * FROM drafts ORDER BY updated_at DESC LIMIT 200").fetchall()]
                        _send_json(self, 200, {"drafts": rows})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/drafts/generate":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    dkind = str(payload.get("kind") or "").strip().lower()
                    if dkind not in ("outreach", "follow_up", "post"):
                        _send_json(self, 422, {"error": "Invalid draft kind (allowed: outreach, follow_up, post; no CV/resume/cover_letter)."})
                        return
                    topic = str(payload.get("topic") or "").strip()[:1000]
                    channel_key = str(payload.get("channel_key") or ("instagram" if dkind == "post" else "email")).strip().lower()
                    subject = sanitize_header_text(payload.get("subject") or "", 256)
                    contact_id = payload.get("contact_id") or None
                    conn = state.open_db()
                    try:
                        # Approved facts ONLY (never proposed/rejected/deleted!)
                        fact_rows = conn.execute(
                            "SELECT fact_id, fact_key, value_json FROM profile_facts WHERE status = 'approved' ORDER BY updated_at DESC LIMIT 40"
                        ).fetchall()
                        facts_ctx = [
                            {"fact_id": str(r["fact_id"]), "fact_key": str(r["fact_key"]), "value": str(r["value_json"])}
                            for r in fact_rows
                        ]
                        if contact_id:
                            int_rows = conn.execute(
                                "SELECT interaction_id, channel_key, occurred_at, summary_short FROM contact_interactions WHERE contact_id = ? ORDER BY occurred_at DESC LIMIT 20",
                                (str(contact_id),),
                            ).fetchall()
                        else:
                            int_rows = conn.execute(
                                "SELECT interaction_id, channel_key, occurred_at, summary_short FROM contact_interactions ORDER BY occurred_at DESC LIMIT 10"
                            ).fetchall()
                        ints_ctx = [dict(r) for r in int_rows]

                        max_attempts = 3  # 1 initial + up to 2 regenerations
                        prior_errors: list[str] = []
                        chosen_segments: list[dict[str, Any]] = []
                        chosen_gv: dict[str, Any] = {"valid": False, "errors": ["no attempts ran"], "snapshot_hash": approved_facts_snapshot_hash(conn)}
                        attempts_used = 0
                        last_worker_err = ""

                        for attempt in range(1, max_attempts + 1):
                            attempts_used = attempt
                            w_payload = {
                                "kind": dkind,
                                "topic": topic,
                                "facts": facts_ctx,
                                "interactions": ints_ctx,
                                "prior_errors": prior_errors,
                            }
                            try:
                                w_req = urllib.request.Request(
                                    WORKER_DRAFT_URL,
                                    data=json.dumps(w_payload).encode("utf-8"),
                                    method="POST",
                                    headers={"Content-Type": "application/json"},
                                )
                                with urllib.request.urlopen(w_req, timeout=180) as w_resp:
                                    w_data = json.loads(w_resp.read().decode("utf-8"))
                                segs = w_data.get("segments") or []
                            except urllib.error.HTTPError as exc:
                                err_body = exc.read().decode("utf-8", errors="replace")[:300]
                                last_worker_err = f"worker_http_{exc.code}: {err_body}"
                                prior_errors = [last_worker_err]
                                continue
                            except Exception as exc:
                                last_worker_err = f"worker_error_{type(exc).__name__}"
                                prior_errors = [last_worker_err]
                                if isinstance(exc, (TimeoutError, urllib.error.URLError)):
                                    break
                                continue

                            gv = validate_draft_grounding(conn, segs)
                            chosen_segments = segs
                            chosen_gv = gv
                            if gv["valid"]:
                                break
                            prior_errors = [str(e) for e in (gv.get("errors") or [])][:10]

                        if not chosen_segments and last_worker_err:
                            _send_json(self, 502, {"error": last_worker_err, "attempts": attempts_used, "validation": chosen_gv})
                            return

                        conn.execute("BEGIN IMMEDIATE;")
                        body_text = "\n".join(str(s.get("text") or "").strip() for s in chosen_segments if isinstance(s, dict))
                        bsha = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
                        did = str(uuid.uuid4())
                        now_iso = utc_now_iso()
                        vstat = "valid" if chosen_gv["valid"] else "invalid"
                        dstat = "validated" if chosen_gv["valid"] else "draft"
                        conn.execute(
                            """
                            INSERT INTO drafts
                            (draft_id, kind, channel_key, contact_id, commitment_id, subject_sanitized, body_text,
                             body_sha256, segments_json, snapshot_hash, validation_status, validation_errors_json,
                             status, planned_date, schedule_not_before, schedule_not_after, media_sha256, created_at, updated_at)
                            VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '', '', ?, ?)
                            """,
                            (did, dkind, channel_key, contact_id, subject, body_text, bsha,
                             canonical_json(chosen_segments), chosen_gv["snapshot_hash"], vstat,
                             canonical_json(chosen_gv.get("errors") or []), dstat, now_iso, now_iso),
                        )
                        append_audit(
                            conn,
                            actor="console-user",
                            event_type="draft_generated",
                            entity_type="draft",
                            entity_id=did,
                            payload={"kind": dkind, "valid": bool(chosen_gv["valid"]), "attempts": attempts_used, "body_sha256": bsha[:16]},
                        )
                        conn.execute("COMMIT;")
                        _send_json(
                            self,
                            201 if chosen_gv["valid"] else 422,
                            {
                                "draft_id": did,
                                "attempts": attempts_used,
                                "validation": chosen_gv,
                                "segments": chosen_segments,
                                "body_text": body_text,
                                "body_sha256": bsha,
                                "status": dstat,
                            },
                        )
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/drafts":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    dkind = str(payload.get("kind") or "")
                    if dkind not in ("outreach", "follow_up", "post"):
                        _send_json(self, 422, {"error": "Invalid draft kind (allowed: outreach, follow_up, post)."})
                        return
                    segments = payload.get("segments") or []
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        gv = validate_draft_grounding(conn, segments)
                        body_text = "\n".join(str(s.get("text") or "").strip() for s in segments if isinstance(s, dict))
                        bsha = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
                        did = str(uuid.uuid4())
                        now_iso = utc_now_iso()
                        vstat = "valid" if gv["valid"] else "invalid"
                        dstat = "validated" if gv["valid"] else "draft"
                        conn.execute(
                            """
                            INSERT INTO drafts
                            (draft_id, kind, channel_key, contact_id, commitment_id, subject_sanitized, body_text,
                             body_sha256, segments_json, snapshot_hash, validation_status, validation_errors_json,
                             status, planned_date, schedule_not_before, schedule_not_after, media_sha256, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (did, dkind, str(payload.get("channel_key") or "email"), payload.get("contact_id"),
                             payload.get("commitment_id"), sanitize_header_text(payload.get("subject") or "", 256),
                             body_text, bsha, canonical_json(segments), gv["snapshot_hash"], vstat, canonical_json(gv["errors"]),
                             dstat, sanitize_header_text(payload.get("planned_date") or "", 32),
                             sanitize_header_text(payload.get("schedule_not_before") or "", 64),
                             sanitize_header_text(payload.get("schedule_not_after") or "", 64),
                             sanitize_header_text(payload.get("media_sha256") or "", 64), now_iso, now_iso),
                        )
                        append_audit(conn, actor="console-user", event_type="draft_created", entity_type="draft", entity_id=did, payload={"kind": dkind, "valid": gv["valid"], "body_sha256": bsha[:16]})
                        conn.execute("COMMIT;")
                        _send_json(self, 201 if gv["valid"] else 422, {"draft_id": did, "validation": gv, "body_sha256": bsha, "status": dstat})
                    finally:
                        conn.close()
                    return

                m_dv = re.fullmatch(r"/v1/console/drafts/([0-9a-fA-F\-]{8,64})/revalidate", path)
                if method == "POST" and m_dv:
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        dr = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (m_dv.group(1),)).fetchone()
                        if not dr:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Draft not found."})
                            return
                        gv = validate_draft_grounding(conn, json.loads(dr["segments_json"]))
                        vstat = "valid" if gv["valid"] else "invalid"
                        conn.execute("UPDATE drafts SET validation_status = ?, validation_errors_json = ?, updated_at = ? WHERE draft_id = ?", (vstat, canonical_json(gv["errors"]), utc_now_iso(), m_dv.group(1)))
                        conn.execute("COMMIT;")
                        _send_json(self, 200 if gv["valid"] else 409, {"draft_id": m_dv.group(1), "validation": gv})
                    finally:
                        conn.close()
                    return

                m_dm = re.fullmatch(r"/v1/console/drafts/([0-9a-fA-F\-]{8,64})/mark-manual", path)
                if method == "POST" and m_dm:
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute("UPDATE drafts SET status = 'posted_manually', updated_at = ? WHERE draft_id = ?", (utc_now_iso(), m_dm.group(1)))
                        append_audit(conn, actor="console-user", event_type="draft_posted_manually", entity_type="draft", entity_id=m_dm.group(1), payload={})
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"draft_id": m_dm.group(1), "status": "posted_manually"})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/linkedin-alerts":
                    conn = state.open_db()
                    try:
                        rows = [dict(r) for r in conn.execute("SELECT * FROM linkedin_alerts ORDER BY created_at DESC LIMIT 200").fetchall()]
                        _send_json(self, 200, {"alerts": rows})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/calendar":
                    conn = state.open_db()
                    try:
                        rows = [dict(r) for r in conn.execute("SELECT * FROM drafts WHERE planned_date != '' OR schedule_not_before != '' ORDER BY planned_date ASC LIMIT 200").fetchall()]
                        _send_json(self, 200, {"items": rows})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/caps":
                    conn = state.open_db()
                    try:
                        day = local_day_str()
                        em_used = conn.execute("SELECT COUNT(*) FROM outbound_cap_ledger WHERE action_type='send_email' AND local_day=? AND state IN ('reserved','executing','succeeded','uncertain')", (day,)).fetchone()[0]
                        po_used = conn.execute("SELECT COUNT(*) FROM outbound_cap_ledger WHERE action_type='publish_post' AND local_day=? AND state IN ('reserved','executing','succeeded','uncertain')", (day,)).fetchone()[0]
                        _send_json(self, 200, {
                            "local_day": day,
                            "send_email": {"used": em_used, "cap": get_setting(conn, "send_email_daily_cap", DEFAULT_SEND_EMAIL_CAP), "ceiling": SEND_EMAIL_HARD_CEILING, "cooldown_days": get_setting(conn, "send_email_cooldown_days", DEFAULT_COOLDOWN_DAYS)},
                            "publish_post": {"used": po_used, "cap": get_setting(conn, "publish_post_daily_cap", DEFAULT_PUBLISH_POST_CAP), "ceiling": PUBLISH_POST_HARD_CEILING},
                            "publish_enabled_linkedin": bool(get_setting(conn, "publish_enabled_linkedin", False)),
                            "publish_enabled_instagram": bool(get_setting(conn, "publish_enabled_instagram", False)),
                        })
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/settings":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    allowed_keys = {
                        "send_email_daily_cap", "send_email_cooldown_days", "publish_post_daily_cap",
                        "publish_enabled_linkedin", "publish_enabled_instagram", "instagram_mode",
                        "jobs_fetcher_enabled", "linkedin_reader_enabled",
                        "quiet_hours_start", "quiet_hours_end", "daily_briefing_time",
                        "chat_retention_days", "chat_model",
                    }
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        for k, val in payload.items():
                            if k not in allowed_keys:
                                conn.execute("ROLLBACK;")
                                _send_json(self, 422, {"error": f"Unknown or locked setting: {k}"})
                                return
                            if k == "instagram_mode" and str(val) not in ("mock", "real"):
                                conn.execute("ROLLBACK;")
                                _send_json(self, 422, {"error": "instagram_mode must be 'mock' or 'real'."})
                                return
                            if k == "chat_retention_days":
                                val = max(1, min(int(val), 90))
                            set_setting(conn, k, val, actor="console-user")
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"status": "updated"})
                    finally:
                        conn.close()
                    return

                # --- Dashboard Home Summary ---
                if method == "GET" and path == "/v1/console/home":
                    conn = state.open_db()
                    try:
                        today = local_today_str()
                        brief = conn.execute("SELECT * FROM daily_briefing WHERE briefing_date = ?", (today,)).fetchone()
                        if not brief:
                            b_obj = generate_daily_briefing(conn, today)
                        else:
                            b_obj = {"briefing_date": brief["briefing_date"], "summary_text": brief["summary_text"], "stats": json.loads(brief["stats_json"] or "{}"), "source_mode": brief["source_mode"], "generated_at": brief["generated_at"]}
                        quiet = is_quiet_hours(conn)
                        reminders = [] if quiet else [dict(r) for r in conn.execute("SELECT * FROM reminders WHERE status = 'due' ORDER BY remind_at ASC LIMIT 10").fetchall()]
                        sync_row = conn.execute("SELECT * FROM email_sync_state WHERE account_key = 'primary'").fetchone()
                        sched_rows = [dict(r) for r in conn.execute("SELECT job_name, last_run_at, last_status FROM scheduler_state ORDER BY job_name").fetchall()]
                        _send_json(self, 200, {
                            "today": today,
                            "briefing": b_obj,
                            "quiet_hours_active": quiet,
                            "active_reminders": reminders,
                            "pending_actions": [dict(r) for r in conn.execute("SELECT action_id, action_type, target_destination, status, expires_at FROM proposed_actions WHERE status = 'pending_approval' ORDER BY created_at DESC LIMIT 10").fetchall()],
                            "due_tasks": [dict(r) for r in conn.execute("SELECT task_id, title, due_at, priority FROM tasks WHERE status = 'open' AND due_at != '' ORDER BY due_at ASC LIMIT 10").fetchall()],
                            "new_jobs": [dict(r) for r in conn.execute("SELECT job_id, title, company, location, source_key, status, posted_at FROM jobs WHERE status IN ('new', 'saved', 'interested') ORDER BY fetched_at DESC LIMIT 10").fetchall()],
                            "follow_ups": [dict(r) for r in conn.execute("SELECT commitment_id, title_sanitized, counterparty, due_date, status FROM commitments WHERE status IN ('confirmed', 'candidate') ORDER BY due_date ASC LIMIT 10").fetchall()],
                            "gmail_sync": dict(sync_row) if sync_row else {},
                            "scheduler": sched_rows,
                        })
                    finally:
                        conn.close()
                    return

                # --- Phase 5E Jobs routes ---
                if method == "GET" and path == "/v1/console/jobs":
                    qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                    status_f = (qs.get("status") or [""])[0].strip()
                    source_f = (qs.get("source") or [""])[0].strip()
                    fit_f = (qs.get("fit") or [""])[0].strip()
                    sort_by = (qs.get("sort") or ["fetched_at"])[0].strip()
                    order_sql = {
                        "fetched_at": "j.fetched_at DESC",
                        "posted_at": "j.posted_at DESC",
                        "title": "j.title ASC",
                        "company": "j.company ASC",
                    }.get(sort_by, "j.fetched_at DESC")
                    conn = state.open_db()
                    try:
                        where = ["1=1"]
                        params: list[Any] = []
                        if status_f and status_f != "all":
                            where.append("j.status = ?"); params.append(status_f)
                        if source_f and source_f != "all":
                            where.append("j.source_key = ?"); params.append(source_f)
                        rows = conn.execute(f"SELECT j.* FROM jobs j WHERE {' AND '.join(where)} ORDER BY {order_sql} LIMIT 200", params).fetchall()
                        items = []
                        for r in rows:
                            d = dict(r)
                            fits = conn.execute("SELECT verdict, COUNT(*) AS cnt FROM job_fit WHERE job_id = ? GROUP BY verdict", (d["job_id"],)).fetchall()
                            fmap = {fr["verdict"]: int(fr["cnt"]) for fr in fits}
                            must_missing = int(conn.execute("SELECT COUNT(*) FROM job_fit jf JOIN job_criteria jc ON jf.criterion_id = jc.criterion_id WHERE jf.job_id = ? AND jc.kind = 'must' AND jf.verdict != 'met'", (d["job_id"],)).fetchone()[0])
                            must_total = int(conn.execute("SELECT COUNT(*) FROM job_criteria WHERE job_id = ? AND kind = 'must'", (d["job_id"],)).fetchone()[0])
                            d["fit_summary"] = {"met": fmap.get("met", 0), "missing": fmap.get("missing", 0), "unknown": fmap.get("unknown", 0), "must_total": must_total, "must_missing": must_missing}
                            if fit_f == "all_must_met" and not (must_total > 0 and must_missing == 0):
                                continue
                            if fit_f == "missing_must" and must_missing == 0:
                                continue
                            if fit_f == "unknown" and fmap.get("unknown", 0) == 0:
                                continue
                            items.append(d)
                        sources = [dict(s) for s in conn.execute("SELECT source_key, display_name, allowed_host, enabled FROM job_sources ORDER BY source_key").fetchall()]
                        _send_json(self, 200, {"jobs": items, "sources": sources})
                    finally:
                        conn.close()
                    return

                m_job = re.fullmatch(r"/v1/console/jobs/([0-9a-fA-F\-]{8,64})", path)
                if method == "GET" and m_job:
                    jid = m_job.group(1)
                    conn = state.open_db()
                    try:
                        jr = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (jid,)).fetchone()
                        if not jr:
                            _send_json(self, 404, {"error": "Job not found."})
                            return
                        crits = [dict(r) for r in conn.execute(
                            """
                            SELECT jc.*, jf.verdict, jf.cited_fact_id, jf.summary_note, pf.fact_key, pf.value_json
                            FROM job_criteria jc
                            LEFT JOIN job_fit jf ON jc.criterion_id = jf.criterion_id
                            LEFT JOIN profile_facts pf ON jf.cited_fact_id = pf.fact_id AND pf.status = 'approved'
                            WHERE jc.job_id = ?
                            ORDER BY jc.kind ASC
                            """,
                            (jid,),
                        ).fetchall()]
                        _send_json(self, 200, {"job": dict(jr), "criteria": crits})
                    finally:
                        conn.close()
                    return

                m_js = re.fullmatch(r"/v1/console/jobs/([0-9a-fA-F\-]{8,64})/status", path)
                if method == "POST" and m_js:
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    new_st = str(payload.get("status") or "").strip().lower()
                    if new_st not in VALID_JOB_STATUSES:
                        _send_json(self, 422, {"error": f"Invalid job status: {new_st}"})
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute("UPDATE jobs SET status = ? WHERE job_id = ?", (new_st, m_js.group(1)))
                        append_audit(conn, actor="console-user", event_type="job_status_updated", entity_type="job", entity_id=m_js.group(1), payload={"status": new_st})
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"job_id": m_js.group(1), "status": new_st})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/jobs/refresh-from-mail":
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        # 1. Classify any unclassified email_messages into mail_signals first.
                        uncls = conn.execute(
                            """
                            SELECT em.message_id, em.sender_addr, em.subject_sanitized, em.snippet_sanitized
                            FROM email_messages em
                            LEFT JOIN mail_signals ms ON ms.gmail_message_ref = em.message_id
                            WHERE ms.signal_id IS NULL
                            ORDER BY em.received_ts DESC
                            LIMIT 200
                            """
                        ).fetchall()
                        classified = 0
                        for em in uncls:
                            sr = ingest_mail_signal(
                                conn,
                                gmail_message_ref=str(em["message_id"]),
                                sender=str(em["sender_addr"] or ""),
                                subject=str(em["subject_sanitized"] or ""),
                                snippet=str(em["snippet_sanitized"] or ""),
                            )
                            if sr.get("status") == "created":
                                classified += 1

                        # 2. Promote any new job_alert mail_signals into jobs via parser + dedupe + fit.
                        sigs = conn.execute("SELECT * FROM mail_signals WHERE category = 'job_alert' AND status = 'new' LIMIT 100").fetchall()
                        created = 0
                        unparsed = 0
                        for sg in sigs:
                            parsed_list = parse_linkedin_job_alerts(
                                str(sg["title_sanitized"] or ""),
                                "",
                                fallback_posted_at=str(sg["deadline_date"] or "")[:10],
                            )
                            if not parsed_list:
                                record_unparsed_job_alert_signal(
                                    conn,
                                    gmail_message_ref=str(sg["gmail_message_ref"]),
                                    subject=str(sg["title_sanitized"] or ""),
                                    reason="refresh_needs_body_backfill",
                                )
                                unparsed += 1
                                continue
                            first_jid = None
                            for idx, jb in enumerate(parsed_list):
                                sref = f"{sg['gmail_message_ref']}#{idx + 1}" if len(parsed_list) > 1 else str(sg["gmail_message_ref"])
                                jr = upsert_job(
                                    conn,
                                    source_key="linkedin_alert",
                                    source_ref=sref,
                                    title=jb["title"],
                                    company=jb["company"] or str(sg["company_sanitized"] or "Unknown"),
                                    location=jb["location"],
                                    posted_at=jb["posted_at"] or str(sg["deadline_date"] or ""),
                                    url=jb["url_inert"],
                                    description=f"Parsed from mail signal {sg['signal_id']} (source untrusted).",
                                )
                                if first_jid is None:
                                    first_jid = jr["job_id"]
                                if jr.get("status") == "created":
                                    evaluate_job_fit(conn, jr["job_id"])
                                    created += 1
                            conn.execute(
                                "UPDATE mail_signals SET status = ?, related_job_id = ? WHERE signal_id = ?",
                                ("actioned" if created > 0 else "seen", first_jid, sg["signal_id"]),
                            )
                        conn.execute("UPDATE scheduler_state SET next_run_at = '' WHERE job_name = 'gmail_sync'")
                        conn.execute("COMMIT;")
                        _send_json(
                            self,
                            202,
                            {
                                "status": "queued",
                                "signals_classified": classified,
                                "jobs_created_from_signals": created,
                                "unparsed_signals": unparsed,
                            },
                        )
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/job-preferences":
                    conn = state.open_db()
                    try:
                        r = conn.execute("SELECT * FROM job_preferences WHERE pref_id = 'default'").fetchone()
                        _send_json(self, 200, dict(r) if r else {"pref_id": "default", "roles_json": "[]", "keywords_json": "[]", "locations_json": "[]", "remote_ok": 1, "must_have_skills_json": "[]", "nice_to_have_skills_json": "[]", "exclusions_json": "[]"})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/job-preferences":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    def _csv_list(v: Any) -> str:
                        if isinstance(v, list):
                            return json.dumps([sanitize_header_text(x, 64) for x in v if str(x).strip()][:80])
                        return json.dumps([sanitize_header_text(x, 64) for x in str(v or "").split(",") if x.strip()][:80])
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute(
                            """
                            INSERT INTO job_preferences (pref_id, roles_json, keywords_json, locations_json, remote_ok, must_have_skills_json, nice_to_have_skills_json, exclusions_json, updated_at)
                            VALUES ('default', ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(pref_id) DO UPDATE SET
                                roles_json=excluded.roles_json, keywords_json=excluded.keywords_json, locations_json=excluded.locations_json,
                                remote_ok=excluded.remote_ok, must_have_skills_json=excluded.must_have_skills_json,
                                nice_to_have_skills_json=excluded.nice_to_have_skills_json, exclusions_json=excluded.exclusions_json,
                                updated_at=excluded.updated_at
                            """,
                            (_csv_list(payload.get("roles")), _csv_list(payload.get("keywords")), _csv_list(payload.get("locations")),
                             1 if payload.get("remote_ok") else 0, _csv_list(payload.get("must_have_skills")),
                             _csv_list(payload.get("nice_to_have_skills")), _csv_list(payload.get("exclusions")), utc_now_iso()),
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"status": "saved"})
                    finally:
                        conn.close()
                    return

                # --- Phase B Productivity (Part 7-lite) routes ---
                if method == "GET" and path == "/v1/console/tasks":
                    conn = state.open_db()
                    try:
                        tasks = [dict(r) for r in conn.execute("SELECT * FROM tasks ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END, due_at ASC, created_at DESC LIMIT 300").fetchall()]
                        props = [dict(r) for r in conn.execute("SELECT * FROM task_proposals WHERE status = 'pending' ORDER BY created_at DESC LIMIT 50").fetchall()]
                        comms = [dict(r) for r in conn.execute("SELECT * FROM commitments WHERE status IN ('candidate', 'confirmed') ORDER BY status ASC, due_date ASC LIMIT 50").fetchall()]
                        rems = [dict(r) for r in conn.execute("SELECT * FROM reminders WHERE status IN ('pending', 'due', 'snoozed') ORDER BY remind_at ASC LIMIT 50").fetchall()]
                        _send_json(self, 200, {"today": local_today_str(), "tasks": tasks, "proposals": props, "commitments": comms, "reminders": rems})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/tasks":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    title = sanitize_header_text(payload.get("title") or "", 200)
                    if not title:
                        _send_json(self, 422, {"error": "title required."})
                        return
                    prio = str(payload.get("priority") or "medium").lower()
                    if prio not in VALID_TASK_PRIORITIES:
                        prio = "medium"
                    due = sanitize_header_text(payload.get("due_at") or "", 32)
                    tid = str(uuid.uuid4())
                    now_iso = utc_now_iso()
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute(
                            "INSERT INTO tasks (task_id, title, notes, due_at, priority, status, source_ref, proposer_role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'open', ?, 'user', ?, ?)",
                            (tid, title, sanitize_header_text(payload.get("notes") or "", 1000), due, prio, sanitize_header_text(payload.get("source_ref") or "", 200), now_iso, now_iso),
                        )
                        if payload.get("remind_at"):
                            conn.execute("INSERT INTO reminders (reminder_id, task_id, title, remind_at, status, created_at) VALUES (?, ?, ?, ?, 'pending', ?)", (str(uuid.uuid4()), tid, title, sanitize_header_text(payload["remind_at"], 32), now_iso))
                        conn.execute("COMMIT;")
                        _send_json(self, 201, {"task_id": tid})
                    finally:
                        conn.close()
                    return

                m_tu = re.fullmatch(r"/v1/console/tasks/([0-9a-fA-F\-]{8,64})/update", path)
                if method == "POST" and m_tu:
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    tid = m_tu.group(1)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        if "status" in payload and str(payload["status"]) in VALID_TASK_STATUSES:
                            st_v = str(payload["status"])
                            comp = utc_now_iso() if st_v == "done" else None
                            conn.execute("UPDATE tasks SET status = ?, completed_at = ?, updated_at = ? WHERE task_id = ?", (st_v, comp, utc_now_iso(), tid))
                        if "title" in payload and str(payload["title"]).strip():
                            conn.execute("UPDATE tasks SET title = ?, updated_at = ? WHERE task_id = ?", (sanitize_header_text(payload["title"], 200), utc_now_iso(), tid))
                        if "notes" in payload:
                            conn.execute("UPDATE tasks SET notes = ?, updated_at = ? WHERE task_id = ?", (sanitize_header_text(payload["notes"], 1000), utc_now_iso(), tid))
                        if "due_at" in payload:
                            conn.execute("UPDATE tasks SET due_at = ?, updated_at = ? WHERE task_id = ?", (sanitize_header_text(payload["due_at"], 32), utc_now_iso(), tid))
                        if "priority" in payload and str(payload["priority"]) in VALID_TASK_PRIORITIES:
                            conn.execute("UPDATE tasks SET priority = ?, updated_at = ? WHERE task_id = ?", (str(payload["priority"]), utc_now_iso(), tid))
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"task_id": tid, "updated": True})
                    finally:
                        conn.close()
                    return

                m_td = re.fullmatch(r"/v1/console/tasks/([0-9a-fA-F\-]{8,64})/delete", path)
                if method == "POST" and m_td:
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute("DELETE FROM tasks WHERE task_id = ?", (m_td.group(1),))
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"deleted": True})
                    finally:
                        conn.close()
                    return

                m_tp = re.fullmatch(r"/v1/console/task-proposals/([0-9a-fA-F\-]{8,64})/decide", path)
                if method == "POST" and m_tp:
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    dec = str(payload.get("decision") or "").lower()
                    if dec not in ("approved", "rejected"):
                        _send_json(self, 422, {"error": "decision must be approved or rejected."})
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        pr = conn.execute("SELECT * FROM task_proposals WHERE proposal_id = ? AND status = 'pending'", (m_tp.group(1),)).fetchone()
                        if not pr:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Proposal not found or already decided."})
                            return
                        now_iso = utc_now_iso()
                        conn.execute("UPDATE task_proposals SET status = ?, decided_at = ? WHERE proposal_id = ?", (dec, now_iso, m_tp.group(1)))
                        created_tid = None
                        if dec == "approved":
                            created_tid = str(uuid.uuid4())
                            conn.execute(
                                "INSERT INTO tasks (task_id, title, notes, due_at, priority, status, source_ref, proposer_role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'open', ?, 'agent', ?, ?)",
                                (created_tid, pr["title"], pr["notes"], pr["due_at"], pr["priority"], pr["source_ref"], now_iso, now_iso),
                            )
                        append_audit(conn, actor="console-user", event_type=f"task_proposal_{dec}", entity_type="task_proposal", entity_id=m_tp.group(1), payload={"task_id": created_tid})
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"proposal_id": m_tp.group(1), "decision": dec, "task_id": created_tid})
                    finally:
                        conn.close()
                    return

                m_rd = re.fullmatch(r"/v1/console/reminders/([0-9a-fA-F\-]{8,64})/dismiss", path)
                if method == "POST" and m_rd:
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute("UPDATE reminders SET status = 'dismissed' WHERE reminder_id = ?", (m_rd.group(1),))
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"dismissed": True})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/console/briefing":
                    conn = state.open_db()
                    try:
                        _send_json(self, 200, generate_daily_briefing(conn))
                    finally:
                        conn.close()
                    return

                # --- Phase 5F Monitor & Ask routes ---
                if method == "GET" and path == "/v1/console/monitor":
                    conn = state.open_db()
                    try:
                        rows = [dict(r) for r in conn.execute("SELECT * FROM mail_signals ORDER BY CASE status WHEN 'new' THEN 0 ELSE 1 END, created_at DESC LIMIT 200").fetchall()]
                        _send_json(self, 200, {"signals": rows})
                    finally:
                        conn.close()
                    return

                m_ms = re.fullmatch(r"/v1/console/monitor/([0-9a-fA-F\-]{8,64})/status", path)
                if method == "POST" and m_ms:
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    nst = str(payload.get("status") or "")
                    if nst not in ("new", "seen", "actioned", "dismissed"):
                        _send_json(self, 422, {"error": "Invalid signal status."})
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute("UPDATE mail_signals SET status = ? WHERE signal_id = ?", (nst, m_ms.group(1)))
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"signal_id": m_ms.group(1), "status": nst})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/ask":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    conn = state.open_db()
                    try:
                        res = answer_grounded_question(conn, str(payload.get("question") or ""), log_question=True)
                        _send_json(self, 200, res)
                    finally:
                        conn.close()
                    return

                # --- Phase C Assistant Chat conversation store ---
                if method == "GET" and path == "/v1/console/chat/conversations":
                    conn = state.open_db()
                    try:
                        rows = [dict(r) for r in conn.execute("SELECT * FROM chat_conversations ORDER BY updated_at DESC LIMIT 100").fetchall()]
                        _send_json(self, 200, {"conversations": rows})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/chat/conversations":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    conn = state.open_db()
                    try:
                        conv = create_chat_conversation(conn, str(payload.get("title") or "New conversation"), str(payload.get("context_mode") or "facts,jobs,tasks"))
                        _send_json(self, 201, conv)
                    finally:
                        conn.close()
                    return

                m_cc = re.fullmatch(r"/v1/console/chat/conversations/([0-9a-fA-F\-]{8,64})", path)
                if method == "GET" and m_cc:
                    conn = state.open_db()
                    try:
                        cv = conn.execute("SELECT * FROM chat_conversations WHERE conv_id = ?", (m_cc.group(1),)).fetchone()
                        if not cv:
                            _send_json(self, 404, {"error": "Conversation not found."})
                            return
                        msgs = [dict(r) for r in conn.execute("SELECT * FROM chat_messages WHERE conv_id = ? ORDER BY created_at ASC", (m_cc.group(1),)).fetchall()]
                        _send_json(self, 200, {"conversation": dict(cv), "messages": msgs})
                    finally:
                        conn.close()
                    return

                m_cdel = re.fullmatch(r"/v1/console/chat/conversations/([0-9a-fA-F\-]{8,64})/delete", path)
                if method == "POST" and m_cdel:
                    conn = state.open_db()
                    try:
                        ok = delete_chat_conversation_secure(conn, m_cdel.group(1))
                        _send_json(self, 200 if ok else 404, {"deleted": ok})
                    finally:
                        conn.close()
                    return

                m_cmsg = re.fullmatch(r"/v1/console/chat/conversations/([0-9a-fA-F\-]{8,64})/messages", path)
                if method == "POST" and m_cmsg:
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    role_m = str(payload.get("role") or "user")
                    if role_m not in ("user", "assistant"):
                        _send_json(self, 422, {"error": "role must be user or assistant."})
                        return
                    mid = str(uuid.uuid4())
                    now_iso = utc_now_iso()
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute(
                            "INSERT INTO chat_messages (msg_id, conv_id, role, content, sources_json, tokens_per_sec, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (mid, m_cmsg.group(1), role_m, str(payload.get("content") or "")[:32768], json.dumps(payload.get("sources") or []), float(payload.get("tokens_per_sec") or 0.0), now_iso),
                        )
                        conn.execute("UPDATE chat_conversations SET updated_at = ? WHERE conv_id = ?", (now_iso, m_cmsg.group(1)))
                        conn.execute("COMMIT;")
                        _send_json(self, 201, {"msg_id": mid})
                    finally:
                        conn.close()
                    return

                # --- Phase D + Layer A Instagram routes (console-only) ---
                if method == "GET" and path == "/v1/console/instagram":
                    conn = state.open_db()
                    try:
                        cn = conn.execute("SELECT * FROM instagram_connections WHERE conn_id = 'primary'").fetchone()
                        mode = str(get_setting(conn, "instagram_mode", "mock"))
                        ks_on = bool(get_setting(conn, "publish_enabled_instagram", False))
                        raw_drafts = [dict(r) for r in conn.execute("SELECT * FROM drafts WHERE channel_key = 'instagram' ORDER BY updated_at DESC LIMIT 100").fetchall()]
                        drafts_out = []
                        published_manual = []
                        for dr in raw_drafts:
                            did = str(dr["draft_id"])
                            meta = ig_get_post_meta(conn, did)
                            a_status = ""
                            if dr.get("action_id"):
                                ar = conn.execute("SELECT status FROM proposed_actions WHERE action_id = ?", (dr["action_id"],)).fetchone()
                                if ar:
                                    a_status = str(ar["status"])
                            dr["approval_status"] = a_status or ("approved" if dr.get("status") in ("approved", "posted_manually", "published") else "pending_approval")
                            dr["meta"] = meta
                            drafts_out.append(dr)
                            if dr.get("status") == "posted_manually":
                                published_manual.append({
                                    "draft_id": did,
                                    "title": dr.get("subject_sanitized") or "Instagram Post",
                                    "posted_date": meta.get("posted_date") or str(dr.get("updated_at") or "")[:10],
                                    "posted_url": meta.get("posted_url") or "",
                                    "planned_date": dr.get("planned_date") or "",
                                })
                        published_manual.sort(key=lambda x: x["posted_date"], reverse=True)
                        recent_execs = [
                            dict(r)
                            for r in conn.execute(
                                """
                                SELECT ae.execution_id, ae.action_id, ae.state, ae.external_ref, ae.last_error, ae.started_at, ae.finished_at
                                FROM action_executions ae
                                JOIN proposed_actions pa ON pa.action_id = ae.action_id
                                WHERE pa.action_type = 'publish_post' AND pa.target_destination = 'instagram:primary'
                                ORDER BY ae.started_at DESC
                                LIMIT 20
                                """
                            ).fetchall()
                        ]
                        _send_json(self, 200, {
                            "connection": dict(cn) if cn else {"mode": "mock", "status": "disconnected"},
                            "mode": mode,
                            "display_mode": "Manual publishing" if mode != "real" else ("API Live (auto-publish ON)" if ks_on else "API Live (auto-publish OFF)"),
                            "kill_switch_on": ks_on,
                            "ig_adapter_configured": bool(state.ig_adapter_token and state.ig_executor_hmac_key),
                            "recent_executions": recent_execs,
                            "drafts": drafts_out,
                            "published_manual": published_manual,
                            "ideas": ig_list_ideas(conn),
                            "hashtag_sets": ig_list_hashtag_sets(conn),
                            "templates": ig_caption_templates(),
                            "model_paths_status": "optional_local_only_unverified",
                        })
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/instagram/check":
                    conn = state.open_db()
                    try:
                        mode = str(get_setting(conn, "instagram_mode", "mock"))
                        now_iso = utc_now_iso()
                        ig_cfg = bool(state.ig_adapter_token and state.ig_executor_hmac_key)
                        if mode != "real":
                            st_txt = "manual_mode_no_api"
                            err_txt = "Manual mode active. Switch Mode to Live mode in Settings to check Meta."
                        elif ig_cfg:
                            st_txt = "check_requested"
                            err_txt = "Queued for the Instagram adapter (updates within ~15s when careeros-instagram is running)."
                        else:
                            st_txt = "adapter_not_configured"
                            err_txt = "Start careeros-instagram after running setup-secrets.ps1 -OnlyMissing and upgrade-production.ps1."
                        conn.execute(
                            "UPDATE instagram_connections SET mode = ?, status = ?, last_checked_at = ?, last_error_redacted = ? WHERE conn_id = 'primary'",
                            (mode, st_txt, now_iso, err_txt),
                        )
                        _send_json(self, 200, {"mode": mode, "status": st_txt, "checked_at": now_iso, "detail": err_txt})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/instagram/ideas":
                    err_status, payload = _read_json_body(self)
                    if err_status: _send_json(self, err_status, payload); return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        item = ig_add_idea(conn, title=str(payload.get("title") or ""), hook=str(payload.get("hook") or ""), category=str(payload.get("category") or "build_note"))
                        conn.execute("COMMIT;")
                        _send_json(self, 201, item)
                    finally:
                        conn.close()
                    return

                m_igi = re.fullmatch(r"/v1/console/instagram/ideas/(idea-[0-9a-f]{10})/delete", path)
                if method == "POST" and m_igi:
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        ok = ig_delete_idea(conn, m_igi.group(1))
                        conn.execute("COMMIT;")
                        _send_json(self, 200 if ok else 404, {"deleted": ok})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/instagram/hashtags":
                    err_status, payload = _read_json_body(self)
                    if err_status: _send_json(self, err_status, payload); return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        entry = ig_upsert_hashtag_set(conn, name=str(payload.get("name") or ""), raw_tags=payload.get("tags") or "")
                        conn.execute("COMMIT;")
                        _send_json(self, 201, entry)
                    finally:
                        conn.close()
                    return

                m_igh = re.fullmatch(r"/v1/console/instagram/hashtags/(hset-[0-9a-f]{10})/delete", path)
                if method == "POST" and m_igh:
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        ok = ig_delete_hashtag_set(conn, m_igh.group(1))
                        conn.execute("COMMIT;")
                        _send_json(self, 200 if ok else 404, {"deleted": ok})
                    finally:
                        conn.close()
                    return

                m_igpk = re.fullmatch(r"/v1/console/instagram/drafts/([0-9a-fA-F\-]{8,64})/pack", path)
                if method == "GET" and m_igpk:
                    did = m_igpk.group(1)
                    conn = state.open_db()
                    try:
                        dr = conn.execute("SELECT * FROM drafts WHERE draft_id = ? AND channel_key = 'instagram'", (did,)).fetchone()
                        if not dr:
                            _send_json(self, 404, {"error": "Instagram draft not found."})
                            return
                        a_status = ""
                        if dr["action_id"]:
                            ar = conn.execute("SELECT status FROM proposed_actions WHERE action_id = ?", (dr["action_id"],)).fetchone()
                            if ar:
                                a_status = str(ar["status"])
                        pack = ig_build_post_pack(dict(dr), ig_get_post_meta(conn, did), approval_status=a_status)
                        pack["text"] = ig_render_post_pack_text(pack)
                        _send_json(self, 200, pack)
                    finally:
                        conn.close()
                    return

                m_igmp = re.fullmatch(r"/v1/console/instagram/drafts/([0-9a-fA-F\-]{8,64})/mark-posted", path)
                if method == "POST" and m_igmp:
                    err_status, payload = _read_json_body(self)
                    if err_status: _send_json(self, err_status, payload); return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = ig_record_manual_post(
                            conn,
                            draft_id=m_igmp.group(1),
                            posted_date=str(payload.get("posted_date") or ""),
                            posted_url=str(payload.get("posted_url") or ""),
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 200, res)
                    finally:
                        conn.close()
                    return

                m_igst = re.fullmatch(r"/v1/console/instagram/media-stage/([0-9a-f]{64})", path)
                if method == "POST" and m_igst:
                    sha_exp = m_igst.group(1)
                    try:
                        cl = int(self.headers.get("Content-Length", "0"))
                    except ValueError:
                        _send_json(self, 400, {"error": "Invalid Content-Length."})
                        return
                    if cl <= 0 or cl > 8 * 1024 * 1024:
                        _send_json(self, 413, {"error": "Staged JPEG must be between 1 byte and 8 MiB."})
                        return
                    raw_jpg = self.rfile.read(cl)
                    if hashlib.sha256(raw_jpg).hexdigest() != sha_exp:
                        _send_json(self, 422, {"error": "SHA-256 mismatch for staged JPEG."})
                        return
                    if len(raw_jpg) < 4 or raw_jpg[:2] != b"\xff\xd8":
                        _send_json(self, 415, {"error": "Only valid JPEG files may be staged for GitHub Pages auto-publish."})
                        return
                    os.makedirs(IG_STAGING_DIR, exist_ok=True)
                    dest = os.path.join(IG_STAGING_DIR, f"{sha_exp}.jpg")
                    with open(dest, "wb") as f:
                        f.write(raw_jpg)
                    _send_json(self, 201, {"ok": True, "sha256": sha_exp, "size_bytes": len(raw_jpg)})
                    return

                if method == "POST" and path == "/v1/console/instagram/drafts":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    caption = str(payload.get("caption") or "").strip()
                    if not caption:
                        _send_json(self, 422, {"error": "caption required."})
                        return
                    media_url = sanitize_header_text(payload.get("media_url") or "", 512)
                    if media_url and not media_url.lower().startswith("https://"):
                        _send_json(self, 422, {"error": "media_url must be a public https:// URL or empty for manual posting."})
                        return
                    # Deterministic Layer A media/caption/hashtag checklist
                    media_sha = str(payload.get("media_sha256") or "").strip().lower()
                    chk = ig_validate_post(
                        caption=caption,
                        hashtags=payload.get("hashtags") or "",
                        media_filename=str(payload.get("media_filename") or ""),
                        media_mime=str(payload.get("media_mime") or ""),
                        media_sha256=media_sha,
                        media_width=int(payload.get("media_width") or 0),
                        media_height=int(payload.get("media_height") or 0),
                        media_size_bytes=int(payload.get("media_size_bytes") or 0),
                        alt_text=str(payload.get("alt_text") or ""),
                    )
                    if not chk["ok"]:
                        _send_json(self, 422, {"error": "Instagram checklist validation failed.", "checklist": chk})
                        return
                    # Grounding check ONLY for factual claims about the user (ideas/hashtags are not claims)
                    factual_segments = payload.get("factual_segments") or []
                    did = str(uuid.uuid4())
                    bsha = hashlib.sha256(caption.encode("utf-8")).hexdigest()
                    now_iso = utc_now_iso()
                    nb = sanitize_header_text(payload.get("schedule_not_before") or "", 64)
                    na = sanitize_header_text(payload.get("schedule_not_after") or "", 64)
                    pdate = sanitize_header_text(payload.get("planned_date") or "", 32)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        snap_hash = ""
                        if factual_segments:
                            gv = validate_draft_grounding(conn, factual_segments)
                            if not gv["valid"]:
                                conn.execute("ROLLBACK;")
                                _send_json(self, 422, {"error": "Factual claim in caption failed grounding validation (approved facts only).", "validation": gv})
                                return
                            snap_hash = gv["snapshot_hash"]
                        conn.execute(
                            """
                            INSERT INTO drafts
                            (draft_id, kind, channel_key, subject_sanitized, body_text, body_sha256, segments_json,
                             snapshot_hash, validation_status, status, planned_date, schedule_not_before, schedule_not_after, media_sha256, created_at, updated_at)
                            VALUES (?, 'post', 'instagram', ?, ?, ?, ?, ?, 'valid', 'in_review', ?, ?, ?, ?, ?, ?)
                            """,
                            (did, sanitize_header_text(payload.get("title") or "Instagram Post", 120), caption, bsha,
                             canonical_json(factual_segments), snap_hash, pdate, nb, na, media_sha, now_iso, now_iso),
                        )
                        meta_obj = {
                            "media_filename": sanitize_header_text(payload.get("media_filename") or "", 160),
                            "media_mime": str(payload.get("media_mime") or "").strip().lower(),
                            "media_sha256": media_sha,
                            "media_width": int(payload.get("media_width") or 0),
                            "media_height": int(payload.get("media_height") or 0),
                            "media_size_bytes": int(payload.get("media_size_bytes") or 0),
                            "alt_text": sanitize_header_text(payload.get("alt_text") or "", 500),
                            "hashtags": chk["hashtags"],
                            "checklist": chk,
                        }
                        ig_save_post_meta(conn, did, meta_obj)
                        # Create a hash-bound approval proposal binding caption + media_url + media_sha256 + account + schedule
                        mode = str(get_setting(conn, "instagram_mode", "mock"))
                        aid = str(uuid.uuid4())
                        cnt_obj = {"caption": caption, "media_url": media_url, "media_sha256": media_sha, "account": "primary", "channel_key": "instagram", "mode": mode, "schedule": {"not_before": nb, "not_after": na}}
                        ah = compute_action_hash("publish_post", "instagram:primary", cnt_obj, [])
                        exp_iso = (datetime.now(timezone.utc) + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                        conn.execute(
                            "INSERT INTO proposed_actions (action_id, idempotency_key, action_type, target_destination, content_json, attachments_json, action_hash, proposer_role, provenance, status, created_at, expires_at, updated_at) VALUES (?, ?, 'publish_post', 'instagram:primary', ?, '[]', ?, 'console-user', ?, 'pending_approval', ?, ?, ?)",
                            (aid, f"ig-{did}", canonical_json(cnt_obj), ah, f"instagram_draft:{did}", now_iso, exp_iso, now_iso),
                        )
                        conn.execute("UPDATE drafts SET action_id = ? WHERE draft_id = ?", (aid, did))
                        append_audit(conn, actor="console-user", event_type="instagram_draft_created", entity_type="draft", entity_id=did, payload={"action_id": aid, "action_hash": ah[:16], "has_public_media_url": bool(media_url), "grounded_claims": len(factual_segments)})
                        conn.execute("COMMIT;")
                        _send_json(self, 201, {"draft_id": did, "action_id": aid, "action_hash": ah, "manual_only": (not bool(media_url)), "checklist": chk})
                    finally:
                        conn.close()
                    return

                # --- Extended Settings read ---
                if method == "GET" and path == "/v1/console/settings":
                    conn = state.open_db()
                    try:
                        _send_json(self, 200, {
                            "quiet_hours_start": get_setting(conn, "quiet_hours_start", "22:00"),
                            "quiet_hours_end": get_setting(conn, "quiet_hours_end", "07:00"),
                            "daily_briefing_time": get_setting(conn, "daily_briefing_time", "08:30"),
                            "chat_retention_days": get_setting(conn, "chat_retention_days", 7),
                            "chat_model": get_setting(conn, "chat_model", "qwen3.5:4b"),
                            "instagram_mode": get_setting(conn, "instagram_mode", "mock"),
                            "publish_enabled_instagram": bool(get_setting(conn, "publish_enabled_instagram", False)),
                            "publish_enabled_linkedin": bool(get_setting(conn, "publish_enabled_linkedin", False)),
                            "jobs_fetcher_enabled": bool(get_setting(conn, "jobs_fetcher_enabled", False)),
                            "linkedin_reader_enabled": bool(get_setting(conn, "linkedin_reader_enabled", False)),
                            "send_email_daily_cap": get_setting(conn, "send_email_daily_cap", DEFAULT_SEND_EMAIL_CAP),
                            "send_email_cooldown_days": get_setting(conn, "send_email_cooldown_days", DEFAULT_COOLDOWN_DAYS),
                            "send_email_hard_ceiling": SEND_EMAIL_HARD_CEILING,
                            "publish_post_daily_cap": get_setting(conn, "publish_post_daily_cap", DEFAULT_PUBLISH_POST_CAP),
                            "publish_post_hard_ceiling": PUBLISH_POST_HARD_CEILING,
                        })
                    finally:
                        conn.close()
                    return

                # --- Part 8 Opportunities, Scoring, Checklists, Materials, Outcomes (console-only) ---
                if method == "GET" and path == "/v1/console/opportunities":
                    conn = state.open_db()
                    try:
                        rows = [dict(r) for r in conn.execute(
                            """
                            SELECT j.*, os.total_score, os.blocked_by_missing_must, os.uncertainty
                            FROM jobs j LEFT JOIN opportunity_scores os ON j.job_id = os.job_id
                            WHERE j.status != 'expired'
                            ORDER BY COALESCE(os.total_score, 0) DESC, j.deadline_at ASC LIMIT 200
                            """
                        ).fetchall()]
                        _send_json(self, 200, {"opportunities": rows, "summary": outcome_feedback_summary(conn)})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/opportunities":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = create_opportunity(
                            conn,
                            opportunity_type=str(payload.get("opportunity_type") or "job"),
                            title=str(payload.get("title") or ""),
                            company=str(payload.get("company") or ""),
                            location=str(payload.get("location") or ""),
                            deadline_at=str(payload.get("deadline_at") or ""),
                            institution_or_lab=str(payload.get("institution_or_lab") or ""),
                            funding_or_stipend=str(payload.get("funding_or_stipend") or ""),
                            eligibility_note=str(payload.get("eligibility_note") or ""),
                            url=str(payload.get("url") or ""),
                            description=str(payload.get("description") or ""),
                            criteria=payload.get("criteria") or [],
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 201 if res["status"] == "created" else 200, res)
                    finally:
                        conn.close()
                    return

                m_op = re.fullmatch(r"/v1/console/opportunities/([0-9a-fA-F\-]{8,64})", path)
                if method == "GET" and m_op:
                    jid = m_op.group(1)
                    conn = state.open_db()
                    try:
                        jr = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (jid,)).fetchone()
                        if not jr:
                            _send_json(self, 404, {"error": "Opportunity not found."})
                            return
                        sc = score_opportunity(conn, jid)
                        hist = [dict(r) for r in conn.execute("SELECT * FROM opportunity_status_history WHERE job_id = ? ORDER BY changed_at DESC", (jid,)).fetchall()]
                        chk = build_readiness_checklist(conn, jid)
                        mats = [dict(r) for r in conn.execute("SELECT * FROM submitted_materials WHERE job_id = ? ORDER BY submitted_at DESC", (jid,)).fetchall()]
                        outs = [dict(r) for r in conn.execute("SELECT * FROM application_outcomes WHERE job_id = ? ORDER BY recorded_at DESC", (jid,)).fetchall()]
                        _send_json(self, 200, {"opportunity": dict(jr), "score": sc, "history": hist, "checklist": chk, "materials": mats, "outcomes": outs})
                    finally:
                        conn.close()
                    return

                m_os = re.fullmatch(r"/v1/console/opportunities/([0-9a-fA-F\-]{8,64})/(status|material|outcome|checklist)", path)
                if method == "POST" and m_os:
                    jid, act = m_os.group(1), m_os.group(2)
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        if act == "status":
                            res = transition_opportunity_status(conn, jid, str(payload.get("status") or ""), note=str(payload.get("note") or ""))
                        elif act == "checklist":
                            res = update_checklist_item_status(conn, jid, str(payload.get("item_id") or ""), str(payload.get("status") or ""))
                        elif act == "material":
                            res = record_submitted_material(conn, job_id=jid, material_kind=str(payload.get("material_kind") or "other"), label=str(payload.get("label") or ""), file_ref_or_url=str(payload.get("file_ref_or_url") or ""), sha256_hash=str(payload.get("sha256_hash") or ""), notes=str(payload.get("notes") or ""))
                        else:
                            res = record_outcome(conn, jid, str(payload.get("outcome") or "in_progress"), str(payload.get("feedback_note") or ""))
                        conn.execute("COMMIT;")
                        _send_json(self, 200, res)
                    finally:
                        conn.close()
                    return

                # --- Part 7 remainder: Prioritization, Workflows, Evaluation (console-only) ---
                if method == "GET" and path == "/v1/console/automation":
                    conn = state.open_db()
                    try:
                        wfs = [dict(r) for r in conn.execute("SELECT * FROM workflow_templates ORDER BY name ASC").fetchall()]
                        runs = [dict(r) for r in conn.execute("SELECT * FROM workflow_runs ORDER BY started_at DESC LIMIT 50").fetchall()]
                        _send_json(self, 200, {
                            "priorities": suggest_priorities(conn),
                            "workflows": wfs,
                            "allowed_kinds": sorted(ALLOWED_WORKFLOW_KINDS),
                            "runs": runs,
                            "evaluation": productivity_evaluation(conn),
                        })
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/automation/create":
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = create_workflow_template(
                            conn,
                            name=str(payload.get("name") or ""),
                            action_kind=str(payload.get("action_kind") or ""),
                            description=str(payload.get("description") or ""),
                            enabled=False,
                            created_by="console-user",
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 201, res)
                    finally:
                        conn.close()
                    return

                m_wft = re.fullmatch(r"/v1/console/automation/([A-Za-z0-9\-_]{3,64})/toggle", path)
                if method == "POST" and m_wft:
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = set_workflow_enabled(conn, m_wft.group(1), bool(payload.get("enabled")))
                        conn.execute("COMMIT;")
                        _send_json(self, 200, res)
                    finally:
                        conn.close()
                    return

                m_wf = re.fullmatch(r"/v1/console/automation/([A-Za-z0-9\-_]{3,64})/run", path)
                if method == "POST" and m_wf:
                    err_status, payload = _read_json_body(self)
                    if err_status:
                        _send_json(self, err_status, payload)
                        return
                    op_conf = str(payload.get("operator_confirmation") or "").strip()
                    if op_conf != "CONFIRM":
                        _send_json(self, 422, {"error": "Typed operator confirmation 'CONFIRM' is required to run this workflow."})
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = run_scoped_workflow(conn, m_wf.group(1), f"operator_confirmation:{op_conf}", actor="console-user")
                        conn.execute("COMMIT;")
                        _send_json(self, 200 if res["state"] == "succeeded" else 500, res)
                    finally:
                        conn.close()
                    return

                # --- Part 6 Technical Growth (console-only) ---
                if method == "GET" and path == "/v1/console/growth":
                    conn = state.open_db()
                    try:
                        _send_json(self, 200, growth_dashboard_summary(conn))
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/growth/goal":
                    err_status, payload = _read_json_body(self)
                    if err_status: _send_json(self, err_status, payload); return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = create_learning_goal(conn, title=str(payload.get("title") or ""), skill_area=str(payload.get("skill_area") or ""), target_level=int(payload.get("target_level") or 3), current_level=int(payload.get("current_level") or 1), target_date=str(payload.get("target_date") or ""), notes=str(payload.get("notes") or ""))
                        conn.execute("COMMIT;")
                        _send_json(self, 201, res)
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/growth/curriculum":
                    err_status, payload = _read_json_body(self)
                    if err_status: _send_json(self, err_status, payload); return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = add_curriculum_item(
                            conn,
                            title=str(payload.get("title") or ""),
                            goal_id=payload.get("goal_id") or None,
                            resource_kind=str(payload.get("resource_kind") or "doc"),
                            url=str(payload.get("url") or ""),
                            est_hours=float(payload.get("est_hours") or 0.0),
                            notes=str(payload.get("notes") or ""),
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 201, res)
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/growth/project":
                    err_status, payload = _read_json_body(self)
                    if err_status: _send_json(self, err_status, payload); return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = create_project(conn, title=str(payload.get("title") or ""), description=str(payload.get("description") or ""), repo_url=str(payload.get("repo_url") or ""), planned_milestone=str(payload.get("planned_milestone") or ""), due_date=str(payload.get("due_date") or ""))
                        conn.execute("COMMIT;")
                        _send_json(self, 201, res)
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/growth/practice":
                    err_status, payload = _read_json_body(self)
                    if err_status: _send_json(self, err_status, payload); return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = log_practice(conn, topic=str(payload.get("topic") or ""), minutes=int(payload.get("minutes") or 0), goal_id=payload.get("goal_id") or None, project_id=payload.get("project_id") or None, outcome_note=str(payload.get("outcome_note") or ""))
                        conn.execute("COMMIT;")
                        _send_json(self, 201, res)
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/growth/link-skill":
                    err_status, payload = _read_json_body(self)
                    if err_status: _send_json(self, err_status, payload); return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = link_project_skill(conn, project_id=str(payload.get("project_id") or ""), skill_name=str(payload.get("skill_name") or ""), fact_id=payload.get("fact_id") or None, evidence_note=str(payload.get("evidence_note") or ""))
                        conn.execute("COMMIT;")
                        _send_json(self, 201, res)
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/growth/target-role":
                    err_status, payload = _read_json_body(self)
                    if err_status: _send_json(self, err_status, payload); return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = upsert_target_role(
                            conn,
                            title=str(payload.get("title") or ""),
                            required_skills=payload.get("required_skills") or "",
                            notes=str(payload.get("notes") or ""),
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 201, res)
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/console/growth/review":
                    err_status, payload = _read_json_body(self)
                    if err_status: _send_json(self, err_status, payload); return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = record_growth_review(
                            conn,
                            summary_note=str(payload.get("summary_note") or ""),
                            focus_next=str(payload.get("focus_next") or ""),
                            review_date=str(payload.get("review_date") or ""),
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 201, res)
                    finally:
                        conn.close()
                    return

                _send_json(self, 404, {"error": "Not found."})
            except ValidationError as exc:
                _send_json(self, 422, {"error": str(exc)})
            except sqlite3.Error:
                _send_json(self, 503, {"error": "Database unavailable (fail closed)."})

        def _handle_connector(self, method: str, path: str, role: str) -> None:
            if role != "connector":
                _safe_audit_denial(state, role, "role_denied", path, "connector_listener_requires_connector_role")
                _send_json(self, 403, {"error": "Forbidden for non-connector role."})
                return
            try:
                if method == "GET" and path == "/v1/connector/sync-state":
                    conn = state.open_db()
                    try:
                        r = conn.execute("SELECT * FROM email_sync_state WHERE account_key = 'primary'").fetchone()
                        _send_json(self, 200, dict(r) if r else {"account_key": "primary", "last_history_id": ""})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/connector/sync-state":
                    err, payload = _read_json_body(self)
                    if err:
                        _send_json(self, err, payload)
                        return
                    allowed = {"last_history_id", "backfill_floor_ts", "last_success_at", "consecutive_failures", "last_error_redacted", "quota_backoff_until", "mailbox_email"}
                    extra = set(payload.keys()) - allowed
                    if extra:
                        _send_json(self, 422, {"error": f"Unknown fields: {sorted(extra)}"})
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute("INSERT OR IGNORE INTO email_sync_state (account_key) VALUES ('primary')")
                        if "mailbox_email" in payload:
                            req_mb = sanitize_header_text(str(payload["mailbox_email"] or ""), 256).strip().lower()
                            cur_row = conn.execute("SELECT mailbox_email FROM email_sync_state WHERE account_key = 'primary'").fetchone()
                            cur_mb = str(cur_row["mailbox_email"] or "").strip().lower() if cur_row else ""
                            if cur_mb and req_mb and req_mb != cur_mb:
                                conn.execute("ROLLBACK;")
                                _send_json(self, 409, {"error": "mailbox_email mismatch; explicit operator cursor reset required."})
                                return
                            if (not cur_mb) and req_mb:
                                conn.execute("UPDATE email_sync_state SET mailbox_email = ? WHERE account_key = 'primary'", (req_mb,))
                        for k in ("last_history_id", "backfill_floor_ts", "last_success_at", "last_error_redacted", "quota_backoff_until"):
                            if k in payload:
                                conn.execute(f"UPDATE email_sync_state SET {k} = ? WHERE account_key = 'primary'", (sanitize_header_text(payload[k], 256),))
                        if "consecutive_failures" in payload:
                            conn.execute("UPDATE email_sync_state SET consecutive_failures = ? WHERE account_key = 'primary'", (max(0, int(payload["consecutive_failures"])),))
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"status": "updated"})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/connector/emails/missing-body":
                    qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                    want_all = (qs.get("all") or [""])[0] == "1"
                    conn = state.open_db()
                    try:
                        if want_all:
                            rows = conn.execute(
                                "SELECT message_id FROM email_messages ORDER BY received_ts DESC LIMIT 200"
                            ).fetchall()
                        else:
                            rows = conn.execute(
                                "SELECT message_id FROM email_messages WHERE body_text = '' ORDER BY received_ts DESC LIMIT 200"
                            ).fetchall()
                        _send_json(self, 200, {"message_ids": [str(r["message_id"]) for r in rows]})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/connector/emails/body-update":
                    err, payload = _read_json_body(self)
                    if err:
                        _send_json(self, err, payload)
                        return
                    mid = sanitize_header_text(str(payload.get("message_id") or ""), 128)
                    if not mid:
                        _send_json(self, 400, {"error": "message_id required"})
                        return
                    btxt = str(payload.get("body_text") or "").replace("\x00", "")[:32768]
                    raw_atts = payload.get("attachment_meta") if isinstance(payload.get("attachment_meta"), list) else []
                    clean_atts = []
                    for a in raw_atts[:15]:
                        if isinstance(a, dict):
                            clean_atts.append({
                                "name": sanitize_header_text(str(a.get("name") or "attachment"), 256),
                                "mime_type": sanitize_header_text(str(a.get("mime_type") or "application/octet-stream"), 128),
                                "size_bytes": max(0, int(a.get("size_bytes") or 0)),
                                "sha256": sanitize_header_text(str(a.get("sha256") or ""), 64).lower(),
                            })
                    has_att = 1 if (payload.get("has_attachments") or clean_atts) else 0
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        cur_u = conn.execute(
                            "UPDATE email_messages SET body_text = ?, attachment_meta_json = ?, has_attachments = ? WHERE message_id = ?",
                            (btxt, canonical_json(clean_atts), has_att, mid),
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"message_id": mid, "updated": cur_u.rowcount > 0, "body_len": len(btxt), "attachments": len(clean_atts)})
                    except Exception:
                        try:
                            conn.execute("ROLLBACK;")
                        except Exception:
                            pass
                        raise
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/connector/emails/ingest":
                    err, payload = _read_json_body(self)
                    if err:
                        _send_json(self, err, payload)
                        return
                    v = validate_email_ingest(payload)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        existing = conn.execute("SELECT message_id FROM email_messages WHERE message_id = ?", (v["message_id"],)).fetchone()
                        if existing:
                            conn.execute("COMMIT;")
                            _send_json(self, 200, {"message_id": v["message_id"], "deduplicated": True})
                            return
                        now_iso = utc_now_iso()
                        conn.execute(
                            """
                            INSERT INTO email_threads (thread_id, subject_sanitized, latest_message_ts, message_count, summary_short, classification, is_important, uncertainty, updated_at)
                            VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)
                            ON CONFLICT(thread_id) DO UPDATE SET
                                latest_message_ts = MAX(latest_message_ts, excluded.latest_message_ts),
                                message_count = message_count + 1,
                                summary_short = CASE WHEN excluded.summary_short != '' THEN excluded.summary_short ELSE summary_short END,
                                is_important = MAX(is_important, excluded.is_important),
                                updated_at = excluded.updated_at
                            """,
                            (v["thread_id"], v["subject_sanitized"], v["received_ts"], v["summary_short"], v["classification"], int(v["is_important"]), v["uncertainty"], now_iso),
                        )
                        conn.execute(
                            """
                            INSERT INTO email_messages
                                (message_id, thread_id, rfc_message_id, sender_addr, sender_display, recipient_addrs,
                                 received_ts, labels_json, subject_sanitized, snippet_sanitized, attachment_meta_json,
                                 has_attachments, body_sha256, body_text, trust_level, classification, priority_score, is_important,
                                 summary_short, action_required, extraction_status, uncertainty, ingested_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'untrusted', ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                v["message_id"], v["thread_id"], v["rfc_message_id"], v["sender_addr"], v["sender_display"],
                                v["recipient_addrs"], v["received_ts"], canonical_json(v["labels"]), v["subject_sanitized"],
                                v["snippet_sanitized"], canonical_json(v["attachment_meta"]), int(v["has_attachments"]),
                                v["body_sha256"], v["body_text"], v["classification"], v["priority_score"], int(v["is_important"]),
                                v["summary_short"], int(v["action_required"]), v["extraction_status"], v["uncertainty"], now_iso,
                            ),
                        )
                        ent_texts: list[str] = []
                        for ek, ev in v["entities"].items():
                            conn.execute(
                                "INSERT INTO email_entities (entity_id, message_id, entity_type, value_text, confidence, uncertainty, extraction_status) VALUES (?, ?, ?, ?, ?, ?, ?)",
                                (str(uuid.uuid4()), v["message_id"], ek, ev, v["priority_score"], v["uncertainty"], v["extraction_status"]),
                            )
                            ent_texts.append(f"{ek}:{ev}")
                        conn.execute(
                            "INSERT INTO email_fts (message_id, subject_sanitized, sender_addr, summary_short, entities_text) VALUES (?, ?, ?, ?, ?)",
                            (v["message_id"], v["subject_sanitized"], v["sender_addr"], v["summary_short"], " ".join(ent_texts)),
                        )
                        # Every sync automatically classifies incoming email metadata into mail_signals.
                        sig_res = ingest_mail_signal(
                            conn,
                            gmail_message_ref=v["message_id"],
                            sender=v["sender_addr"],
                            subject=v["subject_sanitized"],
                            snippet=v["snippet_sanitized"],
                        )
                        conn.execute("COMMIT;")
                        _send_json(
                            self,
                            201,
                            {
                                "message_id": v["message_id"],
                                "deduplicated": False,
                                "signal_category": sig_res.get("category", ""),
                            },
                        )
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/connector/alerts":
                    err, payload = _read_json_body(self)
                    if err:
                        _send_json(self, err, payload)
                        return
                    v = validate_alert(payload)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        aid = str(uuid.uuid4())
                        conn.execute(
                            "INSERT INTO email_alerts (alert_id, alert_type, severity, detail_redacted, created_at) VALUES (?, ?, ?, ?, ?)",
                            (aid, v["alert_type"], v["severity"], v["detail_redacted"], utc_now_iso()),
                        )
                        append_audit(conn, actor="gmail-connector", event_type=f"alert_{v['alert_type']}", entity_type="alert", entity_id=aid, payload=v, extra_secrets=state.secrets_list)
                        conn.execute("COMMIT;")
                        _send_json(self, 201, {"alert_id": aid})
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/connector/reconcile/pending":
                    conn = state.open_db()
                    try:
                        rows = conn.execute(
                            "SELECT execution_id, action_id, recipient_to, subject_sanitized, body_sha256, sent_after_epoch, reconcile_attempts "
                            "FROM sent_message_reconciliation WHERE state IN ('pending', 'still_uncertain') ORDER BY created_at ASC LIMIT 20"
                        ).fetchall()
                        _send_json(self, 200, {"tasks": [dict(r) for r in rows]})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/connector/reconcile/result":
                    err, payload = _read_json_body(self)
                    if err:
                        _send_json(self, err, payload)
                        return
                    v = validate_reconcile_result(payload)
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        rec_row = conn.execute("SELECT * FROM sent_message_reconciliation WHERE execution_id = ? AND action_id = ?", (v["execution_id"], v["action_id"])).fetchone()
                        if not rec_row:
                            conn.execute("ROLLBACK;")
                            _send_json(self, 404, {"error": "Reconciliation task not found."})
                            return
                        new_exec_state = {
                            "confirmed_sent": "succeeded",
                            "confirmed_absent": "failed_definitive",
                            "still_uncertain": "uncertain",
                        }[v["outcome"]]
                        now_iso = utc_now_iso()
                        conn.execute(
                            "UPDATE sent_message_reconciliation SET state = ?, match_mode = ?, gmail_message_id = ?, reconcile_attempts = reconcile_attempts + 1, last_checked_at = ? WHERE execution_id = ?",
                            (v["outcome"], v["match_mode"], v["gmail_message_id"], now_iso, v["execution_id"]),
                        )
                        conn.execute(
                            "UPDATE action_executions SET state = ?, external_ref = COALESCE(NULLIF(?, ''), external_ref), reconciled_at = ?, reconciliation_outcome = ?, finished_at = COALESCE(finished_at, ?) WHERE execution_id = ?",
                            (new_exec_state, v["gmail_message_id"], now_iso, v["outcome"], now_iso, v["execution_id"]),
                        )
                        conn.execute(
                            "UPDATE proposed_actions SET status = ?, updated_at = ? WHERE action_id = ?",
                            (new_exec_state, now_iso, v["action_id"]),
                        )
                        append_audit(
                            conn,
                            actor="gmail-connector-reconcile",
                            event_type=f"reconciled_{v['outcome']}",
                            entity_type="action",
                            entity_id=v["action_id"],
                            payload={"execution_id": v["execution_id"], "match_mode": v["match_mode"], "gmail_message_id": v["gmail_message_id"]},
                            extra_secrets=state.secrets_list,
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"execution_id": v["execution_id"], "outcome": v["outcome"], "state": new_exec_state})
                    finally:
                        conn.close()
                    return

                # --- Part 5 Connector routes (:8003) ---
                if method == "POST" and path == "/v1/connector/contact-candidates":
                    err, payload = _read_json_body(self)
                    if err:
                        _send_json(self, err, payload)
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = upsert_contact_candidate(
                            conn,
                            state.tombstone_key,
                            channel_key=str(payload.get("channel_key") or "email"),
                            handle=str(payload.get("handle") or ""),
                            display_name=str(payload.get("display_name") or ""),
                            direction=str(payload.get("direction") or "in"),
                            thread_id=str(payload.get("thread_id") or ""),
                            has_two_way=bool(payload.get("has_two_way", False)),
                            list_unsubscribe=bool(payload.get("list_unsubscribe", False)),
                            source_trust="email_derived",
                            source_ref=str(payload.get("source_ref") or ""),
                            force_confirm=False,
                            actor="gmail-connector",
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 200, res)
                    finally:
                        conn.close()
                    return

                if method == "GET" and path == "/v1/connector/job-alerts/candidates":
                    q_days = 30
                    qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                    if "days" in qs:
                        try:
                            q_days = max(1, min(90, int(qs["days"][0])))
                        except Exception:
                            q_days = 30
                    cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=q_days)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                    conn = state.open_db()
                    try:
                        rows = conn.execute(
                            """
                            SELECT message_id, sender_addr, subject_sanitized, received_ts
                            FROM email_messages
                            WHERE received_ts >= ?
                            ORDER BY received_ts DESC
                            LIMIT 200
                            """,
                            (cutoff_iso,),
                        ).fetchall()
                        cands = [
                            dict(r)
                            for r in rows
                            if is_job_alert_sender_addr(str(r["sender_addr"] or ""))
                        ]
                        _send_json(self, 200, {"days": q_days, "messages": cands})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/connector/linkedin-alerts":
                    err, payload = _read_json_body(self)
                    if err:
                        _send_json(self, err, payload)
                        return
                    mid = sanitize_header_text(payload.get("message_id") or "", 128)
                    if not mid:
                        _send_json(self, 422, {"error": "message_id required"})
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = process_job_alert_message(
                            conn,
                            message_id=mid,
                            subject=str(payload.get("subject") or ""),
                            text=str(payload.get("text") or ""),
                            received_ts=str(payload.get("received_ts") or ""),
                            sender_addr=str(payload.get("sender_addr") or ""),
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 200 if res["deduplicated"] else 201, res)
                    finally:
                        conn.close()
                    return

                _send_json(self, 404, {"error": "Not found."})
            except ValidationError as exc:
                _send_json(self, 422, {"error": str(exc)})
            except sqlite3.Error:
                _send_json(self, 503, {"error": "Database unavailable (fail closed)."})

        def _handle_ig_adapter(self, method: str, path: str, role: str) -> None:
            if role != "ig_adapter":
                _safe_audit_denial(state, role, "role_denied", path, "ig_adapter_listener_requires_ig_adapter_role")
                _send_json(self, 403, {"error": "Forbidden for non-ig_adapter role."})
                return
            try:
                if method == "GET" and path == "/v1/ig-adapter/orders/pending":
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = claim_pending_instagram_order(
                            conn,
                            hmac_key=state.ig_executor_hmac_key,
                            tombstone_key=state.tombstone_key,
                            extra_secrets=state.secrets_list,
                        )
                        cn_row = conn.execute("SELECT status, mode FROM instagram_connections WHERE conn_id = 'primary'").fetchone()
                        res["check_requested"] = bool(cn_row and str(cn_row["status"]) == "check_requested")
                        res["connection_mode"] = str(cn_row["mode"] if cn_row else get_setting(conn, "instagram_mode", "mock"))
                        conn.execute("COMMIT;")
                        _send_json(self, 200, res)
                    finally:
                        conn.close()
                    return

                m_ver = re.fullmatch(r"/v1/ig-adapter/orders/([0-9a-fA-F\-]{8,64})/verify", path)
                if method == "GET" and m_ver:
                    qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                    action_id = (qs.get("action_id") or [""])[0].strip()
                    approval_id = (qs.get("approval_id") or [""])[0].strip()
                    if not action_id or not approval_id:
                        _send_json(self, 422, {"ok": False, "error": "action_id and approval_id required."})
                        return
                    conn = state.open_db()
                    try:
                        res = verify_instagram_order_approval(
                            conn,
                            execution_id=m_ver.group(1),
                            action_id=action_id,
                            approval_id=approval_id,
                        )
                        _send_json(self, 200 if res.get("ok") else int(res.get("code") or 403), res)
                    finally:
                        conn.close()
                    return

                m_med = re.fullmatch(r"/v1/ig-adapter/orders/([0-9a-fA-F\-]{8,64})/media", path)
                if method == "GET" and m_med:
                    exec_id = m_med.group(1)
                    conn = state.open_db()
                    try:
                        ex_r = conn.execute(
                            "SELECT ae.state, pa.content_json FROM action_executions ae "
                            "JOIN proposed_actions pa ON pa.action_id = ae.action_id "
                            "WHERE ae.execution_id = ? AND pa.action_type = 'publish_post'",
                            (exec_id,),
                        ).fetchone()
                        if not ex_r or str(ex_r["state"]) != "executing":
                            _send_json(self, 404, {"error": "Executing order not found."})
                            return
                        cnt = json.loads(ex_r["content_json"] or "{}")
                        sha = str(cnt.get("media_sha256") or "").strip().lower()
                        if not re.fullmatch(r"[0-9a-f]{64}", sha):
                            _send_json(self, 404, {"error": "No staged media hash."})
                            return
                        src_p = os.path.join(IG_STAGING_DIR, f"{sha}.jpg")
                        if not os.path.isfile(src_p):
                            _send_json(self, 404, {"error": "Staged JPEG not found."})
                            return
                        raw_jpg = open(src_p, "rb").read()
                        if hashlib.sha256(raw_jpg).hexdigest() != sha:
                            _send_json(self, 409, {"error": "Staged JPEG SHA-256 mismatch."})
                            return
                        self.send_response(200)
                        self.send_header("Content-Type", "image/jpeg")
                        self.send_header("Content-Length", str(len(raw_jpg)))
                        self.send_header("Cache-Control", "no-store")
                        self.send_header("X-Content-Type-Options", "nosniff")
                        self.end_headers()
                        self.wfile.write(raw_jpg)
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/ig-adapter/orders/result":
                    err, payload = _read_json_body(self)
                    if err:
                        _send_json(self, err, payload)
                        return
                    exec_id = sanitize_header_text(payload.get("execution_id") or "", 64)
                    action_id = sanitize_header_text(payload.get("action_id") or "", 64)
                    approval_id = sanitize_header_text(payload.get("approval_id") or "", 64)
                    outcome = str(payload.get("outcome") or "").strip().lower()
                    if not exec_id or not action_id or not approval_id:
                        _send_json(self, 422, {"error": "execution_id, action_id, and approval_id required."})
                        return
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        res = record_instagram_order_result(
                            conn,
                            execution_id=exec_id,
                            action_id=action_id,
                            approval_id=approval_id,
                            outcome=outcome,
                            container_id=str(payload.get("container_id") or ""),
                            external_ref=str(payload.get("external_ref") or ""),
                            error_redacted=str(payload.get("error_redacted") or ""),
                            quota_remaining=int(payload["quota_remaining"]) if payload.get("quota_remaining") is not None else None,
                            token_expiry=payload.get("token_expiry") if isinstance(payload.get("token_expiry"), dict) else None,
                            extra_secrets=state.secrets_list,
                        )
                        conn.execute("COMMIT;")
                        if outcome in ("published", "failed_definitive"):
                            try:
                                c_row = conn.execute("SELECT content_json FROM proposed_actions WHERE action_id = ?", (action_id,)).fetchone()
                                if c_row:
                                    c_obj = json.loads(c_row["content_json"] or "{}")
                                    delete_staged_ig_jpeg(str(c_obj.get("media_sha256") or ""))
                            except Exception:
                                pass
                        _send_json(self, 200 if res.get("ok") else int(res.get("code") or 404), res)
                    except ValueError as exc:
                        conn.execute("ROLLBACK;")
                        _send_json(self, 422, {"error": str(exc)})
                    finally:
                        conn.close()
                    return

                if method == "POST" and path == "/v1/ig-adapter/status":
                    err, payload = _read_json_body(self)
                    if err:
                        _send_json(self, err, payload)
                        return
                    st_txt = sanitize_header_text(payload.get("status") or "unknown", 64)
                    err_txt = sanitize_header_text(payload.get("error_redacted") or "", 300)
                    mode_txt = str(payload.get("mode") or "mock")
                    if mode_txt not in ("mock", "real"):
                        mode_txt = "mock"
                    conn = state.open_db()
                    try:
                        conn.execute("BEGIN IMMEDIATE;")
                        conn.execute(
                            "UPDATE instagram_connections SET mode = ?, status = ?, last_checked_at = ?, last_error_redacted = ? WHERE conn_id = 'primary'",
                            (mode_txt, st_txt, utc_now_iso(), err_txt),
                        )
                        conn.execute("COMMIT;")
                        _send_json(self, 200, {"ok": True, "status": st_txt})
                    finally:
                        conn.close()
                    return

                _send_json(self, 404, {"error": "Not found."})
            except ValidationError as exc:
                _send_json(self, 422, {"error": str(exc)})
            except sqlite3.Error:
                _send_json(self, 503, {"error": "Database unavailable (fail closed)."})

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

    return BrokerHandler


def main() -> int:
    db_path = os.environ.get("CAREEROS_DB_PATH", DEFAULT_DB_PATH)
    agent_secret_file = os.environ.get("CAREEROS_AGENT_TOKEN_FILE", "/run/secrets/hermes_broker_token")
    console_secret_file = os.environ.get("CAREEROS_CONSOLE_TOKEN_FILE", "/run/secrets/console_broker_token")
    connector_secret_file = os.environ.get("CAREEROS_CONNECTOR_TOKEN_FILE", "")
    chat_secret_file = os.environ.get("CAREEROS_CHAT_TOKEN_FILE", "")
    ig_adapter_secret_file = os.environ.get("CAREEROS_IG_ADAPTER_TOKEN_FILE", "")
    ig_hmac_key_file = os.environ.get("CAREEROS_IG_EXECUTOR_HMAC_KEY_FILE", "")
    hmac_key_file = os.environ.get("CAREEROS_EXECUTOR_HMAC_KEY_FILE", "")
    tombstone_key_file = os.environ.get("CAREEROS_TOMBSTONE_KEY_FILE", "")
    anchor_dir = os.environ.get("CAREEROS_AUDIT_ANCHOR_DIR", ANCHOR_DIR)

    agent_token = _read_secret(agent_secret_file)
    console_token = _read_secret(console_secret_file)
    connector_token = _read_secret(connector_secret_file) if connector_secret_file and os.path.exists(connector_secret_file) else ""
    chat_token = _read_secret(chat_secret_file) if chat_secret_file and os.path.exists(chat_secret_file) else ""
    ig_adapter_token = _read_secret(ig_adapter_secret_file) if ig_adapter_secret_file and os.path.exists(ig_adapter_secret_file) else ""
    ig_hmac_key = _read_secret(ig_hmac_key_file) if ig_hmac_key_file and os.path.exists(ig_hmac_key_file) else ""
    hmac_key = _read_secret(hmac_key_file) if hmac_key_file and os.path.exists(hmac_key_file) else ""
    tombstone_key = _read_secret(tombstone_key_file) if tombstone_key_file and os.path.exists(tombstone_key_file) else ""
    if hmac.compare_digest(agent_token, console_token):
        raise RuntimeError("Agent and console broker tokens must be distinct.")
    if connector_token and (hmac.compare_digest(connector_token, agent_token) or hmac.compare_digest(connector_token, console_token)):
        raise RuntimeError("Connector broker token must be distinct from agent and console tokens.")
    if chat_token and (hmac.compare_digest(chat_token, agent_token) or hmac.compare_digest(chat_token, console_token)):
        raise RuntimeError("Chat broker token must be distinct from agent and console tokens.")
    if ig_adapter_token and any(hmac.compare_digest(ig_adapter_token, x) for x in (agent_token, console_token, connector_token, chat_token) if x):
        raise RuntimeError("Instagram adapter broker token must be distinct from all other broker tokens.")

    mig = migrate(db_path)
    print(f"[broker] migrated db={db_path} version={mig['current_version']} pragmas={mig['pragmas']}", flush=True)

    state = BrokerState(
        db_path,
        agent_token,
        console_token,
        anchor_dir,
        connector_token=connector_token,
        executor_hmac_key=hmac_key,
        executor_url=EXECUTOR_URL if hmac_key else "",
        tombstone_key=tombstone_key,
        chat_token=chat_token,
        ig_adapter_token=ig_adapter_token,
        ig_executor_hmac_key=ig_hmac_key,
    )
    state.recover_stale_executing()
    c_rec = state.open_db()
    try:
        recover_stale_workflow_runs(c_rec)
    finally:
        c_rec.close()
    start_scheduler_thread(state.open_db, interval_sec=60)
    print("[broker] scheduler thread started (missed-run recovery enabled)", flush=True)

    agent_ip = _resolve_bind_ip("CAREEROS_AGENT_BIND_IP", "broker-agent")
    console_ip = _resolve_bind_ip("CAREEROS_CONSOLE_BIND_IP", "broker-console")

    agent_srv = http.server.ThreadingHTTPServer((agent_ip, AGENT_PORT), make_handler(state, "agent"))
    console_srv = http.server.ThreadingHTTPServer((console_ip, CONSOLE_PORT), make_handler(state, "console"))

    print(f"[broker] agent listener bound to {agent_ip}:{AGENT_PORT}", flush=True)
    print(f"[broker] console listener bound to {console_ip}:{CONSOLE_PORT}", flush=True)

    threads = [
        threading.Thread(target=agent_srv.serve_forever, daemon=True),
        threading.Thread(target=console_srv.serve_forever, daemon=True),
    ]
    servers = [agent_srv, console_srv]
    if connector_token:
        conn_ip = _resolve_bind_ip("CAREEROS_CONNECTOR_BIND_IP", "broker-gmail")
        conn_srv = http.server.ThreadingHTTPServer((conn_ip, CONNECTOR_PORT), make_handler(state, "connector"))
        print(f"[broker] connector listener bound to {conn_ip}:{CONNECTOR_PORT}", flush=True)
        threads.append(threading.Thread(target=conn_srv.serve_forever, daemon=True))
        servers.append(conn_srv)
    if ig_adapter_token and ig_hmac_key:
        ig_ip = _resolve_bind_ip("CAREEROS_IG_ADAPTER_BIND_IP", "broker-ig")
        ig_srv = http.server.ThreadingHTTPServer((ig_ip, IG_ADAPTER_PORT), make_handler(state, "ig_adapter"))
        print(f"[broker] ig_adapter listener bound to {ig_ip}:{IG_ADAPTER_PORT}", flush=True)
        threads.append(threading.Thread(target=ig_srv.serve_forever, daemon=True))
        servers.append(ig_srv)

    for t in threads:
        t.start()
    try:
        while all(t.is_alive() for t in threads):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        for s in servers:
            s.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
