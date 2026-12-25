"""Broker CLI: migrate, online backup, restore, integrity check, audit verify, anchor."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import uuid

from audit import append_audit, verify_chain_and_anchors, write_daily_anchor
from memory import secure_vacuum
from schema import DEFAULT_DB_PATH, connect_db, get_pragmas, migrate, utc_now_iso


def _table_counts(conn: sqlite3.Connection) -> dict[str, int]:
    tables = [
        "schema_migrations",
        "provenance_records",
        "profile_facts",
        "proposed_actions",
        "approvals",
        "action_executions",
        "audit_events",
        "mock_external_outbox",
        "email_sync_state",
        "email_threads",
        "email_messages",
        "email_entities",
        "email_alerts",
        "email_fts",
        "sent_message_reconciliation",
        "fact_history",
        "fact_conflicts",
        "knowledge_items",
        "knowledge_fts",
        "embeddings",
        "commitments",
        "memory_deletion_tombstones",
        "deletion_cascades",
    ]
    out: dict[str, int] = {}
    for t in tables:
        exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
        if exists:
            out[t] = int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
    return out


def cmd_migrate(args: argparse.Namespace) -> int:
    res = migrate(args.db)
    print(json.dumps(res))
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    src = connect_db(args.db)
    dst = sqlite3.connect(args.out)
    try:
        src.backup(dst)
        check = dst.execute("PRAGMA integrity_check;").fetchone()[0]
        src_counts = _table_counts(src)
        dst_counts = _table_counts(dst)
        print(json.dumps({"out": args.out, "integrity": check, "src_counts": src_counts, "dst_counts": dst_counts}))
        return 0 if check == "ok" and src_counts == dst_counts else 1
    finally:
        dst.close()
        src.close()


def cmd_restore(args: argparse.Namespace) -> int:
    os.makedirs(os.path.dirname(os.path.abspath(args.dst)), exist_ok=True)
    src = sqlite3.connect(f"file:{args.src}?mode=ro&immutable=1", uri=True)
    dst = connect_db(args.dst)
    try:
        src.backup(dst)
        check = dst.execute("PRAGMA integrity_check;").fetchone()[0]
        counts = _table_counts(dst)
        print(json.dumps({"dst": args.dst, "integrity": check, "counts": counts}))
        return 0 if check == "ok" else 1
    finally:
        dst.close()
        src.close()


def cmd_integrity(args: argparse.Namespace) -> int:
    try:
        conn = connect_db(args.db)
        pragmas = get_pragmas(conn)
    except sqlite3.OperationalError:
        conn = sqlite3.connect(f"file:{args.db}?mode=ro&immutable=1", uri=True)
        conn.row_factory = sqlite3.Row
        pragmas = {"journal_mode": "readonly", "foreign_keys": 0, "busy_timeout": 0}
    try:
        check = conn.execute("PRAGMA integrity_check;").fetchone()[0]
        counts = _table_counts(conn)
        print(json.dumps({"integrity": check, "pragmas": pragmas, "counts": counts}))
        return 0 if check == "ok" else 1
    finally:
        conn.close()


def cmd_verify_audit(args: argparse.Namespace) -> int:
    conn = connect_db(args.db)
    try:
        res = verify_chain_and_anchors(conn, args.anchor_dir)
        print(json.dumps(res))
        return 0 if res.get("valid") else 1
    finally:
        conn.close()


def cmd_anchor_audit(args: argparse.Namespace) -> int:
    conn = connect_db(args.db)
    try:
        res = write_daily_anchor(conn, args.anchor_dir)
        print(json.dumps(res))
        return 0
    finally:
        conn.close()


def reset_mailbox_and_purge(
    conn: sqlite3.Connection,
    *,
    expected_mailbox: str,
    purge_recipient: str = "",
    purge_before: str = "",
    tombstone_key: str = "",
    clear_cursor: bool = True,
    dry_run: bool = False,
) -> dict[str, object]:
    """Audited mailbox binding, cursor reset, and selective throwaway-row purge.

    Safety invariants:
    - Refuses to delete any email_messages row whose recipient_addrs contains expected_mailbox.
    - Never prints message contents, subjects, or tokens (counts, IDs, and HMACs only).
    - Records keyed HMAC tombstones + deletion_cascades + audit_events, then secure_vacuum().
    """
    real_mb = (expected_mailbox or "").strip().lower()
    if not real_mb or "@" not in real_mb:
        raise ValueError("A valid --mailbox address is required.")
    target_rcpt = (purge_recipient or "").strip().lower()
    before_ts = (purge_before or "").strip()
    if target_rcpt and target_rcpt == real_mb:
        raise ValueError("Refusing to purge rows matching the expected real mailbox.")

    # Select candidate email_messages strictly by explicit operator filter
    sel_ids: list[str] = []
    sel_threads: set[str] = set()
    refused_real_hits = 0
    if target_rcpt or before_ts:
        rows = conn.execute("SELECT message_id, thread_id, recipient_addrs, ingested_at FROM email_messages").fetchall()
        for r in rows:
            mid = str(r["message_id"])
            tid = str(r["thread_id"])
            rcpt = str(r["recipient_addrs"] or "").lower()
            ing = str(r["ingested_at"] or "")
            matched = False
            if target_rcpt and target_rcpt in rcpt:
                matched = True
            if before_ts and ing and ing < before_ts:
                matched = True
            if not matched:
                continue
            if real_mb in rcpt:
                refused_real_hits += 1
                continue
            sel_ids.append(mid)
            sel_threads.add(tid)

    # Identify derived rows strictly tied to the selected message_ids
    entities_cnt = 0
    fts_cnt = 0
    signal_ids: list[str] = []
    li_alert_ids: list[str] = []
    job_ids: list[str] = []
    embed_cnt = 0
    orphan_thread_ids: list[str] = []

    if sel_ids:
        ph = ",".join("?" for _ in sel_ids)
        entities_cnt = int(conn.execute(f"SELECT COUNT(*) FROM email_entities WHERE message_id IN ({ph})", tuple(sel_ids)).fetchone()[0])
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='email_fts'").fetchone():
            fts_cnt = int(conn.execute(f"SELECT COUNT(*) FROM email_fts WHERE message_id IN ({ph})", tuple(sel_ids)).fetchone()[0])
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mail_signals'").fetchone():
            signal_ids = [str(r[0]) for r in conn.execute(f"SELECT signal_id FROM mail_signals WHERE gmail_message_ref IN ({ph})", tuple(sel_ids)).fetchall()]
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='linkedin_alerts'").fetchone():
            li_alert_ids = [str(r[0]) for r in conn.execute(f"SELECT alert_id FROM linkedin_alerts WHERE message_id IN ({ph})", tuple(sel_ids)).fetchall()]
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='jobs'").fetchone():
            job_ids = [str(r[0]) for r in conn.execute(f"SELECT job_id FROM jobs WHERE source_key = 'linkedin_alert' AND source_ref IN ({ph})", tuple(sel_ids)).fetchall()]
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='embeddings'").fetchone():
            cand_emb_ids = list(sel_ids) + list(signal_ids) + list(job_ids)
            if cand_emb_ids:
                eph = ",".join("?" for _ in cand_emb_ids)
                embed_cnt = int(conn.execute(f"SELECT COUNT(*) FROM embeddings WHERE entity_id IN ({eph})", tuple(cand_emb_ids)).fetchone()[0])
        for tid in sel_threads:
            rem = int(conn.execute(f"SELECT COUNT(*) FROM email_messages WHERE thread_id = ? AND message_id NOT IN ({ph})", tuple([tid] + sel_ids)).fetchone()[0])
            if rem == 0:
                orphan_thread_ids.append(tid)

    counts = {
        "email_messages": len(sel_ids),
        "email_threads_orphaned": len(orphan_thread_ids),
        "email_entities": entities_cnt,
        "email_fts": fts_cnt,
        "mail_signals": len(signal_ids),
        "linkedin_alerts": len(li_alert_ids),
        "jobs_from_alerts": len(job_ids),
        "embeddings": embed_cnt,
        "refused_real_mailbox_rows": refused_real_hits,
    }

    if dry_run:
        return {
            "dry_run": True,
            "expected_mailbox": real_mb,
            "clear_cursor": bool(clear_cursor),
            "counts": counts,
        }

    now = utc_now_iso()
    tombstones_written = 0
    cascade_id = ""
    conn.execute("BEGIN IMMEDIATE;")
    try:
        # 1. Delete derived rows first (respecting FKs and FTS)
        if sel_ids:
            ph = ",".join("?" for _ in sel_ids)
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='email_fts'").fetchone():
                conn.execute(f"DELETE FROM email_fts WHERE message_id IN ({ph})", tuple(sel_ids))
            conn.execute(f"DELETE FROM email_entities WHERE message_id IN ({ph})", tuple(sel_ids))
            if signal_ids:
                sph = ",".join("?" for _ in signal_ids)
                conn.execute(f"DELETE FROM mail_signals WHERE signal_id IN ({sph})", tuple(signal_ids))
            if li_alert_ids:
                lph = ",".join("?" for _ in li_alert_ids)
                conn.execute(f"DELETE FROM linkedin_alerts WHERE alert_id IN ({lph})", tuple(li_alert_ids))
            if job_ids:
                jph = ",".join("?" for _ in job_ids)
                # job_criteria, job_fit, opportunity_* cascade via ON DELETE CASCADE
                conn.execute(f"DELETE FROM jobs WHERE job_id IN ({jph})", tuple(job_ids))
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='embeddings'").fetchone():
                cand_emb_ids = list(sel_ids) + list(signal_ids) + list(job_ids)
                if cand_emb_ids:
                    eph = ",".join("?" for _ in cand_emb_ids)
                    conn.execute(f"DELETE FROM embeddings WHERE entity_id IN ({eph})", tuple(cand_emb_ids))
            conn.execute(f"DELETE FROM email_messages WHERE message_id IN ({ph})", tuple(sel_ids))
            for tid in orphan_thread_ids:
                conn.execute("DELETE FROM email_threads WHERE thread_id = ?", (tid,))

            # 2. Record keyed HMAC tombstones + deletion_cascades entry
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='memory_deletion_tombstones'").fetchone():
                if not tombstone_key or len(tombstone_key) < 16:
                    raise ValueError("Tombstone key (>=16 chars) is required when purging rows.")
                tkey_bytes = tombstone_key.encode("utf-8")
                targets_json = json.dumps(sorted(k for k, v in counts.items() if v > 0 and k != "refused_real_mailbox_rows"))
                for mid in sel_ids:
                    val_hmac = hmac.new(tkey_bytes, f"email_message:{mid}".encode("utf-8"), hashlib.sha256).hexdigest()
                    conn.execute(
                        "INSERT INTO memory_deletion_tombstones (tombstone_id, entity_type, entity_id, value_hmac, deleted_by, cascaded_targets_json, deleted_at) "
                        "VALUES (?, 'email_message', ?, ?, 'operator-cli:mailbox_reset_purge', ?, ?)",
                        (str(uuid.uuid4()), mid, val_hmac, targets_json, now),
                    )
                    tombstones_written += 1
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='deletion_cascades'").fetchone():
                cascade_id = str(uuid.uuid4())
                conn.execute(
                    "INSERT INTO deletion_cascades (cascade_id, entity_type, entity_id, state, created_at) "
                    "VALUES (?, 'mailbox_reset', ?, 'hermes_pending', ?)",
                    (cascade_id, real_mb, now),
                )

        # 3. Bind expected mailbox_email and optionally reset sync cursor for 30d/100-msg first sync
        conn.execute("INSERT OR IGNORE INTO email_sync_state (account_key) VALUES ('primary')")
        if clear_cursor:
            conn.execute(
                "UPDATE email_sync_state SET mailbox_email = ?, last_history_id = '', backfill_floor_ts = '', "
                "last_success_at = '', consecutive_failures = 0, last_error_redacted = '', quota_backoff_until = '' "
                "WHERE account_key = 'primary'",
                (real_mb,),
            )
        else:
            conn.execute("UPDATE email_sync_state SET mailbox_email = ? WHERE account_key = 'primary'", (real_mb,))

        # 4. Append audit record (counts/IDs only; zero raw email contents)
        append_audit(
            conn,
            actor="operator-cli",
            event_type="mailbox_reset_purge",
            entity_type="mailbox",
            entity_id=real_mb,
            payload={
                "clear_cursor": bool(clear_cursor),
                "counts": counts,
                "tombstones_written": tombstones_written,
                "cascade_id": cascade_id,
            },
        )
        conn.execute("COMMIT;")
    except Exception:
        conn.execute("ROLLBACK;")
        raise

    # 5. Optimize FTS + checkpoint + VACUUM to erase deleted bytes
    if sel_ids:
        try:
            conn.execute("INSERT INTO email_fts(email_fts) VALUES('optimize')")
        except Exception:
            pass
        secure_vacuum(conn)

    return {
        "dry_run": False,
        "expected_mailbox": real_mb,
        "clear_cursor": bool(clear_cursor),
        "counts": counts,
        "tombstones_written": tombstones_written,
        "cascade_id": cascade_id,
        "hermes_pending": bool(cascade_id),
    }


def cmd_reset_mailbox(args: argparse.Namespace) -> int:
    tkey = ""
    if args.tombstone_key_file and os.path.isfile(args.tombstone_key_file):
        with open(args.tombstone_key_file, "r", encoding="utf-8") as f:
            tkey = f.read().strip()
    conn = connect_db(args.db)
    try:
        res = reset_mailbox_and_purge(
            conn,
            expected_mailbox=args.mailbox,
            purge_recipient=args.purge_recipient or "",
            purge_before=args.purge_before or "",
            tombstone_key=tkey,
            clear_cursor=(not args.keep_cursor),
            dry_run=bool(args.dry_run),
        )
        print(json.dumps(res, sort_keys=True))
        return 0
    finally:
        conn.close()


def cmd_complete_purge(args: argparse.Namespace) -> int:
    conn = connect_db(args.db)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        now = __import__("schema").utc_now_iso()
        cnt = conn.execute(
            "UPDATE deletion_cascades SET state = 'complete', completed_at = ? WHERE state = 'hermes_pending'",
            (now,),
        ).rowcount
        conn.execute("COMMIT;")
        print(json.dumps({"completed_cascades": cnt, "completed_at": now}))
        return 0
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="CareerOS broker DB CLI")
    parser.add_argument("--db", default=DEFAULT_DB_PATH)
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("migrate")

    pb = sub.add_parser("backup")
    pb.add_argument("--out", required=True)

    pr = sub.add_parser("restore")
    pr.add_argument("--src", required=True)
    pr.add_argument("--dst", default=DEFAULT_DB_PATH)

    sub.add_parser("integrity")

    pv = sub.add_parser("verify-audit")
    pv.add_argument("--anchor-dir", default=os.environ.get("CAREEROS_AUDIT_ANCHOR_DIR", "/audit-anchor"))

    pa = sub.add_parser("anchor-audit")
    pa.add_argument("--anchor-dir", default=os.environ.get("CAREEROS_AUDIT_ANCHOR_DIR", "/audit-anchor"))

    sub.add_parser("complete-purge")

    prm = sub.add_parser("reset-mailbox")
    prm.add_argument("--mailbox", required=True, help="Expected real mailbox email address to bind")
    prm.add_argument("--purge-recipient", default="", help="Purge rows whose recipient_addrs matches this throwaway address")
    prm.add_argument("--purge-before", default="", help="Purge rows with ingested_at strictly before this ISO timestamp")
    prm.add_argument("--tombstone-key-file", default=os.environ.get("CAREEROS_TOMBSTONE_KEY_FILE", "/run/secrets/memory_tombstone_key"))
    prm.add_argument("--keep-cursor", action="store_true", help="Do not clear last_history_id")
    prm.add_argument("--dry-run", action="store_true", help="Print counts only; modify nothing")

    args = parser.parse_args()
    handlers = {
        "migrate": cmd_migrate,
        "backup": cmd_backup,
        "restore": cmd_restore,
        "integrity": cmd_integrity,
        "verify-audit": cmd_verify_audit,
        "anchor-audit": cmd_anchor_audit,
        "complete-purge": cmd_complete_purge,
        "reset-mailbox": cmd_reset_mailbox,
    }
    return handlers[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
