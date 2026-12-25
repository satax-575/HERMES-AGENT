"""In-memory unit tests for Parts 6, 7 (remainder), and 8 (migrations v10-v12 + console UI checks).

Uses sqlite3.connect(":memory:") EXCLUSIVELY — never writes file-backed SQLite databases,
never starts Docker, never calls models, never touches real volumes or secrets.
"""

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
SERVER_PATH = os.path.join(BROKER_DIR, "server.py")

if BROKER_DIR not in sys.path:
    sys.path.insert(0, BROKER_DIR)

import part6  # noqa: E402
import part7_ext  # noqa: E402
import part8  # noqa: E402
import schema  # noqa: E402
import validation  # noqa: E402


def _mem_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            checksum TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )
    return conn


def _apply_up_to(conn: sqlite3.Connection, max_ver: int) -> list[int]:
    applied: list[int] = []
    for ver, sql in schema.MIGRATIONS:
        if ver <= max_ver:
            if not conn.execute("SELECT 1 FROM schema_migrations WHERE version = ?", (ver,)).fetchone():
                conn.executescript(sql)
                conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, checksum, applied_at) VALUES (?, ?, ?)",
                    (ver, hashlib.sha256(sql.encode("utf-8")).hexdigest(), schema.utc_now_iso()),
                )
                applied.append(ver)
    return applied


class TestParts678InMemory(unittest.TestCase):
    def test_fresh_v0_to_v12_in_memory(self) -> None:
        conn = _mem_conn()
        try:
            applied = _apply_up_to(conn, 12)
            self.assertEqual(applied, list(range(1, 13)))
            self.assertEqual(conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0], 12)
            self.assertEqual(conn.execute("PRAGMA integrity_check;").fetchone()[0], "ok")
            self.assertEqual(len(conn.execute("PRAGMA foreign_key_check;").fetchall()), 0)
        finally:
            conn.close()

    def test_upgrade_v9_to_v12_preserves_rows_in_memory(self) -> None:
        conn = _mem_conn()
        try:
            _apply_up_to(conn, 9)
            now = schema.utc_now_iso()
            conn.execute(
                "INSERT INTO jobs (job_id, source_key, source_ref, canonical_key, title, company, location, posted_at, url_inert, description_text, trust_level, status, fetched_at, expires_at) "
                "VALUES ('j-pre', 'mock', 'r1', 'ck-pre', 'Existing Job', 'PreCorp', 'Remote', '2026-12-01', '', 'desc', 'untrusted', 'saved', ?, '2099-01-01T00:00:00Z')",
                (now,),
            )
            conn.execute(
                "INSERT INTO tasks (task_id, title, due_at, priority, status, created_at, updated_at) "
                "VALUES ('t-pre', 'Existing Task', '2026-12-20', 'high', 'open', ?, ?)",
                (now, now),
            )
            applied = _apply_up_to(conn, 12)
            self.assertEqual(applied, [10, 11, 12])
            self.assertEqual(conn.execute("PRAGMA integrity_check;").fetchone()[0], "ok")
            self.assertEqual(len(conn.execute("PRAGMA foreign_key_check;").fetchall()), 0)
            kept_j = conn.execute("SELECT title, status, opportunity_type FROM jobs WHERE job_id = 'j-pre'").fetchone()
            kept_t = conn.execute("SELECT title FROM tasks WHERE task_id = 't-pre'").fetchone()
            self.assertEqual(kept_j["title"], "Existing Job")
            self.assertEqual(kept_j["status"], "saved")
            self.assertEqual(kept_j["opportunity_type"], "job")
            self.assertEqual(kept_t["title"], "Existing Task")
        finally:
            conn.close()

    def test_part8_opportunities_scoring_checklist_materials_outcomes(self) -> None:
        conn = _mem_conn()
        try:
            _apply_up_to(conn, 12)
            now = schema.utc_now_iso()
            conn.execute(
                "INSERT INTO profile_facts (fact_id, fact_key, value_json, status, proposer_role, created_at, updated_at, source_trust) "
                "VALUES ('f-py', 'skill_python', '\"Python CLI and SQL\"', 'approved', 'user', ?, ?, 'user_typed')",
                (now, now),
            )
            fel = part8.create_opportunity(
                conn,
                opportunity_type="fellowship",
                title="AI Fellow",
                company="Research Org",
                deadline_at="2027-01-15",
                institution_or_lab="Fellowship Lab",
                funding_or_stipend="$5000",
                criteria=[
                    {"kind": "must", "requirement_text": "Python"},
                    {"kind": "must", "requirement_text": "Kubernetes"},
                    {"kind": "nice", "requirement_text": "SQL"},
                ],
            )
            res_opp = part8.create_opportunity(
                conn,
                opportunity_type="research_position",
                title="Lab RA",
                company="Uni Lab",
                institution_or_lab="Systems Lab",
                criteria=[
                    {"kind": "must", "requirement_text": "Python"},
                    {"kind": "nice", "requirement_text": "SQL"},
                ],
            )
            self.assertTrue(fel["score"]["blocked_by_missing_must"])
            self.assertLessEqual(fel["score"]["total_score"], 49.0)
            self.assertFalse(res_opp["score"]["blocked_by_missing_must"])
            self.assertEqual(res_opp["score"]["total_score"], 100.0)

            tr = part8.transition_opportunity_status(conn, fel["job_id"], "applied", note="Applied manually")
            self.assertEqual(tr["new_status"], "applied")
            hist_cnt = conn.execute("SELECT COUNT(*) FROM opportunity_status_history WHERE job_id = ?", (fel["job_id"],)).fetchone()[0]
            self.assertGreaterEqual(hist_cnt, 2)

            chk = part8.build_readiness_checklist(conn, fel["job_id"])
            self.assertEqual(len(chk), 3)
            upd = part8.update_checklist_item_status(conn, fel["job_id"], chk[0]["item_id"], "done")
            self.assertEqual(upd["status"], "done")
            upd_na = part8.update_checklist_item_status(conn, fel["job_id"], chk[1]["item_id"], "not_applicable")
            self.assertEqual(upd_na["status"], "not_applicable")
            with self.assertRaises(validation.ValidationError):
                part8.update_checklist_item_status(conn, res_opp["job_id"], chk[0]["item_id"], "done")
            with self.assertRaises(validation.ValidationError):
                part8.update_checklist_item_status(conn, fel["job_id"], chk[0]["item_id"], "bogus")

            mat = part8.record_submitted_material(
                conn,
                job_id=fel["job_id"],
                material_kind="cv_ref",
                label="User CV v2",
                file_ref_or_url="local://cv_v2.pdf",
                sha256_hash="a" * 64,
            )
            self.assertEqual(mat["material_kind"], "cv_ref")
            with self.assertRaises(validation.ValidationError):
                part8.record_submitted_material(conn, job_id=fel["job_id"], material_kind="cv_ref", label="Bad", sha256_hash="nothex")

            part8.record_outcome(conn, fel["job_id"], "interview", "Phone screen next week")
            summ = part8.outcome_feedback_summary(conn)
            self.assertEqual(summ["outcomes"].get("interview"), 1)
            self.assertEqual(summ["by_type"].get("fellowship"), 1)
            self.assertEqual(summ["by_type"].get("research_position"), 1)
        finally:
            conn.close()

    def test_part7_priorities_custom_workflows_toggle_confirmation_recovery(self) -> None:
        conn = _mem_conn()
        try:
            _apply_up_to(conn, 12)
            now = schema.utc_now_iso()
            conn.execute(
                "INSERT INTO tasks (task_id, title, due_at, priority, status, created_at, updated_at) "
                "VALUES ('t-hi', 'Overdue High', '2026-12-20', 'high', 'open', ?, ?)",
                (now, now),
            )
            conn.execute(
                "INSERT INTO tasks (task_id, title, due_at, priority, status, created_at, updated_at) "
                "VALUES ('t-lo', 'Low Future', '2027-02-01', 'low', 'open', ?, ?)",
                (now, now),
            )
            prios = part7_ext.suggest_priorities(conn, today="2026-12-22")
            self.assertEqual(prios[0]["task_id"], "t-hi")

            with self.assertRaises(validation.ValidationError):
                part7_ext.create_workflow_template(conn, name="Evil", action_kind="send_email")

            wf = part7_ext.create_workflow_template(
                conn,
                name="Custom Rescore",
                action_kind="rescore_opportunities",
                description="Re-score all open opportunities",
            )
            self.assertEqual(wf["enabled"], 0)
            self.assertEqual(wf["requires_approval"], 1)

            with self.assertRaises(validation.ValidationError):
                part7_ext.run_scoped_workflow(conn, wf["workflow_id"], approval_ref="operator_confirmation:CONFIRM")

            tog = part7_ext.set_workflow_enabled(conn, wf["workflow_id"], True)
            self.assertEqual(tog["enabled"], 1)

            with self.assertRaises(validation.ValidationError):
                part7_ext.run_scoped_workflow(conn, wf["workflow_id"], approval_ref="")

            run_ok = part7_ext.run_scoped_workflow(conn, wf["workflow_id"], approval_ref="operator_confirmation:CONFIRM")
            self.assertEqual(run_ok["state"], "succeeded")
            stored_ref = conn.execute("SELECT approval_ref FROM workflow_runs WHERE run_id = ?", (run_ok["run_id"],)).fetchone()[0]
            self.assertEqual(stored_ref, "operator_confirmation:CONFIRM")

            conn.execute(
                "INSERT INTO workflow_runs (run_id, workflow_id, approval_ref, state, started_at) VALUES ('r-stuck', 'wf-briefing', 'operator_confirmation:CONFIRM', 'executing', ?)",
                (now,),
            )
            self.assertEqual(part7_ext.recover_stale_workflow_runs(conn), 1)
            self.assertEqual(conn.execute("SELECT state FROM workflow_runs WHERE run_id = 'r-stuck'").fetchone()[0], "uncertain")

            ev = part7_ext.productivity_evaluation(conn)
            self.assertEqual(ev["workflow_runs_succeeded"], 1)
            self.assertEqual(ev["workflow_runs_uncertain"], 1)
            self.assertFalse(ev["model_used"])
        finally:
            conn.close()

    def test_part6_full_lifecycle_and_gap_analysis(self) -> None:
        conn = _mem_conn()
        try:
            _apply_up_to(conn, 12)
            now = schema.utc_now_iso()
            conn.execute(
                "INSERT INTO profile_facts (fact_id, fact_key, value_json, status, proposer_role, created_at, updated_at, source_trust) "
                "VALUES ('f-py', 'skill_python', '\"Python CLI and SQL\"', 'approved', 'user', ?, ?, 'user_typed')",
                (now, now),
            )
            conn.execute(
                "INSERT INTO profile_facts (fact_id, fact_key, value_json, status, proposer_role, created_at, updated_at, source_trust) "
                "VALUES ('f-prop', 'skill_rust', '\"Rust\"', 'proposed', 'user', ?, ?, 'user_typed')",
                (now, now),
            )

            goal = part6.create_learning_goal(conn, title="Distributed Systems", skill_area="Systems", target_level=4, current_level=2)
            cur_bad = part6.add_curriculum_item(conn, title="Evil", goal_id=goal["goal_id"], resource_kind="doc", url="javascript:alert(1)")
            cur_ok = part6.add_curriculum_item(conn, title="Raft Paper", goal_id=goal["goal_id"], resource_kind="doc", url="https://raft.github.io/raft.pdf", est_hours=2.5)
            self.assertFalse(cur_bad["url_accepted"])
            self.assertTrue(cur_ok["url_accepted"])

            proj = part6.create_project(conn, title="CareerOS Local Agent", description="Local AI agent", repo_url="https://example.com/repo", planned_milestone="v1")
            part6.link_project_skill(conn, project_id=proj["project_id"], skill_name="Python", fact_id="f-py", evidence_note="Core backend")
            with self.assertRaises(validation.ValidationError):
                part6.link_project_skill(conn, project_id=proj["project_id"], skill_name="Rust", fact_id="f-prop")

            part6.log_practice(conn, topic="SQLite WAL", minutes=45, goal_id=goal["goal_id"], project_id=proj["project_id"])
            with self.assertRaises(validation.ValidationError):
                part6.log_practice(conn, topic="Too long", minutes=2000)

            role1 = part6.upsert_target_role(conn, title="ML Systems Engineer", required_skills="Python, Kubernetes, Python")
            self.assertEqual(role1["required_skills"], ["Python", "Kubernetes"])
            role2 = part6.upsert_target_role(conn, title="ml systems engineer", required_skills="Python, Kubernetes, Go")
            self.assertTrue(role2["updated"])

            rev = part6.record_growth_review(conn, summary_note="Solid week on WAL", focus_next="Kubernetes labs", review_date="2026-12-22")
            self.assertEqual(rev["stats"]["total_practice_minutes"], 45)
            self.assertEqual(rev["stats"]["active_goals"], 1)
            self.assertFalse(rev["stats"]["model_used"])

            summary = part6.growth_dashboard_summary(conn)
            self.assertEqual(summary["total_practice_minutes"], 45)
            self.assertEqual(len(summary["curriculum"]), 2)
            self.assertEqual(len(summary["projects"]), 1)
            self.assertEqual(len(summary["skill_links"]), 1)
            self.assertEqual(len(summary["target_roles"]), 1)
            self.assertEqual(len(summary["reviews"]), 1)
            self.assertEqual([f["fact_id"] for f in summary["approved_facts"]], ["f-py"])
            cov = [x["skill"] for x in summary["gap_analysis"]["covered"]]
            gaps = [x["skill"] for x in summary["gap_analysis"]["gaps"]]
            self.assertIn("python", cov)
            self.assertIn("kubernetes", gaps)
            self.assertIn("go", gaps)
        finally:
            conn.close()

    def test_broker_authz_and_no_part4_part9(self) -> None:
        srv = open(SERVER_PATH, "r", encoding="utf-8").read()
        console_idx = srv.index("def _handle_console(")
        connector_idx = srv.index("def _handle_connector(")
        for route in [
            "/v1/console/opportunities",
            "/v1/console/automation",
            "/v1/console/automation/create",
            "/v1/console/growth",
            "/v1/console/growth/curriculum",
            "/v1/console/growth/target-role",
            "/v1/console/growth/review",
        ]:
            positions = [m.start() for m in re.finditer(re.escape(f'path == "{route}"'), srv)]
            self.assertTrue(positions, f"Missing route {route}")
            for pos in positions:
                self.assertGreater(pos, console_idx, f"{route} outside _handle_console")
                self.assertLess(pos, connector_idx, f"{route} leaked into _handle_connector")

        for mod_name in ("part6.py", "part7_ext.py", "part8.py"):
            txt = open(os.path.join(BROKER_DIR, mod_name), "r", encoding="utf-8").read().lower()
            for banned in ("whatsapp", "part 4", "part4", "part 9", "part9", "research intelligence", "requests.get", "urllib", "httpx"):
                self.assertNotIn(banned, txt, f"Banned token {banned!r} found in {mod_name}")

    def test_console_ui_forms_csrf_csp_escaping_and_honest_confirmation(self) -> None:
        con = open(CONSOLE_PATH, "r", encoding="utf-8").read()
        self.assertIn("script-src 'none'", con)
        self.assertNotIn("console-manual-approve", con)
        self.assertIn('name="operator_confirmation"', con)
        self.assertIn("not a cryptographic hash-bound approval record", con)
        self.assertIn("Confirmation (Operator-Typed)", con)

        for action in (
            "/opportunities/create",
            "/opportunities/{jid}/status",
            "/opportunities/{jid}/checklist/{cid}",
            "/opportunities/{jid}/material",
            "/opportunities/{jid}/outcome",
            "/automation/create",
            "/automation/{wfid}/toggle",
            "/automation/{wfid}/run",
            "/growth/goal",
            "/growth/practice",
            "/growth/curriculum",
            "/growth/project",
            "/growth/link-skill",
            "/growth/target-role",
            "/growth/review",
        ):
            idx = con.find(f'action="{action}"')
            self.assertNotEqual(idx, -1, f"Missing form action {action}")
            window = con[idx : idx + 220]
            self.assertIn('name="csrf_token"', window, f"Missing CSRF token on form {action}")

        for expr in ('_esc(o.get("title"))', '_esc(m.get("label"))', '_esc(c.get("title"))', '_esc(l.get("skill_name"))', '_esc(tr.get("title"))', '_esc(rv.get("summary_note"))', '_esc(w.get("name"))'):
            self.assertIn(expr, con, f"Missing escaping {expr}")


if __name__ == "__main__":
    unittest.main()
