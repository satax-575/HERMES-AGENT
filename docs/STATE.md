# CareerOS Project State (`docs/STATE.md`)

**Last updated:** 2026-12-23 (v14 job-alert pipeline, IG Layer B `:8004` pull dispatch wired, console visual polish light+dark)  
**Active DB migration head:** **v14** (`services/broker/schema.py`, `scripts/upgrade-production.ps1`, `scripts/rehearse-migration.ps1`, `scripts/preflight-production.ps1`, `scripts/restore-drill.ps1`)  
**Total active charter subparts:** **71** (Parts 4 and 9 withdrawn by Amendment 13)

## Parts & Subparts Status

| Part | Name | Subparts | Status | Notes |
|---|---|---|---|---|
| 1 | Core Platform & Isolation (`1.1–1.10`) | 10 | **Accepted** | Live real-secret smoke (8/8) + isolation/policy (37/37); Batch H tripwire (19/19); Batch I adds `:ro` mounts for `SOUL.md` and `skills/careeros-broker` |
| 2 | Gmail Intelligence & Dashboard (`2.1–2.8`) | 8 | **2.1–2.7 Accepted; 2.8 PARTIAL** | `docs/REAL-MAILBOX.md`, `DATA-RULES.md` §5 sign-off template, 30d/100-msg first-sync cap, headers-first sync, `/email-eval` page built; live 200-email eval pending user |
| 3 | Memory & Knowledge (`3.1–3.8`) | 8 | **Accepted (mock + Batch U)** | Migration v5, live snapshot pull, hybrid FTS5 + `qwen3-embedding:0.6b`, keyed HMAC tombstones, secure delete & purge script |
| 4 | Communication Channels / WhatsApp (`4.1–4.7`) | 0 (7 withdrawn) | **WITHDRAWN** | Amendment 13 (2026-12-22); generic `channel_registry` retained in Part 5 |
| 5 | Networking & Content (`5.1–5.7`) + early `5E` + `5F` | 7 | **Implemented & wired** | Migrations v6–v9; all broker routes & console pages wired; optional adapters OFF by default |
| 6 | Technical Growth (`6.1–6.8`) | 8 | **DONE (broker/DB + UI, code-only)** | Migration v12 (`part6.py`, `/growth`): goals, curriculum, projects, practice log, project-to-skill links (approved facts only), target roles, growth reviews, gap analysis. All 7 CSRF-protected `script-src 'none'` forms wired. Model/LLM suggestions **not built** (UNVERIFIED). |
| 7 | Productivity & Reminders (`7.1–7.8`) | 8 | **DONE (broker/DB + UI, code-only)** | Migrations v9 + v11 (`productivity_p7.py`, `part7_ext.py`, `/tasks*`, `/automation`): tasks, Hermes proposals, reminders, quiet hours, briefing, scheduler recovery, deterministic prioritization, custom workflow templates (allowed kinds only, default disabled), enable toggle, typed `CONFIRM` operator confirmation (honestly labelled; not cryptographic approval), run logs & uncertain recovery, evaluation. |
| 8 | Opportunity & Application Intelligence (`8.1–8.12`) | 12 | **DONE (broker/DB + UI, code-only)** | Migrations v7 + v10 (`jobs_5e.py`, `part8.py`, `/jobs`, `/opportunities`, `/opportunities/<id>`): job/internship/fellowship/research types, deadlines, status history, capped deterministic scoring (`<= 49.0` on missing must-have), readiness checklist toggles, user-prepared material refs/hashes (no CV/letter gen), outcome tracking & feedback. |
| 9 | Research Intelligence (`9.1–9.8`) | 0 (8 withdrawn) | **WITHDRAWN** | Amendment 13 (2026-12-22) |
| 10 | Continuous Reliability / Security / Eval | 10 | **PARTIAL** | All services `restart: unless-stopped`, `docs/OPERATIONS.md`, `backup-db.ps1` retention 14 + `-VerifyAfter`, `register-daily-backup.ps1`, `restore-drill.ps1`, `pip-audit` done (`requests==2.32.3` advisories noted). Trivy, model bake-off & final live acceptance pending. |

## Database Migrations (`services/broker/schema.py`)

- **v1–v2:** Core broker tables (`provenance_records`, `profile_facts`, `proposed_actions`, `approvals`, `action_executions`, `audit_events`, `mock_external_outbox`)
- **v3–v4:** Gmail intelligence + reconciliation (`email_sync_state`, `email_threads`, `email_messages`, `email_entities`, `email_alerts`, `email_fts`, `sent_message_reconciliation` + Step 0 content-hash columns)
- **v5:** Memory & knowledge (`scrub_control`, `fact_history`, `fact_conflicts`, `knowledge_items`, `knowledge_fts`, `embeddings`, `commitments`, `memory_deletion_tombstones`, `deletion_cascades`)
- **v6:** Part 5 networking & content (`channel_registry`, `contacts`, `contact_channels`, `contact_interactions`, `contact_suppression`, `contacts_fts`, `linkedin_alerts`, `drafts`, `outbound_cap_ledger`, `settings`)
- **v7:** Phase 5E jobs (`job_preferences`, `job_sources`, `jobs`, `job_criteria`, `job_fit`)
- **v8:** Phase 5F monitoring & Ask (`mail_signals`, `ask_log`)
- **v9:** Dashboard Build (`jobs` status rebuild, `tasks`, `task_proposals`, `reminders`, `daily_briefing`, `scheduler_state`, `chat_conversations`, `chat_messages`, `instagram_connections`, settings defaults)
- **v10:** Part 8 (`jobs` extended with `opportunity_type`, `deadline_at`, `institution_or_lab`, `funding_or_stipend`, `eligibility_note`; `opportunity_status_history`, `opportunity_scores`, `application_checklists`, `submitted_materials`, `application_outcomes`)
- **v11:** Part 7 remainder (`workflow_templates`, `workflow_runs`)
- **v12:** Part 6 Technical Growth (`target_roles`, `learning_goals`, `curriculum_items`, `growth_projects`, `project_skill_links`, `practice_logs`, `growth_reviews`)
- **v13:** Mailbox identity binding (`email_sync_state.mailbox_email`, `mailbox_mismatch` alert type; `cli.py reset-mailbox`, `check-gmail-accounts.ps1`, `reset-mailbox.ps1`)
- **v14:** LinkedIn job-alert pipeline fix (`mail_signals` `unparsed_job_alert` category, `job_sources.linkedin_alert.allowed_host='linkedin.com'`; single+digest parser, transient body fetch, `backfill-job-alerts.ps1`, `diagnose-job-alert.ps1`)

## Secrets Inventory (Names Only — `%LOCALAPPDATA%\CareerOS\secrets`)

- Core/Part 1: `hermes_proxy_token.txt`, `worker_proxy_token.txt`, `hermes_broker_token.txt`, `console_broker_token.txt`, `console_session_secret.txt`, `console_passphrase.hash`, `chat_proxy_token.txt`, `chat_broker_token.txt`, `hermes.env`
- Part 2 Gmail: `gmail_connector_broker_token.txt`, `executor_hmac_key.txt`, `google_oauth_client.json`, `gmail_readonly_token.json`, `gmail_send_token.json`
- Part 3 Memory: `memory_tombstone_key.txt`
- Optional Part 5/5E (IG broker/adapter tokens now wired into `compose.control.yaml` & `compose.part5-adapters.yaml`, default stack still starts zero adapters): `instagram_adapter_broker_token.txt` (created by `setup-secrets.ps1 -OnlyMissing`), `instagram_executor_hmac_key.txt`, `instagram_oauth_token.json`, `linkedin_oauth_token.json`, `linkedin_executor_hmac_key.txt`, `jobs_fetcher_broker_token.txt`, `linkedin_dummy_creds.json`, `linkedin_reader_broker_token.txt`

## Test Modules & Tiers (`docs/TEST-POLICY.md`)

- **Part 1:** `01-hygiene-and-config` (fast), `02-inference-isolation` (mixed, 900s), `03-hermes-policy` (fast), `03b-hermes-tripwire` (fast, 20 checks), `04-db-and-broker` (fast), `05-analysis-worker` (mixed), `06-approval-audit-console` (fast)
- **Part 2:** `07-gmail-phaseA` (fast), `08-gmail-phaseB` (slow, 900s), `09-gmail-phaseC` (fast)
- **Part 3:** `10-memory-phaseA` (mixed, 900s), `11-knowledge-hybrid-phaseB` (mixed, 900s), `12-cascade-eval-restore-phaseC` (mixed, 900s)
- **Part 5 / 5E / 5F:** `13-part5-contacts` (fast), `14-part5-drafts-caps` (fast), `15-part5-linkedin-calendar` (mixed), `16-part5-eval-hardening` (mixed, 900s), `17-part5e-jobs` (fast), `18-part5f-monitor-ask` (fast)

## Charter Amendments in Force

- **6:** Follow-ups live in Part 3 `commitments` (no duplicate tracker).
- **7:** No CV, resume, or cover-letter generation (stale `5.10/5.11` corrected to `8.10/8.11` by Amendment 13).
- **8:** Part 1.2 plain HTTP + bearer token on internal network; `env_file` caveat; seeded model volume.
- **9–10:** Part numbering (`5` = Networking & Content, `6` = Technical Growth, `8` = Opportunity & Application Intelligence, `9` = Research Intelligence).
- **12:** Early minimal job-discovery slice in Phase 5E (public APIs/ATS -> alerts -> optional dummy-account read-only LinkedIn reader, OFF by default).
- **13:** Parts 4 and 9 **withdrawn**; total subparts = **71**.

## Open Items

- **Part A / B / C closure (2026-12-23):** Implemented `/v1/draft/generate` (`worker.py`, broker `/v1/console/drafts/generate` with up to 2 regenerations & unrelaxed `validate_draft_grounding`, `Generate draft` forms on `/drafts` & `/instagram`, unit tests `4/4 OK`). Live **`5.7-DRAFT-EVAL-30`**: **30/30 PASS (100.0%, all attempt 1, avg `56.99s`)** (`docs/evidence/5.7-draft-eval-30-20261223.md`); Subpart `5.7` moved to **DONE** (`50` DONE, `20` PARTIAL, `1` NOT BUILT).
- **Completion matrix & ops hardening (2026-12-23):** See [COMPLETION-MATRIX.md](COMPLETION-MATRIX.md) (`50` DONE, `20` PARTIAL, `1` NOT BUILT across `71` active subparts; all `(a)` code-buildable slices closed: `scripts/eval_dataset_tool.py`, `services/part5-adapters/Dockerfile`+`entrypoint.py`, `requests==2.34.2` hash bump), [OPERATIONS.md](OPERATIONS.md), [REAL-MAILBOX.md](REAL-MAILBOX.md), and [part10-vuln-review-20261223.md](evidence/part10-vuln-review-20261223.md).
- **Part 10 `pip-audit` remediation:** `services/gmail-connector/requirements.txt` and `services/gmail-executor/requirements.txt` bumped from `requests==2.32.3` to `requests==2.34.2` (verified SHA-256 wheel hash, zero transitive changes, `--require-hashes` dry-run `exit 0`). Rebuild both Gmail images on next Docker window; `services/console/requirements.txt` clean (`0` CVEs).
- **Stabilize S1–S5 PASS** (`docs/evidence/stabilize-20261222.md`): all 12 containers booted on throwaway volumes, 22/22 empty + 24/24 seeded pages HTTP 200 with zero XSS leaks, `careeros-chat` bind defect fixed (`chat-console` alias), synthetic `v5 -> v7 -> v9 -> v12` + backup/restore PASS, `preflight-production.ps1` BitLocker `WARN` & DB backup-age filter fixed.
- **v14 deploy sequence (NOT RUN live):** Run `.\scripts\setup-secrets.ps1 -OnlyMissing` (creates `instagram_adapter_broker_token.txt` only), `.\scripts\preflight-production.ps1`, `.\scripts\upgrade-production.ps1` (migrates DB to `v14`, creates `careeros_instagram_exec_internal`, starts zero adapters), `.\scripts\diagnose-job-alert.ps1 -MessageId "<id>"`, `.\scripts\backfill-job-alerts.ps1 -Days 30`. To run automated IG Layer B: start `-p careeros-instagram` per `docs/INSTAGRAM-USER-STEPS.md`.
- **Console visual polish (DONE in code, deploy pending):** Exact Concrete/Warm Steel/Rosewood/Peaches & Cream/Dawn palette + `@media (prefers-color-scheme: dark)` + `prefers-reduced-motion` + `:focus-visible`; `31` empty + `34` seeded routes rendered HTTP `200` with strict CSP and XSS escaping.
- Part 10 pending items: live model bake-off (`tests/part5f/run-model-bakeoff.ps1`), Trivy image scan, daily backup registration + restore drill, final live acceptance (`10.10`).
- Optional LLM enrichment paths in Parts 6/7/8 are **UNVERIFIED** (every feature works deterministically without a model).
