# CareerOS Completion Matrix (All 71 Active Subparts)

**Date:** 2026-12-23  
**Active DB migration head:** `v14`  
**Total active subparts:** **71** (Parts 4 `4.1–4.7` and 9 `9.1–9.8` are **WITHDRAWN** per Charter Amendment 13 and excluded from the 71 count).

> **Status definitions:**
> - **DONE:** Code, tests, and live/mock evidence exist and passed against its stated scope.
> - **PARTIAL:** Implemented in code (or mock-tested) with a specific gap, unverified live check, or pending user/model step explicitly listed in Section 2.
> - **NOT BUILT:** Not implemented yet.

---

## 1. Complete 71-Subpart Matrix

### Part 1 — Foundation & Safety (10/10)

| Subpart | Scope | Status | Primary Code Path | Test ID / Module | Evidence File |
|---|---|---|---|---|---|
| 1.1 | Project foundation, repo conventions, env inventory | **DONE** | `scripts/scan-secrets.ps1`, `docs/TEST-POLICY.md` | `1.1-SECRET-SCAN`, `1.1-NATIVE-CALL-LINT`, `1.1-ASCII-LINT` (`01`) | `docs/evidence/1.1-env.md`, `batchH-20261222.md` |
| 1.2 | Local inference (Ollama behind authenticated Caddy) | **DONE** | `deploy/inference/compose.yaml`, `Caddyfile`, `allowed-models.txt` | `02-inference-isolation` (32 checks) | `docs/evidence/1.2g-run-20261221.md`, `batchH-mod02-20261222.md` |
| 1.3 | Hermes pinned v1.0.8, `:ro` mounts, tripwire | **DONE** | `deploy/hermes/compose.hermes.yaml`, `config.example.yaml`, `SOUL.md`, `scripts/check-hermes-data-integrity.ps1` | `03-hermes-policy`, `03b-hermes-tripwire` (26 checks incl. `.curator_state`) | `docs/HERMES-POLICY.md`, `batchH-03b-20261222.md`, `stabilize-20261222.md` |
| 1.4 | Configuration & secret management | **DONE** | `scripts/setup-secrets.ps1` (`-OnlyMissing`), `rotate-secrets.ps1`, `validate-config.ps1`, `set-console-passphrase.ps1` | `1.4-VALIDATE-CFG` (`01`) | `docs/evidence/part1-final-20261221.md`, `batchH-20261222.md` |
| 1.5 | Structured storage (SQLite WAL named volume) & ownership | **DONE** | `services/broker/schema.py`, `cli.py`, `scripts/backup-db.ps1` | `1.5-BACKUP-RESTORE`, `04-db-and-broker` | `docs/evidence/part1-P1-20261221.md`, `stabilize-20261222.md` |
| 1.6 | Dual-listener broker; zero DB access for Hermes | **DONE** | `services/broker/server.py`, `deploy/control/compose.control.yaml` | `04-db-and-broker`, S3b matrix | `docs/evidence/part1-P1-20261221.md`, `stabilize-20261222.md` |
| 1.7 | Isolated analysis worker & strict schema validation | **DONE** | `services/worker/worker.py`, `services/broker/validation.py` | `1.7-SCHEMA-VALIDATION`, `05-analysis-worker` | `docs/evidence/part1-P2-20261221.md` |
| 1.8 | Approval broker & independent loopback console | **DONE** | `services/console/console.py`, `deploy/edge/Caddyfile` | `06-approval-audit-console`, S3a CSP | `docs/evidence/part1-P3-20261221.md`, `frontend-20261222.md` |
| 1.9 | Audit hash chain, action identity, reconciliation | **DONE** | `services/broker/audit.py`, `reconciler.py` | `06-approval-audit-console`, S4 audit verify | `docs/evidence/part1-P3-20261221.md`, `stabilize-20261222.md` |
| 1.10 | Security verification, network & canary isolation | **DONE** | `tests/isolation/run-1.2h.ps1`, `tests/part1/modules/01–06` | `run-1.2h.ps1`, `01`–`06` (58/58) | `docs/evidence/part1-final-20261221.md` |

### Part 2 — Gmail Intelligence & Unified Dashboard (8)

| Subpart | Scope | Status | Primary Code Path | Test ID / Module | Evidence File |
|---|---|---|---|---|---|
| 2.1 | Gmail OAuth (Personal mode) & Squid-isolated connector | **DONE** | `scripts/gmail-oauth-setup.ps1`, `deploy/gmail/compose.gmail.yaml`, `deploy/egress/squid.conf` | `07-gmail-phaseA`, `run-live-gmail.ps1` | `docs/evidence/part2-RA-P1-20261221.md`, `part2-RA-final-20261221.md` |
| 2.2 | Email ingestion, normalization, metadata & provenance | **DONE** | `services/gmail-connector/connector.py`, `sanitizer.py` | `07-gmail-phaseA` (idempotency, sentinel=0) | `docs/evidence/part2-RA-P1-20261221.md` |
| 2.3 | Local classification, prioritization, important detection | **DONE** | `services/gmail-connector/connector.py`, `services/worker/worker.py` | `08-gmail-phaseB` | `docs/evidence/part2-RA-P2-20261221.md` |
| 2.4 | Entity/action extraction with uncertainty & validation | **DONE** | `services/worker/worker.py`, `services/broker/validation.py` | `08-gmail-phaseB` | `docs/evidence/part2-RA-P2-20261221.md` |
| 2.5 | Email search, summaries, threads, triage workflows | **DONE** | `services/broker/server.py`, `services/console/console.py` (`/inbox`, `/threads/*`) | `08-gmail-phaseB` | `docs/evidence/part2-RA-P2-20261221.md` |
| 2.6 | Draft gen & approval-gated send (`X-CareerOS-Action`) | **DONE** | `services/gmail-executor/executor.py`, `services/broker/reconciler.py`, `connector.py` | `09-gmail-phaseC`, Step 0 | `docs/evidence/part2-RA-P3-20261221.md`, `part3-final-20261221.md` |
| 2.7 | Unified dashboard foundation & integrated Gmail views | **DONE** | `services/console/console.py` (`/home`, `/inbox`, `/sync-health`, `/jobs`, Concrete/Dawn palette light+dark) | `09-gmail-phaseC`, S2 24/24, 34-route render | `docs/evidence/dashboard-build-20261222.md`, `stabilize-20261222.md` |
| 2.8 | Labelled eval governance, caps, headers-first, offline crypto tool, real-mailbox guide | **PARTIAL** | `docs/DATA-RULES.md` (§5 signed), `docs/REAL-MAILBOX.md`, `scripts/eval_dataset_tool.py`, `connector.py`, `email_eval.py`, `/email-eval` | `test_part28_eval_and_headers_memory.py`, `test_completion_hardening_memory.py` | `docs/DATA-RULES.md`, `docs/REAL-MAILBOX.md` (live 200-email run pending user) |

### Part 3 — Memory & Knowledge (8/8)

| Subpart | Scope | Status | Primary Code Path | Test ID / Module | Evidence File |
|---|---|---|---|---|---|
| 3.1 | Structured career profile & user-approved facts | **DONE** | `services/broker/memory.py`, `server.py` (`/facts`) | `10-memory-phaseA` (7/7) | `docs/evidence/part3-P1-20261221.md` |
| 3.2 | Persistent DB-backed memory model & write-deny | **DONE** | `services/broker/schema.py` (v5), `deploy/hermes/config.example.yaml` | `3.2-HERMES-WRITE-DENY` (`10`) | `docs/evidence/part3-P1-20261221.md` |
| 3.3 | Hermes live snapshot pull (derivative of approved facts) | **DONE** | `services/broker/server.py` (`/v1/memory/snapshot`), `skills/careeros-broker` | `3.3-LIVE-SNAPSHOT-FIRST` (`10`, 3/3) | `docs/evidence/part3-P1-20261221.md`, `batchH-mod10-20261222.md` |
| 3.4 | Knowledge ingestion, normalization, provenance, dedupe | **DONE** | `services/broker/memory.py`, `server.py` (`/v1/console/memory/knowledge*`) | `11-knowledge-hybrid-phaseB` (6/6) | `docs/evidence/part3-P2-20261221.md` |
| 3.5 | Hybrid search (SQLite FTS5 + `qwen3-embedding:0.6b`) | **DONE** | `services/broker/memory.py`, `services/worker/worker.py` | `11-knowledge-hybrid-phaseB` | `docs/evidence/part3-P2-20261221.md` |
| 3.6 | Commitments, follow-ups, ownership tracking | **DONE** | `services/broker/schema.py` (`commitments`), `/commitments` | `11-knowledge-hybrid-phaseB` | `docs/evidence/part3-P2-20261221.md` |
| 3.7 | Correction, deletion cascade, HMAC tombstones, purge | **DONE** | `services/broker/memory.py`, `scripts/purge-hermes-sessions.ps1` | `12-cascade-eval-restore-phaseC` (`raw=0`) | `docs/evidence/part3-P3-20261221.md` |
| 3.8 | Memory quality (30-Q eval), export, backup/restore | **DONE** | `services/broker/server.py` (`/export`), `cli.py` | `12-cascade-eval-restore-phaseC` (30/30) | `docs/evidence/part3-final-20261221.md` |

### Part 5 — Networking & Content (7)

| Subpart | Scope | Status | Primary Code Path | Test ID / Module | Evidence File |
|---|---|---|---|---|---|
| 5.1 | Contact & professional-network intelligence (generic channels) | **DONE** | `services/broker/part5.py`, `schema.py` (v6), `/contacts` | `13-part5-contacts` (8/8) | `docs/evidence/part5-5A-20261222.md`, `stabilize-20261222.md` |
| 5.2 | Networking opportunity discovery & follow-up drafting | **DONE** | `services/broker/part5.py` (Part 3 commitment link), `/drafts` | `14-part5-drafts-caps` (9/9) | `docs/evidence/part5-5B-20261222.md`, `stabilize-20261222.md` |
| 5.3 | LinkedIn alerts, drafts & optional share adapter (OFF default) | **PARTIAL** | `services/broker/part5.py`, `services/part5-adapters/Dockerfile`, `entrypoint.py`, `deploy/part5/compose.part5-adapters.yaml`, `squid-linkedin.conf` | `15-part5-linkedin-calendar`, `test_completion_hardening_memory.py` | `docs/evidence/part5-5C-20261222.md` (adapter OFF by default) |
| 5.4 | Professional content planning & drafting (IG Layer A) | **DONE** | `services/broker/instagram_layer_a.py`, `/instagram`, `/calendar` | `test_instagram_layer_a_memory.py` (5/5) | `docs/evidence/instagram-layerA-20261223.md` |
| 5.5 | Content review & approval-gated publishing (IG Layer B) | **PARTIAL** | `services/broker/instagram_dispatch.py` (`:8004`), `services/part5-adapters/{Dockerfile,entrypoint.py,instagram_executor.py}`, `deploy/control/compose.control.yaml`, `deploy/part5/compose.part5-adapters.yaml`, `scripts/instagram-oauth-setup.ps1` | `test_instagram_layerb_e2e.py` (9/9), `test_instagram_layer_b_mock.py`, live `docker exec` publish (`17997868440079244`) | `docs/INSTAGRAM-USER-STEPS.md` (pull-loop live test NOT RUN) |
| 5.6 | Relationship context, interaction history, provenance | **DONE** | `services/broker/part5.py` (`contact_interactions`, `contacts_fts`) | `13-part5-contacts`, `16-part5-eval-hardening` | `docs/evidence/part5-5A-20261222.md`, `part5-5D-20261222.md` |
| 5.7 | Networking & content workflow evaluation | **DONE** | `services/worker/worker.py` (`/v1/draft/generate`), `services/broker/server.py`, `16-part5-eval-hardening` | `16` (4/4), `5.7-DRAFT-EVAL-30` (30/30) | `docs/evidence/part5-5D-20261222.md`, `5.7-draft-eval-30-20261223.md` |

### Part 6 — Technical Growth (8)

| Subpart | Scope | Status | Primary Code Path | Test ID / Module | Evidence File |
|---|---|---|---|---|---|
| 6.1 | Technical learning goals & competency tracking | **PARTIAL** | `services/broker/part6.py`, `schema.py` (v12), `/growth` | `test_parts_6_7_8_memory.py`, S2 form | `docs/evidence/build-remaining-part6-20261222.md`, `stabilize-20261222.md` |
| 6.2 | Learning-resource & curriculum intelligence | **PARTIAL** | `services/broker/part6.py`, `/growth` (inert HTTPS URLs) | `test_parts_6_7_8_memory.py`, S2 form | `docs/evidence/build-remaining-part6-20261222.md`, `stabilize-20261222.md` |
| 6.3 | Project & portfolio planning | **PARTIAL** | `services/broker/part6.py`, `/growth` | `test_parts_6_7_8_memory.py`, S2 form | `docs/evidence/build-remaining-part6-20261222.md`, `stabilize-20261222.md` |
| 6.4 | Technical practice & progress tracking | **PARTIAL** | `services/broker/part6.py`, `/growth` | `test_parts_6_7_8_memory.py`, S2 form | `docs/evidence/build-remaining-part6-20261222.md`, `stabilize-20261222.md` |
| 6.5 | Project-to-skill linkage (approved facts only) | **PARTIAL** | `services/broker/part6.py`, `/growth` | `test_parts_6_7_8_memory.py`, S2 form | `docs/evidence/build-remaining-part6-20261222.md`, `stabilize-20261222.md` |
| 6.6 | Evidence-backed skill & experience records | **PARTIAL** | `services/broker/part6.py`, `/growth` | `test_parts_6_7_8_memory.py`, S2 form | `docs/evidence/build-remaining-part6-20261222.md`, `stabilize-20261222.md` |
| 6.7 | Career-readiness & gap analysis vs target roles/criteria | **PARTIAL** | `services/broker/part6.py`, `/growth` | `test_parts_6_7_8_memory.py`, S2 form | `docs/evidence/build-remaining-part6-20261222.md`, `stabilize-20261222.md` |
| 6.8 | Technical-growth dashboard & review workflow | **PARTIAL** | `services/console/console.py` (`/growth`), `part6.py` | `test_parts_6_7_8_memory.py`, S2 form | `docs/evidence/build-remaining-part6-20261222.md`, `stabilize-20261222.md` |

### Part 7 — Productivity & Automation (8)

| Subpart | Scope | Status | Primary Code Path | Test ID / Module | Evidence File |
|---|---|---|---|---|---|
| 7.1 | Task & project capture (+ Hermes propose-only) | **DONE** | `services/broker/productivity_p7.py`, `/tasks*` | S2 form + S3d authz | `docs/evidence/dashboard-build-20261222.md`, `stabilize-20261222.md` |
| 7.2 | Calendar & schedule intelligence | **DONE** | `services/console/console.py` (`/tasks/calendar`, `/calendar`) | S2 sweep | `docs/evidence/dashboard-build-20261222.md`, `stabilize-20261222.md` |
| 7.3 | Reminders, recurring workflows & scheduled checks | **DONE** | `services/broker/productivity_p7.py` (`start_scheduler_thread`), quiet hours | S2 sweep | `docs/evidence/dashboard-build-20261222.md`, `stabilize-20261222.md` |
| 7.4 | Task prioritization & planning assistance | **PARTIAL** | `services/broker/part7_ext.py`, `/automation` | `test_parts_6_7_8_memory.py`, S2 | `docs/evidence/build-remaining-part7-20261222.md`, `stabilize-20261222.md` |
| 7.5 | Workflow automation (allowed kinds, typed `CONFIRM`) | **PARTIAL** | `services/broker/part7_ext.py`, `/automation` | `test_parts_6_7_8_memory.py`, S2 | `docs/evidence/build-remaining-part7-20261222.md`, `stabilize-20261222.md` |
| 7.6 | Commitment & follow-up automation (Part 3 linked) | **DONE** | `services/broker/productivity_p7.py`, `/tasks` | S2 sweep | `docs/evidence/dashboard-build-20261222.md`, `stabilize-20261222.md` |
| 7.7 | Automation logs, failure handling & restart recovery | **PARTIAL** | `services/broker/part7_ext.py` (`recover_stale_workflow_runs`) | `test_parts_6_7_8_memory.py`, S2 | `docs/evidence/build-remaining-part7-20261222.md`, `stabilize-20261222.md` |
| 7.8 | Productivity dashboard integration & evaluation | **PARTIAL** | `services/broker/part7_ext.py`, `/automation` | `test_parts_6_7_8_memory.py`, S2 | `docs/evidence/build-remaining-part7-20261222.md`, `stabilize-20261222.md` |

### Part 8 — Opportunity & Application Intelligence (12)

| Subpart | Scope | Status | Primary Code Path | Test ID / Module | Evidence File |
|---|---|---|---|---|---|
| 8.1 | Unified opportunity data model & lifecycle | **DONE** | `services/broker/schema.py` (v7, v10), `jobs_5e.py`, `part8.py` | `17-part5e-jobs` (21/21), S4 | `docs/evidence/part5e-5E-20261222.md`, `stabilize-20261222.md` |
| 8.2 | Source registry, policies & source-health tracking | **DONE** | `services/broker/jobs_5e.py`, `schema.py` (`job_sources`) | `17-part5e-jobs` | `docs/evidence/part5e-5E-20261222.md`, `stabilize-20261222.md` |
| 8.3 | Opportunity discovery (APIs/ATS, alerts, optional LI reader) | **PARTIAL** | `services/broker/jobs_5e.py`, `services/part5-adapters/Dockerfile`, `entrypoint.py`, `deploy/part5/compose.part5e-jobs.yaml` | `17-part5e-jobs`, `test_completion_hardening_memory.py` | `docs/evidence/part5e-5E-20261222.md` (live fetchers OFF by default) |
| 8.4 | Job/internship ingestion, normalization & deduplication | **DONE** | `services/broker/jobs_5e.py` (single+digest parser, `unparsed_job_alert`), `monitor_5f.py`, `connector.py` (alert bypass + backfill), `schema.py` (v14), `/jobs` | `17-part5e-jobs`, `18-part5f-monitor-ask`, `test_job_alerts_pipeline.py` (8/8) | `docs/evidence/part5e-5E-20261222.md`, `docs/PENDING-LIVE-CHECKS.md` |
| 8.5 | Fellowship & other opportunity-type ingestion | **DONE** | `services/broker/part8.py`, `/opportunities` | `test_parts_6_7_8_memory.py`, S2 | `docs/evidence/build-remaining-part8-20261222.md`, `stabilize-20261222.md` |
| 8.6 | Research-opportunity & lab-position ingestion | **DONE** | `services/broker/part8.py`, `/opportunities` | `test_parts_6_7_8_memory.py`, S2 | `docs/evidence/build-remaining-part8-20261222.md`, `stabilize-20261222.md` |
| 8.7 | Eligibility, skills, location, timing & req extraction | **DONE** | `services/broker/jobs_5e.py` (`job_criteria`), `/jobs/<id>` | `17-part5e-jobs` | `docs/evidence/part5e-5E-20261222.md`, `stabilize-20261222.md` |
| 8.8 | Relevance scoring, ranking, explanations (`<=49` cap) | **DONE** | `services/broker/part8.py`, `/opportunities` | `test_parts_6_7_8_memory.py`, S2 | `docs/evidence/build-remaining-part8-20261222.md`, `stabilize-20261222.md` |
| 8.9 | Opportunity tracking, status history & deadlines | **DONE** | `services/broker/part8.py`, `/opportunities/<id>` | `test_parts_6_7_8_memory.py`, S2 | `docs/evidence/build-remaining-part8-20261222.md`, `stabilize-20261222.md` |
| 8.10 | Application readiness checklists (no CV gen) | **DONE** | `services/broker/part8.py`, `/opportunities/<id>` | `test_parts_6_7_8_memory.py`, S2 | `docs/evidence/build-remaining-part8-20261222.md`, `stabilize-20261222.md` |
| 8.11 | Submitted-materials refs & SHA-256 (no letter gen) | **DONE** | `services/broker/part8.py`, `/opportunities/<id>` | `test_parts_6_7_8_memory.py`, S2 | `docs/evidence/build-remaining-part8-20261222.md`, `stabilize-20261222.md` |
| 8.12 | Outcome tracking & feedback loops | **DONE** | `services/broker/part8.py`, `/opportunities/<id>` | `test_parts_6_7_8_memory.py`, S2 | `docs/evidence/build-remaining-part8-20261222.md`, `stabilize-20261222.md` |

### Part 10 — Reliability & Optimization (10)

| Subpart | Scope | Status | Primary Code Path | Test ID / Module | Evidence File |
|---|---|---|---|---|---|
| 10.1 | System health, observability, structured logging | **DONE** | `/home`, `/sync-health`, `scripts/smoke-real.ps1`, `stack.ps1` | `smoke-real.ps1` (8/8) | `docs/OPERATIONS.md`, `stabilize-20261222.md` |
| 10.2 | Automated tests & tiered regression suite | **DONE** | `tests/part1/run-part1-acceptance.ps1`, `docs/TEST-POLICY.md` | `01`–`18` + `tests/unit/*.py` | `docs/evidence/batchH-fast-20261222.md`, `stabilize-20261222.md` |
| 10.3 | Model, prompt, tool & workflow evaluation | **PARTIAL** | `tests/part5f/run-model-bakeoff.ps1`, `/email-eval` | Bake-off harness only | `docs/evidence/part5f-bakeoff-20261222.md` (live run pending) |
| 10.4 | Performance, latency, memory & resource optimization | **PARTIAL** | Batch embedding (`embed-pending`), headers-first sync, `mem_limit`/`pids_limit` | Batch U timing | `docs/evidence/batchU-20261221.md`, `stabilize-20261222.md` |
| 10.5 | Failure handling, retries, idempotency, recovery | **DONE** | `services/broker/reconciler.py`, `part7_ext.py`, `connector.py` | `09`, `17`, S2 restart recovery | `docs/evidence/part2-RA-P3-20261221.md`, `part5e-5E-20261222.md` |
| 10.6 | Backup, restore & disaster-recovery exercises | **PARTIAL** | `scripts/backup-db.ps1`, `register-daily-backup.ps1`, `restore-drill.ps1`, `backup-hermes-data.ps1` | `1.5-BACKUP-RESTORE`, S4 round-trip | `docs/OPERATIONS.md`, `stabilize-20261222.md` (daily task + drill not yet run live) |
| 10.7 | Security review, dependency & image updates, vulns | **PARTIAL** | `services/gmail-{connector,executor}/requirements.txt` (`requests==2.34.2`, `--require-hashes`), `deploy/inference/.env`, `scan-secrets.ps1` | `pip-audit` + `--require-hashes` dry-run | `docs/evidence/part10-vuln-review-20261223.md` (Trivy image scan NOT RUN) |
| 10.8 | Data lifecycle, retention, export & deletion verify | **DONE** | `services/broker/memory.py`, `purge-hermes-sessions.ps1`, `/export` | `12-cascade-eval-restore-phaseC` | `docs/evidence/part3-P3-20261221.md` |
| 10.9 | Controlled upgrades, rollback & compatibility checks | **DONE** | `scripts/preflight-production.ps1`, `rehearse-migration.ps1`, `upgrade-production.ps1` | S4 (`v5->v9->v12`), Batch H cold/warm | `docs/evidence/batchH-20261222.md`, `stabilize-20261222.md` |
| 10.10 | Long-term extensibility, ops review & final acceptance | **NOT BUILT** | `docs/OPERATIONS.md`, `docs/COMPLETION-MATRIX.md` | Final full live acceptance | Pending healthy disk + live acceptance run |

---

## 2. Tally & Every `PARTIAL` / `NOT BUILT` Item (Classified `a` / `b` / `c`)

- **Active total:** **71** (`DONE`: **50**, `PARTIAL`: **20**, `NOT BUILT`: **1**)
- **Classification legend:** **(a)** buildable now in code (all `(a)` slices built 2026-12-23); **(b)** needs only live verification (Docker / model / OAuth / user run); **(c)** partial by design or user decision.
- **Withdrawn (outside 71):** Part 4 (`4.1–4.7`, WhatsApp) and Part 9 (`9.1–9.8`, Research Intelligence) — Amendment 13.

| Subpart | Status | Class | Reason & Exact User Command / Action to Close |
|---|---|---|---|
| `2.8` | **PARTIAL** | **a→b** | Gate 2.0 signed (`DATA-RULES.md` §5, 2026-12-23); code/tool complete. **Close:** label 200 emails (30 important) on `http://127.0.0.1:8787/email-eval` until Gate 2.0 shows `PASS` (or run `python scripts/eval_dataset_tool.py`). |
| `5.3` | **PARTIAL** | **c** | `services/part5-adapters/Dockerfile` + fail-closed `entrypoint.py` built. **Deferred by user decision:** live LinkedIn share adapter stays OFF by default. |
| `5.5` | **PARTIAL** | **a→b** | Live Meta OAuth + `docker exec` publish verified (`17997868440079244`); `:8004` pull loop wired & E2E mock-tested (9/9). **Close (NOT RUN live):** run `.\scripts\setup-secrets.ps1 -OnlyMissing`, `.\scripts\upgrade-production.ps1`, start `careeros-instagram`, approve 1 scheduled post on `/approvals`. |
| `5.7` | **DONE** | **closed** | Closed 2026-12-23: `/v1/draft/generate` + unrelaxed validator + `5.7-DRAFT-EVAL-30` **30/30 PASS (100.0%, att=1)**. |
| `6.1–6.8` | **PARTIAL** (8 items) | **b + c** | All deterministic DB/broker logic (`v12`) and 7 CSRF-protected `/growth` forms built. **Close `(b)`:** run `.\scripts\upgrade-production.ps1` and verify `/growth`. **Deferred `(c)`:** optional LLM suggestions omitted by design (4 GB GPU). |
| `7.4, 7.5, 7.7, 7.8` | **PARTIAL** (4 items) | **b + c** | Deterministic prioritization, templates, typed `CONFIRM`, recovery, and eval built (`v11`). **Close `(b)`:** run `.\scripts\upgrade-production.ps1` and trigger 1 workflow run on `/automation`. **Deferred `(c)`:** optional LLM summaries omitted by design. |
| `8.3` | **PARTIAL** | **c** | `services/part5-adapters/Dockerfile` + fail-closed `entrypoint.py` built. **Deferred by Charter Amendment 12:** live fetchers and optional dummy-account LinkedIn reader stay OFF by default. |
| `10.3` | **PARTIAL** | **b** | Harness built; `5.7-DRAFT-EVAL-30` DONE. **Close:** run `.\tests\part5f\run-model-bakeoff.ps1` after pulling extra models with `ollama pull`. |
| `10.4` | **PARTIAL** | **b** | Resource caps, headers-first sync, and batched embedding built. **Close:** run one live streaming chat on `/assistant` and record TTFT/tok/s (S6 NOT RUN). |
| `10.6` | **PARTIAL** | **b** | Scripts built (`backup-db.ps1` URI bug fixed & verified). **Close:** run `.\scripts\register-daily-backup.ps1 -Action Register` and `.\scripts\restore-drill.ps1`. |
| `10.7` | **PARTIAL** | **a→b** | `requests==2.34.2` pinned (`pip-audit` 0 CVEs). **Close:** run Trivy scan on the 5 pinned base images (`trivy image <ref>`). |
| `10.10` | **NOT BUILT** | **b** | **Close:** run `.\scripts\preflight-production.ps1`, `.\scripts\upgrade-production.ps1`, `.\scripts\backfill-job-alerts.ps1 -Days 30`, then full acceptance `.\tests\part1\run-part1-acceptance.ps1 -Tier full`. |
