# Pending Live Checks (Run Later When Disk Fault Is Resolved & Docker Is Healthy)

> **No Docker, no container builds, and no live model calls were run during the code-only Part 8 / Part 7 / Part 6 build.**
> When the laptop is healthy, run these checks one stack at a time using dummy secrets under `.tmp\` and throwaway `careeros_test_*` volumes before upgrading production.

## 1. Migration Check (`v14`)
- Run `.\scripts\setup-secrets.ps1 -OnlyMissing` (creates `instagram_adapter_broker_token.txt` only; never touches existing secrets or `memory_tombstone_key.txt`).
- Run `.\scripts\rehearse-migration.ps1` (defaults to `-ExpectedHead 14`) against a disposable COPY of `careeros_db`.
- Run `.\scripts\preflight-production.ps1` (defaults to `-ExpectedHead 14`) and then `.\scripts\upgrade-production.ps1` (rebuilds images, migrates DB to `v14`, creates `careeros_instagram_exec_internal`, starts zero adapters).

## 2. New Pages & Routes (Expect `200` Logged In, `303 -> /login` Logged Out, Zero `500`, Zero Tracebacks)
| Page / Route | Seeded DB | Empty DB | CSP Check |
|---|---|---|---|
| `/home`, `/jobs`, `/jobs/<id>`, `/job-preferences` | Pending live | Pending live | `script-src 'none'` |
| `/tasks`, `/tasks/today`, `/tasks/upcoming`, `/tasks/overdue`, `/tasks/calendar` | Pending live | Pending live | `script-src 'none'` |
| `/assistant`, `/api/assistant/stream`, `/api/assistant/cancel` | Pending live | Pending live | `script-src 'self'` strictly on `/assistant` only |
| `/instagram` (Layer A: honest "Manual mode (API not connected)", ideas, hashtag sets, calendar, checklist draft form, manually published list) | Pending live | Pending live | `script-src 'none'` |
| `/instagram/drafts/<id>/pack` & `/instagram/drafts/<id>/pack.txt` (Post Pack read-only caption, plain-text download, mark-posted form) | Pending live | Pending live | `script-src 'none'` |
| `/settings`, `/monitor`, `/ask` | Pending live | Pending live | `script-src 'none'` |
| `/opportunities` + `POST /opportunities/create` (Part 8, v10) | Pending live | Pending live | `script-src 'none'` |
| `/opportunities/<id>` + status / checklist toggle / material ref / outcome forms (Part 8, v10) | Pending live | Pending live | `script-src 'none'` |
| `/automation` + create template / enable toggle / typed `CONFIRM` run (Part 7, v11) | Pending live | Pending live | `script-src 'none'` |
| `/growth` + goal / practice / curriculum / project / skill-link / target-role / review forms (Part 6, v12) | Pending live | Pending live | `script-src 'none'` |

## 3. Security & Isolation Checks
- Verify Hermes (`agent` role) and `careeros-chat` (`chat` role) receive **HTTP `403`** on `/v1/console/opportunities*`, `/v1/console/automation*`, `/v1/console/growth*`, `/v1/console/tasks*` (except Hermes `GET /v1/tasks` & `POST /v1/tasks/propose`).
- Verify `careeros-chat` network isolation (no internet, no DB/audit/approval access, Caddy token limited to chat completions + embeddings).
- Verify workflow Run refuses missing/incorrect `operator_confirmation` with HTTP `422`, and stores `operator_confirmation:CONFIRM` honestly (labelled as operator-typed confirmation, not a cryptographic hash-bound approval).
- Verify XSS probes in opportunity title/institution/eligibility/material label/feedback, workflow name/description, learning goal/curriculum title/inert URL, project title/description, skill link evidence, target role title, and growth review summary render strictly escaped.
- Verify Hermes protected files (`SOUL.md`, `config.yaml`, `skills/careeros-broker`) were **unchanged** by this code-only build and pass `scripts/check-hermes-data-integrity.ps1`.
- Verify live single SSE chat request through `edge-proxy -> console -> chat -> caddy -> ollama` (TTFT, tok/s, incremental flush, `409 model_busy`, cancel releases GPU slot).
- Verify optional Instagram real-mode connection check after user runs `scripts/instagram-oauth-setup.ps1`.

## 4. Pending Part 10 & 2.8 Items (Require Docker / Models / User)
- Model bake-off (`tests/part5f/run-model-bakeoff.ps1`) for extra models not yet pulled (`qwen3.5:4b` & `qwen3-embedding:0.6b` already verified; `5.7-DRAFT-EVAL-30` **DONE 30/30** — see `docs/evidence/5.7-draft-eval-30-20261223.md`).
- Rebuild `careeros-gmail-connector:local` and `careeros-gmail-executor:local` to pick up `requests==2.34.2` (`CVE-2024-47081`, `CVE-2026-25645` fixed in `requirements.txt`, `--require-hashes` dry-run passed), and run Trivy on all 5 pinned base images.
- Rebuild `careeros-broker:local`, `careeros-console:local`, and `careeros-gmail-connector:local` to pick up `/email-eval`, `email_eval.py`, 30-day first-sync cap, and headers-first sync; verify `/email-eval` (`script-src 'none'`, CSRF save/clear, XSS escaping).
- User ops: register daily backup (`.\scripts\register-daily-backup.ps1 -Action Register`), run `.\scripts\restore-drill.ps1`, fill out `docs/DATA-RULES.md` §5, and follow `docs/REAL-MAILBOX.md` for live Gmail + 200-email evaluation (or `scripts/eval_dataset_tool.py` for AES-256-GCM offline ID-only eval files).
- **Mailbox identity (`v13`, NOT RUN live):** Run `.\scripts\check-gmail-accounts.ps1`, recreate updated `broker`/`console`/`gmail-connector`/`gmail-executor` containers, dry-run and execute `.\scripts\reset-mailbox.ps1` (backs up & verifies first, binds `mailbox_email`, clears `last_history_id`, purges stale throwaway rows with HMAC tombstones), and trigger `connector.py --once`.
- **Job-alert pipeline (`v14`, NOT RUN live):** After `upgrade-production.ps1`, run `.\scripts\diagnose-job-alert.ps1 -MessageId "<real-alert-id>"` (counts only, never content), then `.\scripts\backfill-job-alerts.ps1 -Days 30` and verify `/jobs` and `/monitor` (plus confirm `contacts` stayed unchanged and no raw bodies were stored).
- **Instagram Layer B automated pull loop (`:8004`, NOT RUN live):** After `setup-secrets.ps1 -OnlyMissing` and `upgrade-production.ps1`, start `-p careeros-instagram` (`docs/INSTAGRAM-USER-STEPS.md`), switch `/settings` to `real` + ON, approve 1 scheduled JPEG post on `/approvals`, and verify `/instagram` **Recent Automated Publish Runs**. (Manual `docker exec` live publish already **PASS**: media ID `17997868440079244`.)
- **Console visual polish (NOT RUN live in browser):** Rebuild/redeploy `careeros-console` via `upgrade-production.ps1` and verify light + dark themes in browser.
- **Final live end-to-end acceptance pass (`10.10`, NOT RUN):** `.\tests\part1\run-part1-acceptance.ps1 -Tier full` + Trivy base-image scan + `.\scripts\register-daily-backup.ps1 -Action Register` + `.\scripts\restore-drill.ps1`.
