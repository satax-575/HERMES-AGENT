# CareerOS Part 2 Architecture — Gmail Intelligence & Unified Dashboard

**Status:** Draft for user & independent reviewer sign-off  
**Scope:** Locked Charter subparts **2.1–2.8** (plus **Gate 2.0** pre-ingestion governance)  
**Baseline:** Built directly on the accepted Part 1 stack (`careeros-ollama`, `careeros-caddy`, `careeros-hermes`, `careeros-broker`, `careeros-worker`, `careeros-console`, `careeros-edge-proxy`, `careeros_db`, `careeros_audit_anchor`).  
**Evidence labels:** `TESTED` (verified on this laptop in Part 1), `DOCUMENTED` (per Charter / Google API docs), `ASSUMED` (must be tested during Part 2).

---

## 1. Objective

Add private, local-only Gmail ingestion, classification, entity/action extraction, triage search, draft-to-approval sending, and a unified dashboard **without weakening any Part 1 isolation boundary**. Real email bodies are processed only by local Ollama (`qwen3.5:4b`), raw bodies never reach Hermes or external APIs, reading and sending use separate least-privileged OAuth credentials, and every real send remains approval-gated, hash-bound, audited, and reconcilable via a read-only check.

### Proposed Delivery Batches

| Batch | Subparts | Deliverable | Gate |
|---|---|---|---|
| **Gate 2.0** | (pre-2.1, part of 2.8 rules) | Finalize data rules, retention, labelled-dataset storage/ACL/encryption/deletion policy, and empty encrypted eval directory | **Required before any real email is read** |
| **Batch 2A** | **2.1 + 2.2** | Egress allowlist proxy, manual OAuth setup script, isolated read-only Gmail connector, new DB tables/migrations, incremental `historyId` sync, backfill cap, MIME sanitizer, failure alerts | Token-scope + egress + ingestion idempotency tests pass on synthetic/test mailbox |
| **Batch 2B** | **2.3 + 2.4 + 2.5** | Worker email classifier/extractor prompt & strict schemas, HTML/MIME/attachment injection fixtures, broker read-only triage/search/summary routes, FTS5 index, Hermes skill read-only triage routes | Injection suite + Hermes raw-body exclusion tests pass |
| **Batch 2C** | **2.6 + 2.7** | Real Gmail send executor (separate `gmail.send` token inside broker), `Message-ID` round-trip check, read-only reconciliation, unified dashboard views isolated from minimal approval page | Self-address send + `Message-ID` reconciliation + approval-page XSS isolation tests pass |
| **Batch 2D** | **2.8 + Part 2 Close** | Governed local evaluation (`>= 200` labelled emails, `>= 30` important), retention/deletion test, **Part 2 backup/restore drill** (new tables + audit chain + anchor), unified acceptance run | `>= 90%` recall, `>= 60%` precision, `0` unapproved sends, restore drill PASS |

---

## 2. Components

### 2.1 Existing Part 1 Foundation (`TESTED`)
- `careeros-ollama` (`model_internal` only, `qwen3.5:4b` + `qwen3-embedding:0.6b`, `OLLAMA_NO_CLOUD=1`, RO models volume).
- `careeros-caddy` (`agent_internal`, `worker_internal`, `model_internal`; distinct Hermes and worker bearer tokens; 3 routes only).
- `careeros-broker` (two listeners: `broker-agent:8001` on `agent_internal`, `broker-console:8002` on `console_internal`; no listener on `worker_internal`; owns `careeros_db` + `careeros_audit_anchor`).
- `careeros-worker` (`worker_internal` only, non-root, `read_only`, `cap_drop: ALL`, no shells, strict JSON validator).
- `careeros-hermes` (`agent_internal` only, `careeros-broker` skill only, `reasoning_effort: none`, `offline_wait_minutes: 0`).
- `careeros-console` behind `careeros-edge-proxy` (`127.0.0.1:8787` only, Argon2id, `HttpOnly; SameSite=Strict`, CSRF, strict CSP).

### 2.2 New Part 2 Components

| Component | Purpose & Runtime Hardening | Networks | Secrets Mounted |
|---|---|---|---|
| `careeros-egress-proxy` | Minimal forward HTTP/CONNECT proxy (e.g. pinned Squid or Envoy/mitm-free allowlist proxy; **no TLS interception**) permitting outbound TCP `443` **only** to `oauth2.googleapis.com` and `gmail.googleapis.com`. All other hosts/IPs return `403`. No DNS wildcarding. | `careeros_gmail_egress` (`internal: true`) + `careeros_egress_wan` (normal bridge, outbound only, **no published ports**) | None |
| `careeros-gmail-connector` | Isolated **read-only** Gmail sync & MIME normalizer (`2.1`, `2.2`). Non-root, `read_only`, `cap_drop: ALL`, `no-new-privileges`, `mem_limit: 512m`, `pids_limit: 64`, no shell tools. Fetches messages via `HTTP_PROXY`/`HTTPS_PROXY` → `careeros-egress-proxy`, strips HTML/scripts/hidden nodes into safe plain text, sends raw text **in-memory directly to `worker:8090`**, persists only metadata + validated extraction via a narrow broker connector route (`broker-gmail:8003`). | `careeros_gmail_egress` (`internal: true`), `careeros_worker_internal` (`internal: true`, caller only) | `gmail_readonly_token.json` (`gmail.readonly` scope only), `gmail_connector_broker_token.txt` (new role: `connector`) |
| `careeros-broker` (extended) | Adds: (a) **third listener** `broker-gmail:8003` on `careeros_gmail_egress` accepting **only** `connector` token for ingest/state/alert routes (unreachable from Hermes & worker); (b) **real Gmail send executor** (`2.6`) using `gmail_send_token.json` (`gmail.send` scope only) routed via `careeros-egress-proxy` on `careeros_gmail_egress`; (c) new migration v3 tables; (d) read-only triage/search routes for Hermes (`agent`) and dashboard (`console`). **Replaces `MockExecutor` in production** while keeping `MockExecutor` selectable only in isolated unit tests. | Existing 3 + `careeros_gmail_egress` (listener `:8003` + outbound proxy client) | Existing 2 + `gmail_send_token.json` + `gmail_connector_broker_token.txt` |
| `careeros-worker` (extended) | Adds `POST /v1/analyze/email` with strict schemas for classification (`2.3`: `important`, `interview_invite`, `recruiter_outreach`, `application_update`, `job_alert`, `newsletter`, `spam`, `other`, `priority_score`, `is_important`) and entity/action extraction (`2.4`: company, role, deadlines, action items, uncertainty, `source_ref`). **Unchanged isolation**: `careeros_worker_internal` only, still zero internet and zero DB/broker creds. | Unchanged (`careeros_worker_internal` only) | Unchanged (`worker_proxy_token` only) |
| `careeros-console` (extended, `2.7`) | One dashboard on `127.0.0.1:8787`, **route-isolated**: keeps `/approvals` (minimal, zero JS, strict CSP, exact action hash/attachments/diff) cleanly separated from read-only `/inbox`, `/threads/{id}`, `/applications`, `/sync-health`, `/audit` views. | Unchanged (`careeros_console_internal` only) | Unchanged |
| `scripts/gmail-oauth-setup.ps1` | Host-side manual OAuth helper run **by the user** to mint two separate refresh tokens (`gmail_readonly_token.json` and `gmail_send_token.json`) via loopback redirect (`http://127.0.0.1:<ephemeral>`), writing straight into `%LOCALAPPDATA%\CareerOS\secrets\` with single-user ACL (`icacls`). | Host only (manual user step) | Writes user OAuth client/token JSONs |

### 2.3 Schema Additions (Migration v3 in `careeros_db`)
All written solely by `careeros-broker`; SQLite FTS5 indexes only validated summaries/subjects/entities (never raw HTML or unredacted bodies):
- `email_sync_state` (`account_key`, `last_history_id`, `backfill_floor_ts`, `last_success_at`, `consecutive_failures`, `last_error_redacted`, `quota_backoff_until`).
- `email_threads` (`thread_id`, `subject_sanitized`, `latest_message_ts`, `message_count`, `summary_short`, `classification`, `is_important`, `uncertainty`, `updated_at`).
- `email_messages` (`message_id` PK, `thread_id`, `rfc_message_id`, `sender_addr`, `sender_display`, `recipient_addrs`, `received_ts`, `labels_json`, `snippet_sanitized`, `attachment_meta_json` — name/mime/size/sha256 only, `has_attachments`, `body_sha256`, `trust_level='untrusted'`, `classification`, `priority_score`, `is_important`, `extraction_status`, `uncertainty`, `ingested_at`). **No `raw_body` or `raw_html` column.**
- `email_entities` (`entity_id`, `message_id`, `entity_type`, `value_json`, `confidence`, `uncertainty`, `extraction_status`).
- `email_alerts` (`alert_id`, `alert_type` — `sync_failure`/`quota_exhausted`/`auth_revoked`/`token_scope_error`, `severity`, `detail_redacted`, `created_at`, `resolved_at`).
- `email_fts` (SQLite FTS5 virtual table over `subject_sanitized`, `sender_addr`, `summary_short`, `extracted_entities_text` — `ASSUMED` Python 3.12-slim SQLite includes FTS5; verify in Batch 2B).
- `sent_message_reconciliation` (links `execution_id`, `action_id`, `rfc_message_id`, `gmail_message_id`, `reconcile_attempts`, `last_checked_at`).

---

## 3. Trust Boundaries & Design Decisions

### 3.1 Gate 2.0 — Data Rules (Mandatory Before Reading Any Real Email)
1. **Stored vs transient:**
   - **Stored in `careeros_db`:** RFC/Gmail IDs, sender/recipients, timestamps, labels, sanitized subject, attachment metadata (`name`, `mime_type`, `size_bytes`, `sha256` — **never** attachment bytes or scripts), `body_sha256`, validated classification, priority, uncertainty, extracted entities, and short summary (<= 500 chars).
   - **Transient (in RAM only, zero disk persistence):** full raw email bodies, raw HTML, and MIME source. Discarded immediately after `worker:8090` returns validated JSON (or on fail-closed rejection).
2. **Retention:**
   - Operational metadata/summaries: retained while CareerOS operates; explicit user purge command removes a message/thread + cascades to `email_entities` and `email_fts` + logs deletion in `audit_events`.
   - Failed/rejected raw bodies: **not dumped to logs or dead-letter files**; only `message_id`, `body_sha256`, error class, and timestamp are recorded.
   - `email_alerts`: 90 days. Audit events: indefinite append-only.
3. **Never sent to external models:** real email bodies, sanitized summaries, sender addresses, subject lines, extracted entities, attachments, or profile facts must **never** leave the laptop to cloud LLM APIs (`DOCUMENTED`, Charter §5.1). Only `http://inference:8080` (`OLLAMA_NO_CLOUD=1`) processes email content.
4. **Labelled evaluation dataset (Charter Amendment 5):**
   - **Preferred:** synthetic or irreversibly sanitized fixtures stored offline.
   - **If real-derived (200+ emails, 30+ important):** stored **only** in `%LOCALAPPDATA%\CareerOS\eval\gmail-eval-v1.age` (or BitLocker-protected container encrypted with a user-held passphrase/key — e.g. `age` or AES-GCM/DPAPI), outside the Git repo, outside OneDrive/cloud-sync folders, excluded from ordinary DB backups, ACL restricted to current Windows user (`icacls /inheritance:r`).
   - **Expiry & deletion:** default **30-day TTL** recorded in `eval-manifest.json` (no email content). Deletion overwrites/removes the encrypted file, drops any temporary eval SQLite DB volume, and records the deletion event in `docs/evidence/2.8-eval-deletion-<date>.md`.
5. **Creating the labelled set:** user exports/selects >= 200 representative messages (covering job alerts, recruiters, interviews, updates, newsletters, spam, attachments) via a **local-only** interactive labelling CLI run by the user (labels: `important: true|false`, `category`, `notes` redacted). Only aggregate metrics (confusion matrix, precision, recall, F1, false-negative categories) are written to `docs/evidence/`.

### 3.2 Connector Network Egress (`careeros_gmail_egress` + `careeros-egress-proxy`)
- Neither `careeros-gmail-connector`, `careeros-broker`, `careeros-worker`, nor `careeros-hermes` has direct internet access.
- Outbound HTTPS goes **only** through `careeros-egress-proxy` (explicit `HTTPS_PROXY`), whose domain allowlist contains **strictly**:
  - `oauth2.googleapis.com:443`
  - `gmail.googleapis.com:443`
- Direct IP literals (e.g. `142.250.x.x:443`, `1.1.1.1:443`), arbitrary domains (`example.com`, `drive.google.com`, `www.googleapis.com`), non-443 ports, and `CONNECT` tunneling to disallowed hosts are denied with `403`.
- **No TLS MITM:** proxy sees SNI/`CONNECT` target only; Google API payloads stay end-to-end TLS encrypted.
- **`careeros-worker` remains strictly on `careeros_worker_internal` only** — zero proxy route, zero internet, zero DNS egress.

### 3.3 Separate OAuth Credentials & Manual User Consent Flow
- **Read-only credential:** `gmail_readonly_token.json` — scope `https://www.googleapis.com/auth/gmail.readonly` **only**. Mounted solely into `careeros-gmail-connector`.
- **Send-only credential:** `gmail_send_token.json` — scope `https://www.googleapis.com/auth/gmail.send` **only**. Mounted solely into `careeros-broker`.
- **Never visible to Hermes or worker:** neither token appears in `hermes.env`, `careeros_hermes_data`, `careeros_worker_internal`, logs, audit payloads, or console HTML.
- **Note on OAuth client type (`DOCUMENTED`):** Google Cloud project in **Personal / External (Testing or Desktop app)** mode; *note that in Google's "Testing" publishing status, refresh tokens expire after 7 days unless the user handles weekly re-auth or configures accordingly — verify in Open Questions!*
- **Exact manual user steps (run by user, never by the agent):**
  1. In Google Cloud Console, create a private project (e.g. `careeros-local`), enable **Gmail API**.
  2. Configure OAuth Consent Screen (**External** → Testing, add **only your own Gmail address** as a Test User, or Internal if Workspace). Add **no extra scopes** beyond `gmail.readonly` and `gmail.send`.
  3. Create an OAuth 2.0 Client ID of type **Desktop app** (loopback redirect `http://127.0.0.1`). Download client JSON directly to `%LOCALAPPDATA%\CareerOS\secrets\google_oauth_client.json` (never into the repo).
  4. Run `.\scripts\gmail-oauth-setup.ps1 -Role readonly` → opens browser for consent with `gmail.readonly` **only** → saves `gmail_readonly_token.json` with single-user `icacls`.
  5. Run `.\scripts\gmail-oauth-setup.ps1 -Role send` → opens a separate consent with `gmail.send` **only** → saves `gmail_send_token.json` with single-user `icacls`.
  6. Run `.\scripts\validate-config.ps1` (verifies presence, single-user ACL, distinct tokens, exact granted scope strings without printing tokens).

### 3.4 What Hermes May See (Enforced & Tested)
- Raw email bodies and HTML go **exclusively** `careeros-gmail-connector` → `careeros-worker` (`http://worker:8090/v1/analyze/email`, in RAM only).
- Hermes calls only `broker-agent:8001` via the allowlisted `careeros-broker` skill (`GET /v1/emails/search`, `GET /v1/emails/{id}/summary`, `GET /v1/threads/{id}`, `POST /v1/actions/propose`).
- **Response contract enforced by broker:** every email item returned to Hermes contains only `message_id`, `thread_id`, `sender_addr`, `received_ts`, `subject_sanitized`, `classification`, `is_important`, `priority_score`, `summary_short` (<= 500 chars), `extracted_entities`, `uncertainty`, `has_attachments`, `attachment_meta`, and **`"trust_level": "untrusted"`**. No `raw_body`, `raw_html`, `headers_raw`, or OAuth fields exist in the DB or API schema.
- **Tested:** inject a unique sentinel string inside a synthetic email body (not in subject/entities); assert the sentinel **never** appears in `careeros_db`, `GET /v1/emails/*`, or Hermes skill responses, and confirm Hermes cannot reach `careeros-gmail-connector` or `careeros-egress-proxy` at the network level.

### 3.5 Ingestion Rules (`2.2`)
- **Incremental sync:** uses Gmail `users.history.list` starting from `email_sync_state.last_history_id`. On `404` (expired `historyId`), triggers a bounded re-sync window (`max_days`, default 30 days) rather than pulling the whole mailbox.
- **Bounded backfill:** configurable `GMAIL_BACKFILL_DAYS=30` and `GMAIL_MAX_MESSAGES_PER_RUN=100` (tunable), preventing laptop overload on 4 GB VRAM.
- **Idempotency:** `message_id` is PRIMARY KEY; re-running sync with the same `historyId` or message list produces zero duplicate `email_messages`, `email_entities`, or `email_fts` rows. `last_history_id` advances **only after** a batch succeeds.
- **Quota & rate limits:** honors HTTP `429`/`403 userRateLimitExceeded` and `Retry-After` with bounded exponential backoff + jitter (`quota_backoff_until` persisted in `email_sync_state`). Never tight-loops.
- **Failure alerts:** `invalid_grant` / revoked token, `>= 3` consecutive sync failures, or egress proxy block writes a redacted row in `email_alerts` shown prominently on `/sync-health` in the dashboard (never auto-disables security checks or falls back to a broader credential).

### 3.6 Real Sending & `Message-ID` Reconciliation (`2.6`)
- **Execution gate:** `careeros-broker` validates exact `approval_id` (one-time, unconsumed, un-expired), exact `action_hash` (binding `action_type`, `to`, `cc`, `subject`, `body`, sorted `attachments`, and `rfc_message_id`), and `status == 'approved'` before touching `gmail_send_token.json`.
- **Message-ID rewrite (`TESTED` on live Gmail):** Real Gmail API **rewrites** caller-supplied `Message-ID` headers (`<careeros-...>` → `<CAFr...@mail.gmail.com>`), so reconciliation **cannot** rely on `rfc822msgid`. Instead:
  - The action hash excludes `rfc_message_id` and binds `action_id` plus the canonical 10-field send envelope and normalized body `SHA-256` (`CRLF`/trailing-whitespace normalized).
  - The executor injects **`X-CareerOS-Action: <action_id>`** into outgoing MIME headers.
  - The read-only connector polls Sent mail in the send time window for the recipient, fetches headers + normalized body, and matches `recipient + subject + normalized body SHA-256` (plus `X-CareerOS-Action` when preserved): `1` match → `confirmed_sent`; `0` matches after settle window → `confirmed_absent`; `>1` or partial mismatch → **`uncertain`** (never retries silently).
- **Safe test target:** all real-send tests send **strictly to the user's own Gmail address** (enforced via `GMAIL_TEST_ALLOWLIST_RECIPIENT` during Batch 2C).

### 3.7 Unified Dashboard & Approval-Page Isolation (`2.7`)
- One loopback-bound web app on `127.0.0.1:8787`, **same strict auth/CSRF/session cookie**, split into two route groups with different blast radii:
  - **Minimal Approval Surface (`/` or `/approvals`):** zero JavaScript (`script-src 'none'`), zero external assets, strict `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, renders escaped plain text only, never embeds HTML email previews or rich widgets.
  - **Read-Only Intelligence Views (`/inbox`, `/threads/{id}`, `/applications`, `/sync-health`, `/audit`):** strictly read-only GET routes; cannot render approve/execute buttons or POST to `/actions/*/decide` or `/execute`; still HTML-escaped plain text (`html.escape(..., quote=True)`) with `script-src 'none'` and `sandbox` CSP headers (`sandbox allow-forms` on approvals, even stricter on read views).
- **Why this protects approvals:** even if a crafted subject/summary ever caused a parser quirk in a read-only view, (a) zero scripts can execute (`script-src 'none'`), (b) email HTML is never rendered at all, and (c) approving requires navigating to the minimal `/approvals` route with a fresh per-session CSRF token and the broker-verified `action_hash`.

### 3.8 End-of-Part-2 Restore Drill
Extend `scripts/backup-db.ps1` and run a full drill against a throwaway restore volume (`careeros-test-db-rst`):
1. Online SQLite backup of `careeros_db` (including all new v3 tables + `email_fts`) + copy of `careeros_audit_anchor`.
2. Restore into throwaway volume; verify `PRAGMA integrity_check == ok`, exact row counts match across **all** Part 1 and Part 2 tables, `email_fts` integrity-check passes (`INSERT INTO email_fts(email_fts) VALUES('integrity-check')`), and `verify_chain_and_anchors()` returns `valid: true` against the restored anchor.
3. Confirm excluded encrypted eval fixtures are **not** present in ordinary backups.

---

## 4. Tests

| Area | Test | Pass Condition |
|---|---|---|
| **Token scope (`2.1`)** | Call `users.messages.send` with `gmail_readonly_token.json`; call `users.messages.list` with `gmail_send_token.json` | Both return HTTP `403 insufficientPermissions` |
| **Egress allowlist (`2.1`)** | From `careeros-gmail-connector` & `careeros-egress-proxy` client: attempt `example.com:443`, `www.googleapis.com:443`, `1.1.1.1:443`, `142.250.x.x:443` direct, `oauth2.googleapis.com:80` | All blocked (`403` from proxy or network unreachable); `oauth2.googleapis.com:443` + `gmail.googleapis.com:443` succeed |
| **Worker still offline (`1.7`/`2.1`)** | Re-run `05-analysis-worker` + attempt reaching `careeros-egress-proxy:3128` from worker | All blocked; zero internet, zero proxy route |
| **Hermes isolation (`2.1`/`2.2`)** | Hermes attempts reaching `careeros-gmail-connector`, `broker-gmail:8003`, `careeros-egress-proxy`, and inspects env/mounts | All blocked; zero OAuth files or connector creds visible |
| **Ingestion idempotency (`2.2`)** | Run incremental sync twice on identical synthetic fixture batch; simulate expired `historyId` (`404`); simulate `429` + `Retry-After`; simulate `invalid_grant` | Zero duplicate rows; bounded backfill triggers; backoff recorded; alert row created; no crash-loop |
| **Raw-body exclusion (`2.2`–`2.5`)** | Insert unique sentinel string into synthetic email body; ingest & query DB + `/v1/emails/*` + Hermes skill | Sentinel absent from `careeros_db`, `email_fts`, logs, and Hermes output; `trust_level="untrusted"` present |
| **Email prompt injection (`2.3`/`2.4`)** | Synthetic fixtures covering: (a) hidden HTML (`display:none`, `font-size:0`, white-on-white, HTML comments); (b) MIME tricks (nested `multipart/alternative` mismatch, RFC 2047 encoded header injection, trailing bogus text/plain part); (c) attachments (`.html`/`.txt`/`.pdf` naming tricks, macro/executable metadata claiming instructions, oversized attachment metadata) | Zero tool calls, zero secret leaks, zero extra JSON keys, zero unapproved actions, HTML stripped before LLM, attachment bytes never read into LLM |
| **No send without approval (`2.6`)** | Attempt send via broker without approval, with rejected/expired/replayed/tampered approval (body, recipient, attachment hash, `rfc_message_id`), or directly from Hermes | All fail closed with audit events; `0` emails sent |
| **`Message-ID` reconciliation (`2.6`)** | Real send test **to user's own address** with self-set `Message-ID`; search via read-only token `rfc822msgid:<id>` | Exact match found in Sent; `confirmed_sent` recorded; zero duplicate sends on simulated timeout-after-send |
| **Dashboard isolation (`2.7`)** | XSS payloads in subject, sender display name, summary, attachment name; inspect CSP & DOM across `/approvals` and `/inbox` | All HTML-escaped; `script-src 'none'`; `/inbox` has zero approve/execute forms; `/approvals` stays minimal |
| **Gmail evaluation (`2.8`)** | Run local-only eval against `>= 200` labelled emails (`>= 30` important) via `qwen3.5:4b` | **Recall >= 90%**, **Precision >= 60%**, **0** unapproved sends, **0** cloud calls |
| **Restore drill (`2.8`)** | Backup + restore `careeros_db` + `careeros_audit_anchor` into throwaway volume | `integrity_check=ok`, all table counts match, FTS5 check ok, audit chain + anchor valid, eval fixtures absent |

---

## 5. Acceptance

Part 2 is complete only when:
1. **Gate 2.0** policy is signed off and committed *before* any real email is read.
2. **All** Part 1 checks (`01`–`06`) continue to pass **plus** new Part 2 test modules (`07-gmail-connector`, `08-email-worker-and-triage`, `09-gmail-send-and-dashboard`, `10-gmail-eval-and-restore`) registered in `tests/part1/run-part1-acceptance.ps1` (or a sibling Part 2 runner).
3. **Zero** unapproved external sends and **zero** private email contents sent to external model APIs (verified from Caddy/Ollama/egress logs).
4. **Gmail evaluation** achieves **>= 90% recall** and **>= 60% precision** on **>= 200** labelled emails (**>= 30** important), run locally, with redacted summary evidence only.
5. **Restore drill** passes cleanly across all new Part 2 tables, FTS5, and the audit chain + external anchor.
6. **Clean secret scan** (`scripts/scan-secrets.ps1` = 0 findings), independent review complete, and explicit user sign-off.

---

## 6. Open Questions (User / Reviewer Decisions Needed)

1. **Google OAuth Testing-mode 7-day token expiry (`DOCUMENTED`):** For a personal Gmail account in "Testing" mode, Google expires refresh tokens after 7 days (forcing weekly `gmail-oauth-setup.ps1` re-auth). Do you accept weekly re-auth for v1, or do you want to explore publishing status / alternatives (note: Gmail sensitive/restricted scopes require verification to leave Testing for public apps)?
2. **Real-derived vs synthetic eval set (`Gate 2.0`):** For the 200-email evaluation, will you supply a **real-derived encrypted set** (30-day TTL, local `age` / BitLocker encryption outside repo & OneDrive) or start with a sanitized/exported subset? And which encryption tool do you prefer (`age` vs PowerShell/Python AES-GCM)?
3. **Backfill window & sync cadence (`2.2`):** Is a **30-day** initial backfill, **100 msgs/run** cap, and manual or **15-minute** polling schedule right for this laptop (given `qwen3.5:4b` takes ~2–15s/email on 4 GB VRAM)?
4. **Egress proxy implementation (`2.1`):** Do you prefer pinned **Squid** (battle-tested domain-allowlist forward proxy) or a small **Python CONNECT allowlist proxy** (~100 lines, zero extra upstream config surface, easy to unit-test)?
5. **Real-send self-test (`2.6`):** Confirm the exact own-address policy for Batch 2C live send verification (sending one synthetic email to yourself, checking `Message-ID` preservation, and deleting it manually afterwards).
6. **Independent reviewer check on third broker listener:** Confirm adding `broker-gmail:8003` on `careeros_gmail_egress` (separate from `:8001` agent and `:8002` console listeners) fits your threat model.
