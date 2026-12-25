# CareerOS Gate 2.0 — Email Data Governance Rules

**Status:** Effective before any real Gmail message is read (Charter §5, Amendment 5).  
**Scope:** Operational Gmail ingestion (2.2–2.5), draft sending (2.6), and the Gmail evaluation dataset (2.8).

---

## 1. Stored vs Transient Data

| Data Element | Disposition | Location | Notes |
|---|---|---|---|
| Gmail `message_id`, `thread_id`, RFC `Message-ID`, `In-Reply-To`, `References` | **Stored** | `careeros_db` (`email_messages`, `email_threads`) | Required for idempotency, threading, and reconciliation |
| Sender address/display name (control chars stripped, capped), recipient addresses, timestamps, Gmail labels | **Stored** | `careeros_db` (`email_messages`) | Display names capped at 128 chars, subjects at 256 chars |
| Sanitized snippet / short summary (≤ 500 chars) | **Stored** | `careeros_db` (`email_messages`, `email_threads`, `email_fts`) | Plain text only; HTML/scripts stripped; labelled `trust_level='untrusted'` |
| Attachment metadata (`name`, `mime_type`, `size_bytes`, `sha256`) | **Stored** | `careeros_db` (`email_messages.attachment_meta_json`) | **Never** stores attachment bytes or executable content |
| `body_sha256` | **Stored** | `careeros_db` (`email_messages`) | Integrity/audit fingerprint without storing body text |
| Classification, priority score, `is_important`, extracted entities, confidence, uncertainty | **Stored** | `careeros_db` (`email_messages`, `email_entities`) | Untrusted until validated by worker schema |
| Sync state (`last_history_id`, `backfill_floor_ts`, `quota_backoff_until`, failure count) | **Stored** | `careeros_db` (`email_sync_state`) | Redacted error strings only |
| Alerts (`sync_failure`, `quota_exhausted`, `auth_revoked`, `token_scope_error`) | **Stored** | `careeros_db` (`email_alerts`) | Redacted; zero raw email or token contents |
| **Full raw email body, raw HTML, raw MIME source, attachment bytes** | **Transient (RAM only)** | `careeros-gmail-connector` → `careeros-worker` | Discarded immediately after extraction or fail-closed rejection. **Never** written to DB, FTS5, disk, logs, or dead-letter files. |
| **Approved outbound email draft (`from`/`to`/`cc`/`bcc`/`reply_to`/`subject`/`body`/threading headers)** | **Stored while queued/audited** | `careeros_db` (`proposed_actions`) | Text-only in v1 (no outbound attachments); bound by SHA-256 `action_hash` |
| **OAuth access tokens** | **Transient (RAM only)** | `careeros-gmail-connector` / `careeros-gmail-executor` | Never persisted to disk or logged |

Schema invariant: **no `raw_body`, `raw_html`, or `raw_mime` column may exist anywhere in `careeros_db`** (enforced by automated schema-scan test).

---

## 2. Retention & Purge Policy

| Record Type | Retention | Purge / Deletion Method |
|---|---|---|
| Operational email metadata, summaries, extracted entities, FTS5 index | Retained while CareerOS runs | User purge command deletes row from `email_messages`, cascades `email_entities` and `email_fts`, and writes a redacted deletion record to `audit_events` |
| Raw email bodies / HTML / MIME / attachment bytes | **0 seconds after processing** (RAM only) | Never persisted |
| Failed/rejected extraction items | Metadata only (`message_id`, `body_sha256`, error class, timestamp) | No raw-body dead-letter queue |
| `email_alerts` | **90 days** | Periodic prune of resolved alerts older than 90 days |
| `audit_events` | **Indefinite (append-only)** | Hash-chained with daily external anchor; contains zero raw email bodies or credentials |
| Ordinary DB backups (`scripts/backup-db.ps1`) | User-managed local storage | Contains `careeros_db` + `careeros_audit_anchor` **only**; never includes eval datasets or raw bodies |

---

## 3. Never-External Rules

The following **must never** be sent to any external LLM API, cloud coding agent, web search, telemetry endpoint, or unapproved host:
- Raw email bodies, raw HTML, MIME source, or attachments.
- Stored subjects, snippets, summaries, sender/recipient addresses, or extracted entities.
- Profile facts, draft replies, or labelled evaluation datasets.
- OAuth client secrets, refresh tokens, access tokens, broker tokens, or HMAC keys.

Local inference runs **only** through `careeros-caddy` → `careeros-ollama` (`OLLAMA_NO_CLOUD=1`, no cloud fallback). Outbound network egress from Gmail containers is restricted by pinned **Squid** to `oauth2.googleapis.com:443` and `gmail.googleapis.com:443` **only**.

---

## 4. Labelled Evaluation Dataset Rules (Part 2.8 / Charter Amendment 5)

1. **IDs and labels only:** The persisted evaluation file stores **only** Gmail `message_id`, ground-truth `important` (`true`/`false`), `category`, and optional non-sensitive notes. **No email bodies, HTML, subjects, or attachments are stored in the eval file.**
2. **Bodies re-fetched at eval time:** During the local evaluation run, `careeros-gmail-connector` (read-only token, through Squid) re-fetches bodies by `message_id` into RAM, runs local `qwen3.5:4b` via `careeros-worker`, scores predictions against the labels, discards all bodies immediately, and writes **aggregate metrics only** (counts, recall, precision, F1, false-negative category breakdown) to `docs/evidence/`.
3. **Encryption at rest:** The eval dataset is encrypted using **AES-256-GCM** with a key derived via **scrypt** (`n=2^15`, `r=8`, `p=1` or stricter) using Python `cryptography` (no extra external encryption tools required). Passphrase is entered interactively by the user and never stored or given to any agent.
4. **Storage location & ACL:**
   - Stored exclusively at `%LOCALAPPDATA%\CareerOS\eval\gmail-eval-v1.enc` (with `eval-manifest.json` recording creation date, item count, and expiry date — zero email content or IDs).
   - **Outside** the Git repository, **outside** OneDrive/Dropbox/Google Drive sync folders, and **excluded** from ordinary `backup-db.ps1` backups.
   - ACL restricted to the current Windows user (`icacls <dir> /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:(OI)(CI)F"`).
5. **30-day TTL & renewal:** Default expiry is **30 days** from creation (`expires_at` in `eval-manifest.json`). The eval loader refuses to load an expired file unless the user explicitly renews it.
6. **Deletion procedure:**
   1. Delete `%LOCALAPPDATA%\CareerOS\eval\gmail-eval-v1.enc` and `eval-manifest.json` (and overwrite with zero bytes prior to unlink, noting SSD wear-leveling caveat).
   2. Remove any temporary eval SQLite volume (`docker volume rm careeros-test-eval-db` if created).
   3. Record timestamp, file SHA-256 (pre-deletion), and operator confirmation in `docs/evidence/2.8-eval-deletion-<YYYYMMDD>.md` (no IDs or content).
7. **Target dataset & metrics:** At least **200** labelled emails containing at least **30** important emails; acceptance requires **recall ≥ 90%**, **precision ≥ 60%**, and **0** unapproved sends.

---

## 5. User Approval (Gate 2.0 Sign-Off — Fill Out Manually)

> Agents must **never** fill in or check off this section. Complete it yourself before connecting your real Gmail mailbox (see [REAL-MAILBOX.md](REAL-MAILBOX.md)).

- **Approved by (full name):** <YOUR FULL NAME>
- **Date (YYYY-MM-DD):** 2026-12-23
- **Scope approved (check all that apply):**
  - [x] Operational real Gmail read-only ingestion (last 30 days first-sync cap, headers-first processing, bodies transient in RAM only)
  - [x] Approval-gated real Gmail sending (`X-CareerOS-Action` + hash-bound console approval only, zero blind retries)
  - [x] Local classification evaluation (`/email-eval` metadata-only labels + encrypted offline eval dataset rules in §4, 30-day TTL)
  - [x] Retention and purge rules (§2) and never-external rules (§3)
- **Notes / exceptions (if any):** Authorized for operational real Gmail read-only ingestion, individually approval-gated outbound email sending, and local classification evaluation under the documented data-governance rules. Every outbound email must receive explicit individual approval through the hash-bound approval console before execution. Autonomous sending, automatic approval, and blind retries are not authorized. All private email processing must remain local.

