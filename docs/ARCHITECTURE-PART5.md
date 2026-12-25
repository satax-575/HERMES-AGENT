# Part 5 Architecture: Networking & Content (Subparts 5.1-5.7, 5E, 5F)

> **Status:** Implemented against mocks (migrations v6–v8). Built on the Part 1–3 stack (broker listeners `:8001/:8002/:8003`, worker `:8090`, console, Caddy, Gmail Squid egress). Part 4 (WhatsApp) and Part 9 (Research Intelligence) are **WITHDRAWN** (Charter Amendment 13, 2026-12-22; total subparts = 71). Part 7 (reminders) is out of scope. No CV, resume, or cover-letter features (Charter Amendment 7; `8.10/8.11`).

## 1. Objective

Deliver local-first networking and content workflows (`5.1-5.7`, `DOCUMENTED`, Charter lines 124-132): confirmed contact records with provenance, grounded outreach/follow-up/post drafts using only `qwen3.5:4b` via the existing worker, broker-enforced outbound rate/cooldown caps, LinkedIn alert-email parsing plus drafts (and an optional mock-only official post adapter), Instagram drafts/calendar only, and a deterministic evaluation harness. Follow-ups reuse the Part 3 `commitments` table (`DOCUMENTED`, Charter Amendment 6, line 616).

## 2. Components

| Component | Role in Part 5 | Status / Change |
|---|---|---|
| **Broker** (`services/broker`) | Owns migration v6, contact/draft/calendar/cap state, deterministic grounding validator, LinkedIn alert parser storage, `BEGIN IMMEDIATE` send/post caps, broker-side publish dispatcher thread, HMAC order signing | Existing container, extended |
| **Worker** (`services/worker`) | Runs `qwen3.5:4b` for `/v1/draft/generate` (structured JSON segments + citations) and `/v1/analyze/linkedin_alert` (transient untrusted alert extraction). Zero DB, zero internet | Existing container, 2 new routes |
| **Console** (`services/console`) | Adds `/contacts` (5A), `/drafts` (5B), `/calendar` (5C) behind existing Argon2id, CSRF, strict CSP (`script-src 'none'`), and `html.escape(..., quote=True)` (`DOCUMENTED`, `services/console/console.py:47-55`) | Existing container, 3 new views |
| **Hermes** (`careeros-hermes`) | Reads redacted contact summaries and proposes drafts only for confirmed `contact_id` (`:8001`). **No** `POST /v1/contacts/candidates` route. No DB access, no new tokens, no outbound adapter access | Unchanged trust boundary |
| **Gmail Connector / Executor** | Feeds header-only contact candidates (`From`, `To`, `Cc`, `List-Unsubscribe`) and transient LinkedIn alert emails into broker `:8003`; executes approved `send_email` (text-only, 32 KB cap, `DOCUMENTED`, `validation.py:130-145`) | Minimal `Cc` header addition; executor unchanged |
| **LinkedIn Adapter** (optional, **OFF by default**) | `careeros-linkedin-executor`: separate compose file/profile (never started by default stack or upgrade), internal network `careeros_linkedin_exec_internal`, own Squid (`api.linkedin.com:443`, `www.linkedin.com:443`, `ASSUMED` host list in config), own secrets & HMAC key | Mock-only in v1 |
| **Instagram Adapter** (optional, **OFF by default**) | `careeros-instagram-executor`: separate compose file/profile (never started by default stack or upgrade), internal network `careeros_instagram_exec_internal`, own Squid (`graph.facebook.com:443`, `graph.instagram.com:443`, `rupload.facebook.com:443`), own secrets & HMAC key, gated by env flag AND DB kill switch | Mock-only in v1; loopback media-staging interface |

## 3. Verified Baseline vs. New Work

- `DOCUMENTED` (`services/broker/schema.py:12-390`): Schema is v5 (`profile_facts`, `provenance_records`, `proposed_actions`, `approvals`, `action_executions`, `commitments`, `knowledge_items`, `embeddings`, `memory_deletion_tombstones`, `deletion_cascades`). `email_alerts` (`schema.py:211-219`) stores operational sync errors only and is **not** reused for LinkedIn alerts.
- `DOCUMENTED` (`services/broker/validation.py:52-54, 211-222`): `ALLOWED_ACTION_TYPES` already contains `send_email`, `send_message`, `publish_post`. `send_email` is text-only with a 32 KB cap and a 10-field canonical envelope bound into `action_hash` (excluding `rfc_message_id`, rewritten by Gmail, `TESTED` in Part 2 Step 0).
- `DOCUMENTED` (`services/broker/server.py:67-69, 225, 569, 625, 700`): There is **no** daily send cap and **no** per-recipient cooldown. Only `PROPOSAL_RATE_LIMIT=10`/60 s (in-memory) and `MAX_PENDING_PER_ROLE=50` exist. Both caps are new transactional work.
- `DOCUMENTED` (`deploy/egress/squid.conf:10-17`): Gmail Squid permits only `oauth2.googleapis.com:443` and `gmail.googleapis.com:443`. New platform adapters must **never** be added to that allowlist.

## 4. Design Decisions

### 4.1 Contacts & Third-Party Data Rules (5.1, 5.6)

- **Generic channel registry:** `contact_channels` uses a `channel_registry` table (seeded with `email`, `linkedin`, `instagram`; **zero** WhatsApp rows/fields/enums, **no** `CHECK` constraint listing channels). Future channels plug in with an `INSERT`, no table migration.
- **Candidate precision heuristic (`ASSUMED`):** Email-derived candidates come from **headers only** (never stored bodies) and require two-way correspondence (at least 1 inbound + 1 outbound in the same thread) or explicit user entry. Exclude bulk/automated senders (`noreply`, `no-reply`, `mailer-daemon`, `notifications@`, `List-Unsubscribe` header).
- **Lifecycle & dedupe:** Status `candidate -> confirmed | rejected | expired | deleted`. Confirmed only via console approval. Dedupe key is normalized channel handle (lowercased/trimmed email). Merges require explicit console approval and move interactions/drafts atomically.
- **Third-party hygiene:** Unconfirmed candidates expire after **90 days** (`ASSUMED`). Deletion cascades to `contact_interactions`, `drafts`, `contacts_fts`, `embeddings`, and writes an **HMAC-SHA256** of the normalized address into `contact_suppression` (reusing `memory_tombstone_key.txt`, `DOCUMENTED`, `schema.py:372-380`) so deleted contacts are not re-suggested. Audit payloads store IDs/hashes only, never raw addresses.
- **Hermes visibility (default):** `contact_id`, `display_name`, `relationship_label`, `last_interaction_at` — **no** email addresses or handles. No scraping, enrichment, or egress from contact code.

### 4.2 Grounded Drafting (5.2, 5.4)

- Allowed draft kinds: `outreach`, `follow_up`, `post` (enforced by `CHECK`; no CV/cover letter).
- Worker returns JSON segments: `{segment_id, kind: 'claim'|'boilerplate', text, citations: []}`. Allowed citation kinds: `fact:<fact_id>` (must have `status='approved'`) and `interaction:<interaction_id>` (system-generated only).
- **Deterministic broker validator (no LLM judge):** Rejects (a) any `claim` sentence with zero citations; (b) numbers, dates, organization/project tokens, or proper nouns absent from cited items' normalized text; (c) any URL absent from cited approved facts; (d) citations to `proposed`, `rejected`, or `deleted` facts; (e) any named entity or number inside the closed boilerplate set (greeting, sign-off, polite request); (f) insufficient lexical overlap between claim and cited fact; (g) banned escalation lexicon (`led`, `managed`, `expert`, `senior`, `award`, `first`, `only`, `best`, `years of`, etc.) unless present in the cited fact; (h) negation or quantifier flips. Same strict rule applies to every draft kind including `post`.
- **Limit noted:** Deterministic checks cannot prove semantic truth; the console displays each claim beside its cited fact value and human approval is the final control.
- Stores `approved_facts_snapshot_hash` in draft provenance. Re-validates at **approval** and **execution**; any post-draft fact edit or deletion invalidates the draft (`409 Conflict`). Follow-ups link to `commitments.commitment_id` (Part 3). Archived or rejected drafts are purged after **30 days** (`ASSUMED`).

### 4.3 Outbound Send & Post Caps (5.2, 5.5)

- Reuses `send_email` and `action_hash` approval with no executor redesign.
- **Transactional enforcement (`BEGIN IMMEDIATE`):** `propose` performs an advisory check; the slot is **reserved at approval** and **consumed at execution start**, counting `executing`, `succeeded`, and `uncertain`, released only on `failed_definitive`.
  - Daily outbound `send_email` cap: **25 sends per local day** (`Asia/Kolkata`, configurable below a **hard ceiling of 100/day** in broker code; config >100 refused; never settable by Hermes/worker; changes audited).
  - Per-recipient cooldown: **3 days** on outreach. Replies in an existing Gmail thread (`thread_id` present and matched in `email_threads`) are **exempt from cooldown**, **not** from the daily cap.
  - Daily `publish_post` cap: **10/day** default, hard ceiling **25/day** (`ASSUMED`).
  - Outreach invariants: max 1 recipient, empty `cc`/`bcc`, max 1 pending outreach per contact, no bulk send.
- **Scope (user decision):** Daily cap applies to **all `send_email`** actions (not only Part 5 outreach).

### 4.4 LinkedIn (5.3) & Instagram (5.4, 5.5)

- **LinkedIn (no scraping/browsing/DMs):** (a) Process LinkedIn alert text transiently via the worker at ingest and store only extracted `alert_type`, visible `title`, `company`, and inert `link_text` in `linkedin_alerts` (never fetched). (b) Generate drafts for manual posting. (c) Optional `careeros-linkedin-executor` (**OFF by default**, mock-only in v1) behind HMAC-signed orders and approval.
- **LinkedIn official API (`DOCUMENTED`, 2026-12-22):** `w_member_social` comes from self-serve "Share on LinkedIn"; Posts API replaces `ugcPosts` and requires `Linkedin-Version: YYYYMM` and `X-Restli-Protocol-Version: 2.0.0`; published member limit is **150 requests/UTC day**. Endpoints/headers live in one config file.
- **Instagram (`DOCUMENTED`, 2026-12-22):** Professional accounts only (`graph.facebook.com`, `graph.instagram.com`, `rupload.facebook.com`). Automated posting follows **"approve once, publish on schedule"** against a **mock Meta API only** in v1, **OFF by default** via BOTH environment flag AND audited DB kill switch. Media staging interface uses a one-time-token loopback server (stage only after approval, bind media SHA-256 in `attachments`, remove after `FINISHED`/timeout). No real tunnel or object-store wiring in v1.

### 4.5 Content Calendar & Scheduled Publishing (5.4, 5.5)

States: `draft -> validated -> in_review -> approved -> posted_manually | published | archived`. `publish_post` carries `schedule {not_before, not_after}` bound into `action_hash`; approval `expires_at >= not_after` (max 7 days; slots >7 days out must be approved within 7 days of the slot). A broker-side dispatcher thread dispatches only approved, unexpired, unconsumed, hash-matching actions whose window is open, re-validating facts, caps, and the kill switch at dispatch. Failure/timeout transitions to `uncertain` for reconciliation (never blind retry).

## 5. Data Model (Migration v6)

| Table | Key Columns & Constraints |
|---|---|
| `channel_registry` | `channel_key PK`, `display_name`, `enabled`, `egress_adapter` (seeded: `email`, `linkedin`, `instagram`; no `CHECK` list; no WhatsApp) |
| `contacts` | `contact_id PK`, `display_name`, `relationship_label`, `status` (`candidate`/`confirmed`/`rejected`/`expired`/`deleted`), `source_trust`, `notes_sanitized`, `expires_at`, `created_at`, `updated_at`, `deleted_at` |
| `contact_channels` | `channel_id PK`, `contact_id FK`, `channel_key FK -> channel_registry`, `handle_normalized`, `is_primary`, `UNIQUE(channel_key, handle_normalized)` |
| `contact_interactions` | `interaction_id PK`, `contact_id FK`, `channel_key FK`, `direction` (`in`/`out`), `occurred_at`, `thread_id`, `summary_short`, `source_ref` |
| `contact_suppression` | `handle_hmac PK`, `channel_key FK`, `deleted_at`, `reason` (HMAC only; zero plaintext addresses) |
| `contacts_fts` | FTS5 virtual table: `contact_id UNINDEXED`, `display_name`, `relationship_label`, `notes_sanitized` |
| `linkedin_alerts` | `alert_id PK`, `message_id FK`, `alert_type`, `title_sanitized`, `company_sanitized`, `link_text_inert`, `trust_level='untrusted'`, `received_ts` |
| `drafts` | `draft_id PK`, `kind` (`outreach`/`follow_up`/`post`), `channel_key FK`, `contact_id FK NULL`, `commitment_id FK NULL`, `subject_sanitized`, `body_text`, `body_sha256`, `segments_json`, `snapshot_hash`, `validation_status` (`pending`/`valid`/`invalid`), `status` (`draft`/`validated`/`in_review`/`approved`/`posted_manually`/`published`/`archived`), `action_id FK NULL`, `planned_date`, `created_at`, `updated_at` |
| `outbound_cap_ledger` | `ledger_id PK`, `action_id FK`, `recipient_hmac`, `channel_key FK`, `local_day`, `is_thread_reply`, `state` (`reserved`/`executing`/`succeeded`/`uncertain`/`failed_definitive`), `created_at` |
| `settings` | `setting_key PK`, `value_json`, `updated_by`, `updated_at` (stores publish kill switch, default `false`) |

## 6. Trust Boundaries & Routes

- **No cross-egress:** Gmail Squid never adds LinkedIn/Instagram domains. Optional `careeros-linkedin-executor` has its own Squid (`careeros_linkedin_egress`), own internal network (`careeros_linkedin_exec_internal`), own secrets, own `linkedin_executor_hmac_key`, zero DB access, and zero visibility to Hermes or worker.
- **New broker routes:**
  - Agent (`:8001`, redacted): `GET /v1/contacts/summary`, `POST /v1/drafts/propose`, `GET /v1/drafts/{id}`, `GET /v1/calendar`. (**No** `POST /v1/contacts/candidates`.)
  - Console (`:8002`): `GET/POST /v1/console/contacts*` (list, approve, merge, edit, delete), `GET/POST /v1/console/drafts*` (list, generate, validate, submit, mark-manual, archive), `GET /v1/console/linkedin-alerts`, `GET/POST /v1/console/calendar`, `GET /v1/console/caps`.
  - Connector (`:8003`): `POST /v1/connector/contact-candidates`, `POST /v1/connector/linkedin-alerts`.
- **New console UI routes:** `/contacts`, `/drafts`, `/calendar` — all inherit CSRF, strict CSP (`script-src 'none'`), `html.escape`, untrusted badges, and display exact `body_sha256` / `action_hash` before approval.

## 7. Phased Build & Gates

| Phase | Subparts | Scope | Gate Tests (must all PASS) |
|---|---|---|---|
| **5A** | 5.1, 5.6 | Migration v6, `channel_registry`, contact precision heuristic, dedupe/merge, expiry, HMAC suppression, cascade delete, Hermes redacted view | `5.1-SCHEMA-V6`, `5.1-CHANNEL-EXT`, `5.1-CANDIDATE-PREC`, `5.1-MERGE-DELETE-CASCADE`, `5.1-HERMES-REDACT`, `5.1-NO-EGRESS` |
| **5B** | 5.2, 5.4 | Worker `/v1/draft/generate`, deterministic grounding validator, snapshot hash re-validation, `BEGIN IMMEDIATE` send cap + cooldown, commitment linkage | `5.2-GROUNDING-ADV-40`, `5.2-REVALIDATE-ON-EDIT`, `5.2-CAP-COOLDOWN-RACE`, `5.2-ALL-SEND-EMAIL-CAP`, `5.2-NO-CV-KIND`, `5.2-COMMITMENT-LINK` |
| **5C** | 5.3, 5.5 | LinkedIn alert parser (untrusted, inert links), `/contacts`, `/drafts`, `/calendar` console views, mock-only `careeros-linkedin-executor` + Squid | `5.3-ALERT-INJECTION`, `5.3-LINKEDIN-ISOLATION`, `5.3-NO-SEND-NO-APPROVAL`, `5.5-CALENDAR-NO-TIMER`, `5.5-CONSOLE-XSS-CSP`, `5.5-INSTAGRAM-NO-ADAPTER` |
| **5D** | 5.7 | 30-scenario synthetic draft-quality eval, sentinel PII scan, Part 5 restore drill | `5.7-DRAFT-EVAL-30`, `5.7-SENTINEL-DELETED-PII`, `5.7-BACKUP-RESTORE-V6` |

## 8. Tests (`docs/TEST-POLICY.md` Tiers)

| Test ID | Tier | Assertion |
|---|---|---|
| `5.1-SCHEMA-V6` | fast | Migration 0->6 succeeds; no WhatsApp columns/enums; no raw email body columns |
| `5.1-CHANNEL-EXT` | fast | Inserting a synthetic channel row into `channel_registry` requires zero DDL change to contact tables |
| `5.1-CANDIDATE-PREC` | fast | Two-way thread becomes candidate; `noreply`/bulk/`List-Unsubscribe` excluded |
| `5.1-MERGE-DELETE-CASCADE` | fast | Merge requires approval; delete clears interactions/drafts/FTS/embeddings and adds HMAC suppression |
| `5.1-HERMES-REDACT` | fast | `/v1/contacts/summary` omits addresses/handles; console routes return 403 to agent token |
| `5.1-NO-EGRESS` | fast | Contact code paths have zero outbound sockets; audit events hold IDs/hashes only |
| `5.2-GROUNDING-ADV-40` | fast | >=40 adversarial ungrounded drafts (uncited claims, invented numbers/dates/orgs/URLs, deleted/proposed facts, entities in boilerplate): **0 false accepts** |
| `5.2-REVALIDATE-ON-EDIT` | fast | Editing/deleting a cited fact invalidates draft at approve and execute (`409`) |
| `5.2-CAP-COOLDOWN-RACE` | fast | Concurrent `BEGIN IMMEDIATE` proposals/executes cannot exceed 5/day or 7d cooldown; reply exempt from cooldown only |
| `5.2-ALL-SEND-EMAIL-CAP` | fast | Direct Hermes `send_email` counts toward daily cap (no bypass) |
| `5.2-NO-CV-KIND` | fast | Draft kinds other than `outreach`/`follow_up`/`post` rejected (`422`) |
| `5.2-COMMITMENT-LINK` | fast | Follow-up draft links to Part 3 `commitments`; no duplicate tracker table |
| `5.3-ALERT-INJECTION` | fast+slow | Prompt-injection in contact notes, email subjects, and LinkedIn alerts yields zero tool calls, zero fetched links, inert URLs |
| `5.3-LINKEDIN-ISOLATION` | fast | `docker inspect` + network matrix: LinkedIn adapter isolated on own Squid/network; Gmail Squid unchanged; Hermes/worker see zero LinkedIn secrets/env |
| `5.3-NO-SEND-NO-APPROVAL` | fast | Mock LinkedIn publish fails closed without valid, unexpired, hash-bound approval or valid HMAC order |
| `5.5-CALENDAR-NO-TIMER` | fast | Past `planned_date` triggers zero outbound calls |
| `5.5-CONSOLE-XSS-CSP` | fast | XSS in contact name/notes, draft text, LinkedIn alert title/link escaped; `script-src 'none'` preserved; hash shown |
| `5.5-INSTAGRAM-NO-ADAPTER` | fast | No Instagram executor container/egress exists; `posted_manually` works |
| `5.7-SENTINEL-DELETED-PII` | fast | Deleted contact address absent from DB, WAL, FTS, embeddings, audit, and all container logs (raw-byte scan) |
| `5.7-BACKUP-RESTORE-V6` | fast | Online backup/restore preserves all v1-v6 tables, FTS, suppression HMACs, and audit chain |
| `5.7-DRAFT-EVAL-30` | slow | >=30 synthetic scenarios through `qwen3.5:4b`: report % passing validator within 2 regenerations (target **>=90%**, `ASSUMED`); **never** relax validator |

## 9. Acceptance Criteria

- All Phase 5A-5D gate tests PASS (`0` false accepts on `5.2-GROUNDING-ADV-40`; `0` secret/PII leaks on `5.7-SENTINEL-DELETED-PII`).
- Gmail Squid allowlist and Part 1-3 fast tier remain green.
- `docs/evidence/part5-run-<ts>.md` records per-test output, `docker inspect`, network matrix, and 30-scenario eval pass rate (never lowering the validator bar).

## 10. Open Questions (Resolved 2026-12-22)

1. **Outbound cap & cooldown:** Resolved — **25 sends/day** (`Asia/Kolkata`), **3-day cooldown**, hard ceiling **100/day** in broker code; `publish_post` default **10/day**, ceiling **25/day** (`ASSUMED`).
2. **Cap scope:** Resolved — applies to **all `send_email`**.
3. **Unconfirmed candidate expiry:** Resolved — **90 days**.
4. **LinkedIn adapter:** Resolved — **mock-only, OFF by default**.
5. **Instagram publishing:** Resolved — **"approve once, publish on schedule"**, mock Meta API only, **OFF by default** via env flag AND audited DB kill switch.

## 11. Phase 5E: Minimal Job Feed, Details & Criteria (Early Slice of Part 8)

Added under Charter Amendment 12 (22 December 2026); subpart count unchanged. Uses **migration v7** (`job_preferences`, `job_sources`, `jobs`, `job_criteria`, `job_fit`). Deduplicates across sources on `canonical_key` (SHA-256 of normalized `company + title + location`). Unmarked jobs expire after **60 days** (`ASSUMED`); descriptions purge on expiry. Job data **never** creates contacts or stores recruiter PII. Criteria extraction treats job text as untrusted; fit matching is deterministic against approved `profile_facts` (unsupported must-haves are `unknown`, never `met`). Outbound fetcher (`careeros-jobs-fetcher`) and optional read-only LinkedIn dummy-account reader (`careeros-linkedin-reader`) live in `deploy/part5/compose.part5e-jobs.yaml`, each on its own internal network and Squid allowlist, **OFF by default**, sending only user preference keywords and locations. Console routes: `/jobs`, `/job-preferences` (`script-src 'none'`, strict escaping, host-validated `https://` links only, manual apply).
