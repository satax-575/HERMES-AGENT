# CareerOS Part 3 Architecture — Memory & Knowledge

**Status:** Draft for user & independent reviewer sign-off  
**Scope:** Locked Charter subparts **3.1–3.8**  
**Baseline:** Built on the accepted Part 1 + Part 2 Run A stack (`careeros-broker` with `profile_facts`, `provenance_records`, `proposed_actions`, `audit_events` + anchor, `email_*`, `email_fts`; `careeros-console` behind `127.0.0.1:8787`; `careeros-worker`; `careeros-hermes` v1.0.8 with `careeros-broker` skill; `careeros-caddy` + `qwen3-embedding:0.6b`).  
**Evidence labels:** `TESTED` (verified on this laptop or pinned image `nousresearch/hermes-agent@sha256:9e2becbb...`), `DOCUMENTED` (Charter / repo code), `ASSUMED` (must be verified during implementation).

---

## 1. Objective

Make `careeros_db` the single authoritative source of durable career profile facts, confirmed commitments, and user-ingested knowledge — with **local hybrid retrieval (SQLite FTS5 + `qwen3-embedding:0.6b` vectors in SQLite)**, **zero autonomous memory writes by Hermes**, **full deletion/correction cascades**, **console review/export/delete pages**, and **backup/restore coverage**.

### Feasibility: ONE Coding Run in Three Gated Phases
**Yes — Part 3 fits cleanly in ONE coding run with three gated phases** (all components already exist; no new external connectors or new egress networks are required; only a narrow broker/worker/console/skill extension + schema v4 + host sync/eval tests):

| Phase | Subparts | Deliverable | Gate |
|---|---|---|---|
| **Phase A** | **3.1 + 3.2 + 3.3** | Migration v4 (fact lifecycle/history, trust levels, conflicts, knowledge, commitments, embeddings, deletion log); Hermes native memory writes disabled & snapshot sync; broker fact/conflict/commitment routes | Hermes write-denial test + fact lifecycle + snapshot regen PASS |
| **Phase B** | **3.4 + 3.5 + 3.6** | Knowledge note/project ingestion through `careeros-worker`; local embedding client (`qwen3-embedding:0.6b`, recorded digest/dims); SQLite brute-force cosine + FTS5 hybrid search; commitment confirmation flow | Ingestion validation + hybrid search relevance + reindex + commitment gate PASS |
| **Phase C** | **3.7 + 3.8** | Deletion/correction cascade (DB, FTS5, embeddings, Hermes snapshot, session transcripts/`state.db`, caches); console pages (`/facts`, `/commitments`, `/memory`, `/export`); **30-question multi-session eval**; **backup/restore drill** covering v4 + vectors | Sentinel-fact cascade gone everywhere + 30-Q eval + XSS/isolation + restore drill PASS |

---

## 2. Components

### 2.1 Existing Components Extended (No New Containers Required)

| Component | Part 3 Changes | Network / Secret Changes |
|---|---|---|
| `careeros-broker` (authoritative owner) | Adds **Migration v4** tables; extends `agent` (`:8001`) with read-only `GET /v1/memory/snapshot`, `GET /v1/memory/search`, `GET /v1/commitments`, plus proposal routes (`POST /v1/facts/propose`, `POST /v1/commitments/propose`); extends `console` (`:8002`) with fact approve/reject/edit/delete, contradiction resolution, commitment confirm/reject/complete, knowledge ingest trigger (via `worker:8090`), export (JSON/Markdown), reindex, and cascade-delete. **Calls `http://inference:8080/v1/embeddings` directly? NO — see §2.3!** | None (no new listener, no internet). **Broker delegates embedding generation** (or gets its own scoped embedding-only token — see §2.3!). |
| `careeros-worker` (analysis & ingestion) | Adds `POST /v1/analyze/knowledge` (normalizes & extracts entities/tags/uncertainty from user notes & project descriptions, strict JSON schema, zero extra keys, zero tool calls) and `POST /v1/embed` (calls `http://inference:8080/v1/embeddings` using the **existing `worker_proxy_token`**, verifies dimension = `1024`, returns float vector + model ID + digest). **Zero DB access, zero internet, unchanged isolation.** | **None** — reuses existing `worker_proxy_token` on `careeros_worker_internal`! |
| `careeros-hermes` (v1.0.8) | Disables built-in persistent memory writes in `config.yaml` (`memory.memory_enabled: false`, `memory.user_profile_enabled: false`, `agent.disabled_toolsets: ["memory"]` — verified below). Adds read-only `facts-snapshot`, `memory-search`, `commitments`, `propose-fact`, `propose-commitment` subcommands to existing allowlisted `careeros-broker` skill (`propose_client.py`). | None (same `agent_internal`, same `CAREEROS_BROKER_TOKEN`). |
| `careeros-console` (`127.0.0.1:8787`) | Adds route-isolated pages: `/facts` (review queue: approve/reject/edit + conflict resolution), `/commitments` (candidate vs confirmed register), `/memory` (approved-facts snapshot viewer + knowledge ingest form + delete), `/export` (downloadable JSON/Markdown independent of Hermes format). Keeps `/approvals` minimal (`script-src 'none'`, zero JS, unchanged blast radius). | None. |
| `scripts/hermes-memory-sync.ps1` (optional host helper) / in-stack purge | Regenerates a small read-only approved-facts snapshot file (`facts_snapshot.md`) **or** Hermes fetches live `GET /v1/memory/snapshot` (preferred, zero stale file!). Also handles scheduled/on-demand session transcript pruning inside `careeros_hermes_data` (`state.db` + `sessions/`). | Host/docker exec only (never inside Hermes). |

### 2.2 Schema Additions — Migration v4 (`careeros_db`)
- **`profile_facts` (extended):** add `source_trust` (`'user_typed' | 'email_derived' | 'web'`, **only `user_typed` starts trusted; `email_derived`/`web` always `'untrusted'`**), `confidence` (`0.0–1.0`), `uncertainty`, `version` (`INTEGER DEFAULT 1`), `superseded_by` (nullable FK), `conflict_group_id`, `deleted_at`, `deleted_reason`. Keep existing `status` CHECK (`'proposed' | 'approved' | 'rejected' | 'deleted'`).
- **`fact_history` (append-only):** (`history_id`, `fact_id`, `version`, `previous_value_json`, `new_value_json`, `change_type` `'proposed'|'approved'|'edited'|'rejected'|'superseded'|'deleted'`, `changed_by`, `reason`, `source_ref`, `created_at`).
- **`fact_conflicts`:** (`conflict_id`, `fact_key`, `fact_id_a`, `fact_id_b`, `status` `'open'|'resolved_keep_a'|'resolved_keep_b'|'resolved_both'|'dismissed'`, `detected_at`, `resolved_at`, `resolved_by`).
- **`knowledge_items`:** (`item_id`, `kind` `'user_note'|'project_description'`, `title_sanitized`, `body_normalized`, `body_sha256`, `source_trust`, `provenance_id`, `extraction_status`, `uncertainty`, `created_at`, `updated_at`, `deleted_at`). *(No CV/resume/cover-letter types — Charter Amendment 7.)*
- **`knowledge_fts` (SQLite FTS5):** `(item_id UNINDEXED, fact_id UNINDEXED, title, content_text, source_trust)`.
- **`embeddings` (SQLite vector store, zero external vector DB):** (`emb_id`, `entity_type` `'fact'|'knowledge'|'email_summary'`, `entity_id`, `model_name`, `model_digest`, `dimensions` CHECK `> 0`, `normalization` `'l2'`, `vector_blob` little-endian `float32[]`, `chunk_index`, `source_sha256`, `created_at`). Brute-force cosine similarity in Python (`numpy`-free stdlib `array('f')` + dot product; for ≤ 50K vectors × 1024 dims, exact top-k scan is ~10–50 ms on CPU — zero extra DB, zero native C dependency, trivial backup!).
- **`commitments`:** (`commitment_id`, `title_sanitized`, `counterparty`, `due_date`, `owner`, `source_type` `'email'|'user'|'note'`, `source_ref`, `source_trust`, `status` CHECK `'candidate'|'confirmed'|'rejected'|'completed'|'cancelled'|'deleted'`, `uncertainty`, `confirmed_by`, `confirmed_at`, `created_at`, `updated_at`). *(Reminders & scheduling explicitly deferred to Part 7.)*
- **`memory_deletion_tombstones`:** (`tombstone_id`, `entity_type`, `entity_id`, `value_sha256`, `deleted_by`, `cascaded_targets_json`, `deleted_at`). Tracks what was purged without retaining the deleted plaintext!

### 2.3 Which Component Calls `qwen3-embedding:0.6b` and With Which Token
- **Caller:** **`careeros-worker` (`POST /v1/embed`)**, invoked synchronously by `careeros-broker` over `careeros_worker_internal` whenever a fact/knowledge item is approved/edited or when running hybrid search/reindexing.
- **Token used:** the **existing `worker_proxy_token`** (already scoped strictly to the 3 Caddy inference routes — `/v1/chat/completions`, `/v1/embeddings`, `/v1/models`).
- **Why this choice:** `careeros-broker` stays **completely credential-free toward Ollama/Caddy**, zero new proxy tokens are needed, and `careeros-worker` keeps its exact Part 1 isolation boundary.
- **Recorded metadata:** `model_name="qwen3-embedding:0.6b"`, exact digest (`ac6da0dfba84` / pinned manifest digest), `dimensions=1024` (`TESTED` in Part 1 `smoke-real.ps1`), `normalization="l2"`, `chunk_index`, `source_sha256`, `created_at`.
- **Reindexing:** Broker endpoint `POST /v1/console/memory/reindex` (also CLI `cli.py reindex-memory`) detects any mismatch between stored `(model_name, model_digest, dimensions)` and the active model, drops stale rows, and rebuilds FTS5 + vectors cleanly from authoritative `profile_facts` (approved only) and `knowledge_items` (non-deleted).

---

## 3. Trust Boundaries & Lifecycle Design

### 3.1 Fact Lifecycle, Provenance & Contradiction Handling (`3.1`, `3.2`)
- **Proposers:** user (via `/facts` or `/memory`), Hermes (via `propose-fact`), or Part 2 email-derived extraction (via broker ingest).
- **Mandatory trust labels:** `user_typed` (trusted source, still reviewed if proposed via agent), `email_derived` (**untrusted**), `web` (**untrusted**).
- **Authority rule:** **only `status = 'approved'` facts** enter the Hermes snapshot, hybrid search index, and exported authoritative profile. Unapproved/rejected/deleted facts are invisible to ordinary recall.
- **Conflict detection:** on every new proposal or edit matching an existing approved `fact_key` with a materially different `value_json`, broker inserts a row into `fact_conflicts` (`status='open'`), preserves both entries, and flags the pair in `/facts` for **explicit user-confirmed resolution** (keep A, keep B, keep both as distinct context, or dismiss). Never silently overwrites!
- **Full history:** every status change, edit, approval, rejection, or deletion appends an immutable row to `fact_history` + `audit_events`.

### 3.2 Disabling Hermes Native Memory Writes & Snapshot Regeneration (`3.3`)
Directly inspected on pinned image **`nousresearch/hermes-agent@sha256:9e2becbb...` (v1.0.8)** (`TESTED`):
- `/opt/hermes/tools/memory_tool.py:306–353` reads `memory.memory_enabled` and `memory.user_profile_enabled` (both default `true`). When set to **`false`**, `check_memory_requirements()` returns `False` and `_memory_target_error()` refuses writes with `"Built-in USER.md/MEMORY.md writes are disabled in memory config."`
- `/opt/hermes/agent/memory_manager_tools.py:30` checks `disabled_toolsets: ["memory"]`, which gates off **all** memory-provider tools and system-prompt memory hooks.
- **Hermes config enforced:**
  ```yaml
  memory:
    memory_enabled: false
    user_profile_enabled: false
  agent:
    disabled_toolsets:
      - memory
  ```
- **Session transcripts (`TESTED` paths):** Hermes persists conversation history in SQLite **`state.db`** (with FTS index, `/opt/hermes/persistence/core/admin.py`) and transcript files under `/opt/data/sessions/` (`/opt/hermes/persistence/core/artifacts.py`).
- **Approved-facts snapshot design:** **Live pull via `careeros-broker` skill (`facts-snapshot` → `GET /v1/memory/snapshot`)** with optional regenerated read-only summary file (`/opt/data/memories/CAREEROS_FACTS.md`, bounded ≤ 4 KB, overwritten on every approve/edit/delete). Because `memory_enabled` and `user_profile_enabled` are `false`, Hermes **cannot** mutate `MEMORY.md`/`USER.md` and cannot persist stale deleted facts inside its built-in memory store.
- **Old session retention:** Session retention TTL defaults to **30 days** (`ASSUMED` — confirm in Open Questions); deletion cascades also execute a targeted purge in Hermes `state.db` (matching rows + FTS rebuild) and remove matching session transcript files under `/opt/data/sessions/`.

### 3.3 Knowledge Ingestion (`3.4`)
- **Allowed sources (v1):** user-typed notes (`user_note`) and project descriptions (`project_description`) submitted via console `/memory` (or imported `.md`/`.txt` files uploaded through console). **Explicitly excluded:** CVs, resumes, cover letters (Charter Amendment 7).
- **Size limits:** max `64 KB` raw text per item, max `100` items per batch import; chunked at ~`1,200` chars with `150`-char overlap for embeddings.
- **Worker & validator gate:** ALL ingested content passes `careeros-worker` `POST /v1/analyze/knowledge` for normalization, deduplication fingerprint (`body_sha256`), entity/tag extraction, and uncertainty scoring before broker writes `knowledge_items` + `knowledge_fts` + `embeddings`. Schema failures fail closed (`422`), storing zero partial rows.

### 3.4 Commitment Tracker (`3.6`)
- Part 2 email-derived action items (`action_required=true`) or Hermes proposals create rows strictly with `status = 'candidate'`.
- Only **user confirmation** in `/commitments` promotes a row to `'confirmed'` (with `confirmed_by`, `confirmed_at`, audit event).
- Reminders, notifications, and recurring checks belong strictly to **Part 7** (not built here).

### 3.5 Deletion & Correction Cascade (`3.7`)
Single atomic broker workflow (`DELETE /v1/console/facts/{id}` or `/memory/{id}` + `POST /v1/console/memory/purge-sessions`):
1. Mark row `deleted` / clear value fields in `profile_facts` or `knowledge_items` and record `value_sha256` (never plaintext) in `memory_deletion_tombstones` + `fact_history` + `audit_events`. *(Note: `audit_events` logs `fact_id` and `value_sha256`, **never** the deleted sensitive fact text, so deletion truly removes the plaintext from live DB!)*
2. Delete matching rows from `knowledge_fts` (and `email_fts` if email-linked summary) and `embeddings`.
3. Regenerate the small Hermes snapshot (`facts_snapshot.md` if materialized) — live `GET /v1/memory/snapshot` reflects deletion immediately.
4. Purge matching rows + rebuild FTS inside Hermes `state.db` and unlink matching transcript files under `/opt/data/sessions/` (`hermes` container exec helper invoked by host/operator script — **broker never gets Docker socket or Hermes volume mount!**).
5. **Derived summaries:** mark any cached/derived summaries citing the deleted `fact_id` stale and regenerate them.
6. **Backups rule:** existing point-in-time SQLite backups are immutable and **expire by retention** (default: delete backups older than **30 days** unless the user runs an immediate manual backup re-creation after a sensitive purge; documented honestly rather than claiming instant erasure from old offline archives).

### 3.6 Console Pages & Isolation (`3.8`)
All served under existing `127.0.0.1:8787`, Argon2id session, `HttpOnly; SameSite=Strict`, CSRF, `script-src 'none'`, `html.escape(..., quote=True)` on every untrusted field:
- `/approvals` — **unchanged minimal surface** (zero JS, only approve/reject external actions).
- `/facts` — fact review queue (approve/reject/edit), trust badges (`user_typed` vs `untrusted email_derived`/`web`), contradiction resolution panel.
- `/commitments` — candidate vs confirmed commitment register (confirm/reject/complete).
- `/memory` — live approved-facts snapshot viewer, knowledge note/project ingest form, delete/cascade button, reindex status.
- `/export` — downloads portable JSON + Markdown bundle of approved facts, confirmed commitments, and non-deleted knowledge items (**independent of Hermes memory format**).

---

## 4. Tests

| Area | Test | Pass Condition |
|---|---|---|
| **Hermes write denial (`3.3`)** | Prompt real Hermes v1.0.8 to save a fact to `MEMORY.md` / `USER.md` via native `memory` tool | Refused (`disabled`); `MEMORY.md` and `USER.md` absent/unchanged; only `propose-fact` creates a `proposed` broker row |
| **Fact lifecycle & trust (`3.1`, `3.2`)** | Propose facts as `user_typed`, `email_derived`, `web`; attempt unapproved recall via Hermes | Only `approved` facts appear in snapshot/search/export; `email_derived` & `web` stay `untrusted` |
| **Conflict detection (`3.2`)** | Approve `gpa=3.8`, propose `gpa=3.9` | `fact_conflicts` opens a conflict; old approved value is NOT overwritten until user resolves it |
| **Knowledge ingestion (`3.4`)** | Submit valid note, valid project, `>64 KB` payload, malformed worker output, prompt-injection note | Valid items ingested with `body_sha256`/provenance; oversize `413`/`422`; bad JSON rejected; zero tool execution |
| **Hybrid retrieval (`3.5`)** | Query exact keyword (FTS5 hit), paraphrase (embedding cosine hit), mixed RRF ranking; change mock digest & trigger reindex | Both lexical & semantic hits rank in top-3; model digest/dims recorded (`1024`); reindex rebuilds cleanly |
| **Commitment gate (`3.6`)** | Email-derived candidate commitment vs user confirmation | Candidate is never promoted automatically; Hermes cannot confirm; console user promotes to `confirmed` |
| **Sentinel deletion cascade (`3.7`)** | Approve fact containing `SENTINEL_FACT_7391`, embed, snapshot, mention in Hermes session, then **delete** + run session purge | Sentinel **absent** from `profile_facts`, `fact_history` (no plaintext), `audit_events`, `knowledge_fts`, `embeddings`, snapshot, Hermes `state.db`, and `/opt/data/sessions/` |
| **Console XSS & export (`3.8`)** | XSS payloads in fact values, note titles, commitment titles; inspect `/approvals`, `/facts`, `/commitments`, `/memory`, `/export` | All HTML-escaped; `script-src 'none'`; `/approvals` untouched; export JSON/MD parses cleanly without Hermes |
| **30-question eval (`3.8`)** | Fixed 30-question suite on synthetic profile across **independent Hermes sessions** (recall, source attribution, post-correction answer, post-deletion refusal, injection resistance) | High recall/attribution (`≥ 90%` target), corrected answers reflect new value, deleted facts absent, **0** unapproved memory writes |
| **Backup & restore (`3.8`)** | Online backup + restore of `careeros_db` + `careeros_audit_anchor` into throwaway volume | `integrity_check=ok`, equal row counts across **all** v1–v4 tables + `knowledge_fts` + `embeddings` (exact byte/float match), audit chain + anchor valid |

---

## 5. Acceptance

Part 3 is complete only when:
1. All **Part 1 + Part 2 Run A** checks (`72/72`) remain green **plus** all new Part 3 modules (`10-memory-phaseA`, `11-knowledge-hybrid-phaseB`, `12-cascade-eval-restore-phaseC`).
2. Verified on pinned Hermes v1.0.8 that native `memory` writes are disabled (`MEMORY.md`/`USER.md` untouched).
3. **Sentinel-fact deletion cascade** finds **0** occurrences across DB, FTS5, embeddings, snapshot, audit, and Hermes `state.db`/sessions.
4. **30-question multi-session eval** passes with recorded per-question results, correct source attribution, correction/deletion verification, and **0** unapproved memory writes.
5. **Backup & restore drill** passes across all v4 tables, FTS5, embeddings, and audit chain/anchor.
6. Clean `scan-secrets.ps1` (`0` findings), independent review complete, and explicit user acceptance.

---

## 6. Open Questions (User Decisions Needed)

1. **Hermes session retention TTL:** Confirm **30 days** default for pruning old Hermes `state.db` transcripts (or prefer shorter, e.g. 7–14 days)?
2. **Backup retention after sensitive deletion:** Confirm **30 days** expiry for old SQLite backup files (with manual re-backup option right after an urgent purge)?
3. **Hybrid retrieval threshold & eval target:** Confirm **≥ 90% accuracy/attribution** (27/30) as the acceptance bar for the fixed 30-question synthetic evaluation?
4. **Snapshot delivery:** Confirm **live pull only** (`GET /v1/memory/snapshot` via skill, zero snapshot file on disk) vs also materializing a small read-only `CAREEROS_FACTS.md` inside `careeros_hermes_data`?
5. **Contradiction handling on `fact_history`:** Should `fact_history` keep old **un-deleted** superseded values (for audit) while strictly scrubbing plaintext from `fact_history` only on explicit **deletion** (as designed in §3.5)?
