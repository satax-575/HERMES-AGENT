# CareerOS

A local-first personal AI career operating system built around **strict network isolation**, **human-in-the-loop cryptographic approvals**, and **local-only LLM processing** for private data.

CareerOS brings together email intelligence, job-alert parsing and fit scoring, grounded outreach/post drafting, structured memory, task/calendar workflows, and an optional approval-gated Instagram publishing pipeline—all served from a zero-framework Python web console backed by SQLite (WAL) and Ollama.

---

## Architecture

Every component runs in its own least-privilege Docker container across isolated internal networks. The agent (`hermes`), analysis worker, and chat service have **no direct database access**, **no external internet access**, and **no outbound credentials**.

```mermaid
flowchart LR
    U[Local Browser<br/>127.0.0.1:8787] --> CON[console<br/>CSP-locked UI]
    CON --> BRK[broker<br/>SQLite WAL + Audit Chain]
    CON --> CHAT[chat<br/>SSE Streaming]

    H[hermes agent] -->|read/propose only| BRK
    CHAT -->|read-only context| BRK
    CHAT -->|bearer token| GW[caddy gateway]
    H -->|bearer token| GW
    W[analysis worker] -->|bearer token| GW
    GW --> OLL[ollama<br/>qwen3.5:4b + qwen3-embedding:0.6b]

    BRK --> W

    GC[gmail-connector<br/>read-only OAuth] -->|Squid allowlist| GAPI[Gmail API]
    GC --> BRK
    BRK -->|HMAC-signed order| GE[gmail-executor<br/>send-only OAuth]
    GE -->|Squid allowlist| GAPI

    IGA[instagram-executor<br/>optional profile] -->|pull due approved orders| BRK
    IGA -->|Squid allowlist| MAPI[Meta Graph API]
```

## Key Engineering Highlights

- **Zero-trust local privacy boundary:** Real emails, drafts, and personal memory are processed locally via Ollama (`qwen3.5:4b` and `qwen3-embedding:0.6b`)—never sent to external LLM APIs.
- **Approval-gated execution with HMAC binding:** Outbound emails and social posts require explicit individual approval in the console. Execution payloads are SHA-256 hash-bound and HMAC-signed; mismatched hashes, expired approvals, or tripped dual kill switches fail closed.
- **Strict structured drafting + deterministic grounding:** Draft generation (`/v1/draft/generate`) constrains Ollama output using a strict `json_schema` (`segment_id`, `kind`, `text`, `citations`) with `additionalProperties: false` and allowed-ID enums. A separate deterministic broker validator (never an LLM judge) checks citations, numbers, URLs, entities, negation flips, and lexical overlap before accepting a draft.
- **Mailbox identity guard & headers-first sync:** Gmail ingestion enforces a 30-day / 100-message first-sync cap, validates the authenticated mailbox address on every cycle (`users.getProfile`), refuses mismatched accounts, and preserves readable bodies/attachments while parsing LinkedIn job alerts (single + digest) through a deduped fit-scoring pipeline.
- **Hybrid memory & secure deletion:** SQLite FTS5 + vector embeddings with keyed HMAC deletion tombstones, cascading deletes, and `wal_checkpoint(TRUNCATE)` + `VACUUM`.
- **Hardened web console:** Custom Python server with strict per-route CSP (`script-src 'none'` except `/assistant`), zero external assets, CSRF protection, Argon2 auth with rate limiting, light/dark UI, and background draft job tracking.
- **Optional Instagram Layer B automation:** Off by default. Uses a separate compose project, dedicated Squid egress proxy, read-only broker pull channel (`:8004`), Meta Unified Login OAuth, daily cap + `content_publishing_limit` enforcement, and temporary GitHub Pages staging with auto-cleanup.

## Tech Stack

- **Runtime:** Python (stdlib HTTP servers, SQLite WAL + FTS5), PowerShell 5.1 operations/test tooling
- **Local AI:** Ollama (`qwen3.5:4b`, `qwen3-embedding:0.6b`) behind a Caddy bearer-token gateway
- **Isolation:** Docker Compose across segregated internal networks + Squid domain-allowlist egress proxies
- **Integrations (optional):** Gmail API (split read-only / send-only OAuth), Meta Graph API (Unified Login)

## Repository Layout

| Path | Description |
|---|---|
| `services/broker/` | Policy engine, SQLite schema (`v15`), audit chain, grounding validator, job/email/memory modules, Instagram pull dispatcher |
| `services/console/` | Hardened web console UI (Chat, Inbox, Jobs, Tasks, Calendar, Instagram, Approvals, Contacts, Drafts, Growth, Profile & Memory) |
| `services/chat/` | Read-only context-aware local chat service with SSE streaming |
| `services/worker/` | Strict JSON-schema extraction & draft generation worker (no DB, no internet) |
| `services/gmail-connector/` | Read-only Gmail ingestion, HTML sanitizer, and job-alert transient fetcher |
| `services/gmail-executor/` | HMAC-verified, send-only Gmail executor |
| `services/part5-adapters/` | Optional Instagram adapter (standby/disabled by default) and mock Meta server |
| `services/mock-gmail/` | Local mock Gmail server for synthetic testing |
| `deploy/` | Segregated Docker Compose stacks, Caddyfile, Squid egress configs |
| `scripts/` | Secret setup, preflight, upgrade, backup/restore drill, OAuth setup, secret scanner |
| `tests/` | Unit tests (`:memory:` / mocks) and tiered Docker acceptance suites |
| `docs/` | Architecture docs, data rules, operations guide, completion matrix, user steps |

## Quickstart (Synthetic / Local Testing)

> No real Gmail or Instagram accounts are required to run unit tests or inspect the architecture.

### Prerequisites
- Docker Desktop (with Compose v2)
- Python 3.11+
- Windows PowerShell 5.1 (for the included `.ps1` operations/test scripts)

### 1. Run secret scan & in-memory unit tests
```powershell
.\scripts\scan-secrets.ps1
python -m unittest discover -s tests\unit -p "test_*.py" -v
```

### 2. Local stack & live integrations (optional)
1. Generate local per-service secrets outside the repository:
   ```powershell
   .\scripts\setup-secrets.ps1
   ```
2. Run preflight checks and review the configuration docs before enabling any external integration:
   - Operations, backups, and restore drill: [`docs/OPERATIONS.md`](docs/OPERATIONS.md)
   - Gmail setup & data-governance rules: [`docs/REAL-MAILBOX.md`](docs/REAL-MAILBOX.md), [`docs/DATA-RULES.md`](docs/DATA-RULES.md)
   - Instagram Layer B (optional, disabled by default): [`docs/INSTAGRAM-USER-STEPS.md`](docs/INSTAGRAM-USER-STEPS.md)
   - Scope & charter status: [`docs/STATE.md`](docs/STATE.md), [`docs/COMPLETION-MATRIX.md`](docs/COMPLETION-MATRIX.md)

## Security & Scope Notes

- All secrets, OAuth tokens, `.env` files, databases, and local demo recordings are excluded via `.gitignore`.
- Before connecting real accounts, configure your own placeholder values in `deploy/part5/squid-instagram.conf`, `deploy/part5/compose.part5-adapters.yaml`, and `docs/DATA-RULES.md`.
- Charter Parts 4 (WhatsApp) and 9 (Research Intelligence) were withdrawn by amendment; active scope covers 71 subparts across Parts 1–3, 5–8, and 10.
- No CV, resume, or cover-letter generation is included by design.

## License

MIT — see [`LICENSE`](LICENSE).
