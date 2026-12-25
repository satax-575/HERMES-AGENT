# CareerOS Dashboard User Guide

## First-Run & Upgrade Steps (Run in PowerShell 5.1)
1. **Generate any new secrets** (creates `chat_proxy_token.txt` and `chat_broker_token.txt` without printing values):
   ```powershell
   .\scripts\rotate-secrets.ps1 -Target chat-proxy
   .\scripts\rotate-secrets.ps1 -Target chat-broker
   ```
2. **Rehearse the migration on a throwaway copy** (never modifies `careeros_db`):
   ```powershell
   .\scripts\rehearse-migration.ps1 -ExpectedHead 9
   ```
3. **Run the read-only preflight check:**
   ```powershell
   .\scripts\preflight-production.ps1 -ExpectedHead 9
   ```
4. **Upgrade and start the stack:**
   ```powershell
   .\scripts\upgrade-production.ps1
   ```
5. Open **`http://127.0.0.1:8787`** and sign in with your console passphrase.

## Pages Overview
- **Home (`/home`):** Daily deterministic briefing, pending approvals, due/overdue tasks, new jobs, follow-ups, Gmail sync status, scheduler health, and active reminder banners (suppressed during quiet hours).
- **Jobs (`/jobs`, `/jobs/<id>`, `/job-preferences`):** Filter by status, source, fit, and deadline; sort; inspect criteria and cited approved `profile_facts` (never a false `met`); update statuses manually (`saved`, `applied`, `interview`, `rejected`, etc.); trigger non-blocking **Refresh from mail**; external links use `rel="noopener noreferrer"` and are never fetched by CareerOS.
- **Tasks (`/tasks`, `/tasks/today`, `/tasks/upcoming`, `/tasks/overdue`, `/tasks/calendar`):** Manage personal tasks and due dates, view a local month calendar, approve/reject Hermes task proposals, and confirm Part 3 candidate commitments.
- **Assistant (`/assistant`):** Isolated local chatbot (`careeros-chat`) running strictly on your GPU with streamed SSE replies, live `tokens/s`, context toggles (`facts`, `jobs`, `tasks`, `emails [untrusted]`, or `none`), source chips, cancel button, single-GPU `model busy` notice, conversation list, and 7-day retention with secure delete. Zero tools, zero actions, zero DB access, zero internet.
- **Instagram (`/instagram`):** Connection status + read-only check, drafts, approve-once hash-bound publishing (caption + media URL + account + schedule), scheduled posts, and **post manually** reminders when no public HTTPS media URL is supplied. Defaults to `mock` mode with real publishing OFF.
- **Settings (`/settings`):** Adapter kill switches, Instagram mode (`mock`/`real`), quiet hours, daily briefing time, Assistant model & retention, and display-only outbound caps (`25/day`, `3-day cooldown`, `100 hard ceiling`).
- **More Menu:** Approvals (`/` & `/approvals`, zero JS, `script-src 'none'`), Facts, Commitments, Memory, Contacts, Drafts, Calendar, Monitor (`/monitor`), Ask (`/ask`), Job Prefs, **Opportunities (`/opportunities`, Part 8)**, **Automation (`/automation`, Part 7)**, **Tech Growth (`/growth`, Part 6)**, Inbox, Applications, Sync Health, Audit Log, Export.

## Custom Frontend Design Drop-In
All visual styling lives in `STYLE_CSS` (CSS custom properties `:root`) inside `services/console/console.py` (served at `/static/style.css`), and `/assistant` uses `services/console/assistant.js` (zero inline scripts). Provide your frontend design files whenever ready and they can be mapped directly onto these routes and classes.
