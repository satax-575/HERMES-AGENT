# CareerOS Operations Runbook

## 1. Reboot Persistence & Restart Policies

Every service across all CareerOS Compose stacks uses **`restart: unless-stopped`** (verified 2026-12-23):

| Compose File | Services | Restart Policy | Notes |
|---|---|---|---|
| `deploy/inference/compose.yaml` | `ollama`, `caddy` | `unless-stopped` | `caddy` waits for `ollama` healthy |
| `deploy/control/compose.control.yaml` | `broker`, `worker`, `console`, `chat`, `edge-proxy` | `unless-stopped` | `edge-proxy` binds `127.0.0.1:8787` only |
| `deploy/gmail/compose.gmail.yaml` | `egress-proxy`, `gmail-connector`, `gmail-executor` | `unless-stopped` | Egress limited to Google OAuth/Gmail via Squid |
| `deploy/hermes/compose.hermes.yaml` | `hermes` | `unless-stopped` | `:ro` mounts for `config.yaml`, `SOUL.md`, `skills/careeros-broker` |
| `deploy/part5/compose.part5-adapters.yaml` | `linkedin-egress`, `linkedin-executor`, `instagram-egress`, `instagram-executor` | `unless-stopped` | Optional profiles; **OFF by default** |
| `deploy/part5/compose.part5e-jobs.yaml` | `jobs-egress`, `jobs-fetcher`, `linkedin-reader-egress`, `linkedin-reader` | `unless-stopped` | Optional profiles; **OFF by default** |

**Windows 11 reboot requirement:** Docker Desktop itself must be set to **Settings -> General -> Start Docker Desktop when you sign in**. Once Docker starts, all previously running `unless-stopped` containers restart automatically. Containers stopped explicitly via `stack.ps1 -Action Down` remain stopped until started again.

---

## 2. Start / Stop / Status Script (`scripts/stack.ps1`)

Run from the repository root in **Windows PowerShell 5.1**:

```powershell
# Start all core stacks (inference -> gmail -> control -> hermes)
.\scripts\stack.ps1 -Action Up -Stack all

# Check status across all stacks
.\scripts\stack.ps1 -Action Status -Stack all

# Stop all stacks cleanly (volumes are preserved)
.\scripts\stack.ps1 -Action Down -Stack all

# Validate rendered compose configuration without starting containers
.\scripts\stack.ps1 -Action Config -Stack all

# Operate a single stack (inference | gmail | control | hermes)
.\scripts\stack.ps1 -Action Up -Stack control
.\scripts\stack.ps1 -Action Status -Stack control
.\scripts\stack.ps1 -Action Down -Stack control
```

`stack.ps1` verifies required secret files exist before `Up`, `Config`, or `Test`, passes `--env-file deploy\inference\.env` consistently, and never prints secret contents. For mock-Gmail testing only, add `-MockGmail` and `-SecretsDir .tmp\...`.

---

## 3. Daily Online DB Backup (Retention: 14) & Verification

`scripts/backup-db.ps1` uses SQLite's online backup API (`sqlite3.Connection.backup()`) inside the running `careeros-broker` container so WAL mode remains consistent:

```powershell
# One-off online backup with verification and 14-backup retention
.\scripts\backup-db.ps1 -Action Backup `
  -BackupDir "$env:LOCALAPPDATA\CareerOS\backups" `
  -RetentionCount 14 `
  -VerifyAfter

# Verify live database integrity inside careeros-broker
.\scripts\backup-db.ps1 -Action Verify
```

When `-VerifyAfter` is passed:
1. Confirms the broker container's live DB passes `PRAGMA integrity_check` and row-count match during backup.
2. Runs `PRAGMA integrity_check` and `PRAGMA foreign_key_check` against the copied host `.sqlite` file using a read-only container (`--network none`).
3. Prunes older `careeros-db-*.sqlite` files beyond `-RetentionCount` (default `14`) **only after** the new backup succeeds and passes verification.

### Automatic Daily Schedule (Windows Task Scheduler)

Register or manage the daily task yourself (default 03:00 local time, runs under your user account, restricts backup folder ACL to you):

```powershell
# Register daily 03:00 online backup (retains newest 14)
.\scripts\register-daily-backup.ps1 -Action Register -Time "03:00" -RetentionCount 14

# Inspect registered task status
.\scripts\register-daily-backup.ps1 -Action Status

# Remove the scheduled task
.\scripts\register-daily-backup.ps1 -Action Unregister
```

> **Note:** Backups contain `careeros_db` only. They **never** include `%LOCALAPPDATA%\CareerOS\eval\` datasets or raw email bodies (see [DATA-RULES.md](DATA-RULES.md)).

---

## 4. Restore Drill (`scripts/restore-drill.ps1`)

Test restoring your latest backup into a **throwaway volume** without touching `careeros_db`:

```powershell
# Restore latest careeros-db-*.sqlite from %LOCALAPPDATA%\CareerOS\backups
.\scripts\restore-drill.ps1

# Or specify an explicit backup file / folder / expected schema head
.\scripts\restore-drill.ps1 -BackupDir "$env:LOCALAPPDATA\CareerOS\backups" -ExpectedHead 12
```

Checks performed on the throwaway copy (`careeros_test_drill_<id>`):
- `PRAGMA integrity_check == ok`
- `PRAGMA foreign_key_check == 0`
- `schema_migrations` version equals `-ExpectedHead` (default `12`)
- Audit hash chain & daily anchors (`verify_chain_and_anchors`, mounting `careeros_audit_anchor:ro` if present)
- Prints table names, row counts, and `PASS`/`FAIL` only (never row content)
- Removes the throwaway volume automatically in `finally`

---

## 5. Production Upgrade & Preflight

```powershell
.\scripts\preflight-production.ps1 -ExpectedHead 12
.\scripts\rehearse-migration.ps1 -ExpectedHead 12
.\scripts\upgrade-production.ps1
.\scripts\smoke-real.ps1
.\scripts\check-hermes-data-integrity.ps1
```
