# Connecting Your Real Gmail Mailbox (Part 2.8)

> **Do NOT run these steps through any coding agent.** Run every step yourself in your own browser and PowerShell 5.1 window so your real OAuth credentials and refresh tokens never enter agent context.
>
> For throwaway test-account instructions, see [PART2-USER-STEPS.md](PART2-USER-STEPS.md).

---

## 1. Sign Off Gate 2.0 First

1. Read [DATA-RULES.md](DATA-RULES.md) in full (stored vs transient data, 30-day eval TTL, never-external policy, deletion procedure).
2. Fill in your **name, date, and approved scope checkboxes** in `docs/DATA-RULES.md` §5 (**User Approval**).

---

## 2. Optional: Clear Throwaway Test Data

If you previously ran the Part 2 live test with a throwaway Gmail account:
1. Revoke the throwaway app's access in the throwaway Google Account security settings.
2. Delete the throwaway `gmail_readonly_token.json`, `gmail_send_token.json`, and `google_oauth_client.json` from `%LOCALAPPDATA%\CareerOS\secrets\` (or move them outside the folder).
3. If you want a completely clean database before ingesting real email, run a backup first (`scripts\backup-db.ps1`) and decide whether to reset `careeros_db`.

---

## 3. Create a Personal-Mode Google Cloud Project (Real Account)

> - **Personal mode** is a one-time choice, works **only** for the Google account that created it, and avoids the 7-day Testing token expiry.
> - The OAuth client secret JSON can only be downloaded **once**. Save it directly into `%LOCALAPPDATA%\CareerOS\secrets\`, never into Git or cloud sync folders.

1. Open `https://console.cloud.google.com/auth/overview/personal` signed in as your **real Gmail account**.
2. Create a new project (e.g., `careeros-personal`).
3. Choose application type **Desktop app** (keep any AI-agent checkbox **off**).
4. Accept the terms and download the JSON **immediately** to:
   `%LOCALAPPDATA%\CareerOS\secrets\google_oauth_client.json`
   Delete any copy left in `Downloads`.
5. In **APIs & Services -> Library**, search for **Gmail API** and click **Enable**.

---

## 4. Mint Separate Read-Only and Send-Only Refresh Tokens

From the repository root in Windows PowerShell 5.1:

```powershell
# 1) Read-only token (gmail.readonly ONLY) -> gmail_readonly_token.json
.\scripts\gmail-oauth-setup.ps1 -Role readonly

# 2) Send-only token (gmail.send ONLY) -> gmail_send_token.json
.\scripts\gmail-oauth-setup.ps1 -Role send
```

Each script:
- Uses an ephemeral `http://127.0.0.1:<port>` loopback callback with PKCE.
- Refuses any token whose granted scope is not **strictly** the single requested scope.
- Restricts `%LOCALAPPDATA%\CareerOS\secrets\` to your Windows user via `icacls`.
- Never writes access tokens to disk and never prints tokens.

*(If you want read-only ingestion only at first, stop after step 1 and leave send unused until you explicitly test approval-gated sending to your own address.)*

---

## 5. Validate Config, Confirm First-Sync Cap & Start

1. Confirm required secrets and single-user ACL:
   ```powershell
   .\scripts\validate-config.ps1 -RequireGmailOAuth
   ```
2. Check the bounded **first-sync cap** and **headers-first processing** defaults in `deploy/gmail/compose.gmail.yaml`:
   - `GMAIL_FIRST_SYNC_DAYS`: **`30`** (first sync fetches **last 30 days only**).
   - `GMAIL_FIRST_SYNC_MAX_MESSAGES`: **`100`** (hard cap on messages fetched during initial sync).
   - `GMAIL_MAX_MESSAGES_PER_RUN`: **`30`** (hard cap per incremental sync cycle).
   - **Headers-first processing:** `gmail-connector` fetches `format=metadata` first (`From`, `Subject`, `List-Unsubscribe`, threading headers). Obvious bulk/newsletter mail with no important keywords is classified from headers alone without ever downloading the body.
   - **Transient bodies:** Bodies fetched for non-bulk messages are analyzed strictly in RAM by local `qwen3.5:4b` via `careeros-worker` and immediately discarded (`snippet_sanitized=""`, zero raw-body columns in SQLite).
3. Start the stack:
   ```powershell
   .\scripts\stack.ps1 -Action Up -Stack all
   .\scripts\stack.ps1 -Action Status -Stack all
   ```
4. Verify in the console (`http://127.0.0.1:8787`):
   - **Sync Health (`/sync-health`)**: confirm zero auth/scope alerts and bounded sync count.
   - **Inbox (`/inbox`)**: confirm sanitized metadata & untrusted badges appear, with zero raw HTML or bodies.

---

## 6. Local Classification Evaluation (Part 2.8)

1. Open **`http://127.0.0.1:8787/email-eval`** (read-only metadata sample; zero raw bodies).
2. Label sampled emails as **Important** or **Not Important** with an optional category.
   - Labels are stored locally as IDs + labels only (`settings.email_eval_labels_v1`), never email bodies.
   - Precision, Recall, F1, TP/FP/FN/TN, and progress against Gate 2.0 targets (`>= 200` total, `>= 30` important, recall `>= 90%`, precision `>= 60%`) are computed locally.
3. Use **Clear All Labels** on `/email-eval` when finished, or follow [DATA-RULES.md](DATA-RULES.md) §4 for an offline AES-256-GCM encrypted ID-only evaluation file (`%LOCALAPPDATA%\CareerOS\eval\gmail-eval-v1.enc`, 30-day TTL).

---

## 7. Approved Send Check & Revocation

1. Before relying on outbound email, propose **one** harmless draft to your **own** address, approve it in `/approvals`, confirm it arrives, and verify `/sync-health` reconciliation matches it.
2. Never enable automatic sending — every outbound email stays hash-bound and individually approved.
## 8. Verifying Account Identity & Switching From Throwaway Account (v13)

Migration `v13` binds `email_sync_state.mailbox_email` and refuses to sync or send if either token points to a different Gmail account.

1. Check **both** tokens on the host (prints ONLY email addresses, never tokens):
   ```powershell
   .\scripts\check-gmail-accounts.ps1
   ```
2. Dry-run the audited throwaway purge & cursor reset (prints counts only, modifies nothing):
   ```powershell
   .\scripts\reset-mailbox.ps1 -ExpectedMailbox "you@gmail.com" -PurgeRecipient "old-test-mailbox@gmail.com" -DryRun
   ```
3. Run the real backup-verified reset, purge, and Hermes session wipe:
   ```powershell
   .\scripts\reset-mailbox.ps1 -ExpectedMailbox "you@gmail.com" -PurgeRecipient "old-test-mailbox@gmail.com" -PurgeHermesSessions
   ```
4. Trigger a fresh 30-day / 100-message first sync against the bound real account:
   ```powershell
   docker exec careeros-gmail-connector python3 /app/connector.py --once
   ```

