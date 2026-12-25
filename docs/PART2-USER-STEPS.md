# CareerOS Part 2 — Manual User Steps (Throwaway Gmail Test Account & Live Tests)

> **Do NOT run these steps through any coding agent.** Run them yourself in your own browser and PowerShell window so OAuth credentials and real Gmail tokens never enter agent context.

---

## 1. Create a Throwaway Gmail Test Account
1. Create a brand-new Gmail account used **only** for CareerOS Part 2 live testing (no real career/personal mail).
2. Send it 3–5 synthetic emails (e.g., a fake recruiter email, a fake newsletter, a fake interview invite with harmless text) from another account or self-send so there is safe test traffic.
3. Turn on 2-Step Verification on the throwaway account so Google Cloud Console access works smoothly.

---

## 2. Create a Google Cloud Project in Personal Mode
> **Important notes about Personal mode:**
> - **One-time choice:** choosing Personal mode for the project cannot be undone.
> - **Creator account only:** it works strictly for the Google account that created it.
> - **Single download:** the OAuth client secret JSON can only be downloaded **once** — save it safely directly into `%LOCALAPPDATA%\CareerOS\secrets\` (never into the Git repository or OneDrive).

Exact steps:
1. Open `https://console.cloud.google.com/auth/overview/personal` signed in as the **throwaway Gmail test account**.
2. Create the Google Cloud project (e.g. `careeros-gmail-test`).
3. Choose application type **Desktop app** (loopback IP redirect `http://127.0.0.1:<port>` is supported for Desktop apps; `127.0.0.1` is preferred over `localhost` to avoid IPv4/IPv6 resolver mismatch).
4. Accept the terms.
5. Download the OAuth client JSON **immediately and once** directly to:
   `%LOCALAPPDATA%\CareerOS\secrets\google_oauth_client.json`
6. Enable the **Gmail API**: open *APIs & Services → Library*, search for **Gmail API**, and click **Enable**.

---

## 3. Mint Separate Read-Only and Send-Only Refresh Tokens
Run both commands yourself (each opens your browser for a separate consent flow; grant only the requested scope):

```powershell
# 1) Read-only token (gmail.readonly ONLY) -> gmail_readonly_token.json
.\scripts\gmail-oauth-setup.ps1 -Role readonly

# 2) Send-only token (gmail.send ONLY) -> gmail_send_token.json
.\scripts\gmail-oauth-setup.ps1 -Role send
```

Both scripts:
- Use an ephemeral loopback listener on `http://127.0.0.1:<port>` (never `localhost`, never a public callback).
- Verify the returned granted scope contains **only** the requested scope (refuses extra scopes!).
- Store only the refresh-token credential JSON in `%LOCALAPPDATA%\CareerOS\secrets\` (UTF-8 without BOM), **never** print any token, and restrict folder ACL to your Windows user via `icacls`.

---

## 4. Initialize/Verify Secrets, Validate Config, and Run Live Tests
1. Ensure Part 2 secrets exist (`executor_hmac_key.txt`, `gmail_connector_broker_token.txt` — generated via `scripts/rotate-secrets.ps1 -Target gmail-connector` and `scripts/rotate-secrets.ps1 -Target executor-hmac`, or `scripts/setup-secrets.ps1` on a fresh setup).
2. Validate config and single-user ACL (never prints values):
   ```powershell
   .\scripts\validate-config.ps1 -RequireGmailOAuth
   ```
3. Start the production stack (pinned to `oauth2.googleapis.com` and `gmail.googleapis.com` via Squid):
   ```powershell
   .\scripts\stack.ps1 -Action Up -Stack all
   ```
4. Run the gated live verification against the **throwaway test account only**:
   ```powershell
   .\tests\part2\live\run-live-gmail.ps1 -TestAccountConfirmed -TestAddress "your-throwaway@gmail.com"
   ```
   What it checks:
   - Squid reaches `oauth2.googleapis.com:443` and `gmail.googleapis.com:443` and blocks other hosts.
   - Read-only token rejected (`403`) on `users.messages.send`.
   - Send-only token rejected (`403`) on `users.messages.list`.
   - Sends **one** synthetic test email to `-TestAddress` (your throwaway address) with a self-set RFC 5322 `Message-ID`.
   - Searches Sent via read-only token using `rfc822msgid:<id>` and confirms whether Gmail preserved the exact header verbatim.
   - Never prints tokens or secrets.
5. Delete the test email manually from the throwaway Sent/Inbox afterwards.
6. When finished testing, revoke tokens in the throwaway Google Account security settings if rotating, or delete the project once testing is done.
