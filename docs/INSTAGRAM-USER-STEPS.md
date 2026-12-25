# Instagram Integration User Steps (Layer A Default + Layer B Unified Login)

> **Default state:** **Manual mode (API not connected)**. Layer B (Meta API publishing) ships **OFF** behind the dual kill switch (env `CAREEROS_INSTAGRAM_ENABLED=true` AND DB `publish_enabled_instagram=true`). Never paste authorization codes, access tokens, or app secrets into chat or git.

---

## Layer A — Local Content Management (Active Default)

1. Open `http://127.0.0.1:8787/instagram` (displays **"Manual mode (API not connected)"**).
2. Save **Content Ideas**, browse **Starter Caption Templates**, and manage **Hashtag Sets** (max 30 unique tags). Optional local worker drafting (`Generate draft`) uses `qwen3.5:4b` strictly grounded in approved facts.
3. Create a draft with caption (max 2,200 chars), hashtags, planned date, and user-prepared media metadata (`filename`, JPEG/PNG, user-entered dimensions/size, optional SHA-256, alt text).
4. Approve the hash-bound `publish_post` proposal on `/approvals`.
5. Open `/instagram/drafts/<id>/pack` (read-only caption `<textarea>`) or download **`pack.txt`** (zero JS), publish manually, and record **posted date** + optional **`https://` post URL** (rendered inert with `rel="noopener noreferrer"`).

---

## Layer B — Optional API Publishing (Unified Login via `graph.facebook.com`)

> Layer B is **image-only (`JPEG`)** and requires **a user-supplied public `https://` JPEG URL per post** (no tunnel is used). If no public HTTPS URL is provided, the executor returns `post_manually_required`.

### 1. Public HTTPS Redirect URI (GitHub Pages Recipe)
Meta's **Valid OAuth Redirect URIs** rejects `https://localhost:8443/callback` (*"Enter a valid HTTPS URL"*). Use a static page you control that **never sends the code anywhere** — for example GitHub Pages:

1. Create a tiny **public** GitHub repository (e.g. `careeros-oauth-callback`).
2. Add one static file named `callback.html` (zero JavaScript, zero analytics, zero external requests):
   ```html
   <!doctype html>
   <meta charset="utf-8">
   <title>OAuth Callback</title>
   <p>Copy the full URL from your browser address bar and paste it into the CareerOS PowerShell prompt.</p>
   <p>This page stores and sends nothing.</p>
   ```
3. In the repository **Settings -> Pages**, deploy from branch `main` / `/ (root)`.
4. Wait ~1 minute until `https://<your-github-username>.github.io/careeros-oauth-callback/callback.html` loads cleanly.
5. **Security note:** Because the `code` appears briefly in the query string, close the browser tab immediately after copying the address-bar URL, and never share or bookmark it.

*(Any other static `https://` page you control works the same way — just pass its exact URL via `-RedirectUri`.)*

### 2. Meta App Dashboard Setup
1. Confirm your **CareerOS** app is owned by your **Business Portfolio** and stays in **Development Mode** (App Review is **not** required for Instagram Business accounts you own or users holding a role on the app; **Standard Access** covers this).
2. Add **Facebook Login for Business** and open **Use Cases -> Manage messaging & content on Instagram -> Customize -> API setup with Unified login**.
3. Create a **configuration** (`config_id`) requesting **ONLY these two permissions**:
   - `instagram_basic`
   - `instagram_content_publish`  
   *(Do NOT select messaging, comments, or insights permissions.)*
4. Choose token expiration in the configuration (**Never expire** or fixed window such as 60 days).
5. Ensure your **Business** Instagram account is assigned to your Business Portfolio in **Meta Business Settings** (otherwise `/me/assigned_instagram_accounts` returns empty `{"data":[]}`).
6. Add your **Instagram/Meta account** as an Administrator/Developer/Tester under **App Roles** if not already listed.
7. Under **Facebook Login for Business -> Settings -> Client OAuth Settings -> Valid OAuth Redirect URIs**, register your **exact** public HTTPS URL:
   `https://<your-github-username>.github.io/careeros-oauth-callback/callback.html`

### 3. Run the Local OAuth Helper (User-Run Only)
```powershell
cd "<path-to-repo>"
.\scripts\instagram-oauth-setup.ps1 `
  -ConfigId "<YOUR_CONFIG_ID>" `
  -RedirectUri "https://<your-github-username>.github.io/careeros-oauth-callback/callback.html"
```
- Uses `https://www.facebook.com/dialog/oauth` with `config_id` and a freshly generated 256-bit random **`state`** CSRF token (no `scope=` param, no local listener required).
- Paste **the full redirected URL** from the browser address bar (or the raw code plus its returned `state`). The script verifies **`https://` only**, exact **`redirect_uri` match**, matching **`state`**, and non-empty **`code`**.
- **Always** sends the **exact same `redirect_uri`** in `GET https://graph.facebook.com/<ApiVersion>/oauth/access_token`.
- Reads `client_business_id`, discovers your assigned account via `/me/assigned_instagram_accounts`, and writes `%LOCALAPPDATA%\CareerOS\secrets\instagram_oauth_token.json` with a single-user ACL. Never prints authorization codes, app secrets, or access tokens.
- Also create a 256-bit hex HMAC key at `%LOCALAPPDATA%\CareerOS\secrets\instagram_executor_hmac_key.txt` (single-user ACL).

### 4. Enable Real Mode & Automated Broker Pull (Dual Kill Switch)
1. **Default stays Manual mode.** Only enable Layer B when you want API publishing. Default stacks (`upgrade-production.ps1`, `stack.ps1 -Action Up -Stack all`) start **zero** adapters.
2. **Exact ordered user sequence:**
   - **(a) Create missing broker↔adapter token** (never touches existing secrets or `memory_tombstone_key.txt`):
     ```powershell
     .\scripts\setup-secrets.ps1 -OnlyMissing
     ```
     *(Also ensure `instagram_executor_hmac_key.txt` exists as 64 hex chars with single-user ACL — already present if you ran the live test.)*
   - **(b) Upgrade the main stack** (creates `careeros_instagram_exec_internal` network, binds `broker-ig:8004` ONLY on that network with `instagram_adapter_broker_token` + `instagram_executor_hmac_key` mounted `:ro`, migrates DB to `v14`, starts zero adapters):
     ```powershell
     .\scripts\upgrade-production.ps1
     ```
   - **(c) Start the isolated Instagram adapter** (`careeros-instagram` joins `careeros_instagram_exec_internal` as external, reaches ONLY `broker-ig:8004` and its own `graph.facebook.com`-only Squid, opens ZERO listening ports):
     ```powershell
     $env:CAREEROS_INSTAGRAM_ENABLED = "true"
     docker compose -p careeros-instagram --env-file deploy\inference\.env -f deploy\part5\compose.part5-adapters.yaml --profile instagram up -d --build
     ```
   - **(d) Enable in the browser:** Open `http://127.0.0.1:8787/settings`, switch **Mode** to **`real`**, check **Enable Instagram auto-publish**, click **Save Settings**. Turning **either** switch OFF stops automation immediately.
   - **(e) Schedule & approve a post:** Create a draft on `/instagram` with a direct public `https://` **JPEG** URL (no PNG, no hotlink/bot-blocked host like Wikimedia thumbnails, no tunnel) and optional `schedule_not_before` / `schedule_not_after`. Approve it on `/approvals`, then watch **Recent Automated Publish Runs** on `/instagram` update to `succeeded`, `failed_definitive`, or `uncertain` (`uncertain` is **never** blindly retried).
3. **Disable immediately:**
   - In `http://127.0.0.1:8787/settings`: switch **Mode** back to `mock (default)`, uncheck **Enable Instagram auto-publish**, click **Save Settings**.
   - Stop the isolated container:
     ```powershell
     Remove-Item Env:CAREEROS_INSTAGRAM_ENABLED -ErrorAction SilentlyContinue
     docker compose -p careeros-instagram --env-file deploy\inference\.env -f deploy\part5\compose.part5-adapters.yaml --profile instagram down
     ```
4. **Verification status:** Live single-post publish via `docker exec` **PASS** (media ID `17997868440079244`). Live automated pull-loop publish over `careeros_instagram_exec_internal` (`broker-ig:8004`) is **NOT RUN** (in-process E2E mock suite **9/9 OK**).

### 5. What Stays UNVERIFIED Until a Live Attempt
- Whether Meta accepts the GitHub Pages callback URL without extra domain/app-settings checks or a Privacy Policy URL.
- Exact Meta App Dashboard `config_id` wizard fields (whether Meta forces extra bundled selections).
- Whether Meta requires `redirect_uri` on `GET /oauth/access_token` (the script now always sends it verbatim — confirm Meta accepts it cleanly).
- Exact active Graph API version string (`v21.0` default vs newer `v27.0` deprecation schedule).
- Live `/{ig_user_id}/content_publishing_limit` quota (`50` vs `100` per 24h in Meta docs; executor enforces `min(broker cap, API quota)`).
- Whether `/me/assigned_instagram_accounts` returns your Business account immediately or needs manual Business Settings reassignment.
- Live `container_status` polling timing and BISU token refresh API behavior.
