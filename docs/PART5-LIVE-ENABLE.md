# Part 5 Live Enablement Runbook (User Steps Only)

> All Part 5 adapters ship **OFF by default** and are tested only against local mocks. Never enable them until you personally complete the steps below and verify each platform's current terms and API requirements.

## 1. Instagram: Personal to Professional Account & Meta App
1. **Convert account:** Open Instagram -> Settings -> Account type and tools -> Switch to professional account (Creator or Business).
2. **Link a Facebook Page** (if required by Page Publishing Authorization).
3. **Create a Meta app** at `developers.facebook.com`, add the Instagram Platform / Content Publishing product, and request the publishing permission for your account.
4. **Generate the token locally** (never paste tokens into chat or git) and save to `%LOCALAPPDATA%\CareerOS\secrets\instagram_oauth_token.json`.
5. **Generate the HMAC key:** create a 256-bit random hex string in `%LOCALAPPDATA%\CareerOS\secrets\instagram_executor_hmac_key.txt` and restrict ACLs to your user with `icacls` (same pattern as `executor_hmac_key.txt`).

## 2. LinkedIn: Share on LinkedIn Product
1. Sign in to the LinkedIn Developer Portal, create an app, and enable the self-serve **"Share on LinkedIn"** product (`w_member_social`).
2. Complete OAuth consent locally and save the token to `%LOCALAPPDATA%\CareerOS\secrets\linkedin_oauth_token.json`.
3. Create a separate 256-bit HMAC key at `%LOCALAPPDATA%\CareerOS\secrets\linkedin_executor_hmac_key.txt` with single-user ACL.
4. Confirm in `deploy/part5/platform-endpoints.json` whether your app uses `/rest/posts` (with `Linkedin-Version: YYYYMM` + `X-Restli-Protocol-Version: 2.0.0`) or legacy `/v2/ugcPosts`.

## 3. Media Staging Options (Instagram)
Instagram fetches media from a **publicly accessible HTTPS URL** (JPEG only for images). Choose one when going live:
- **Temporary pre-signed object-store object** (e.g., S3/R2/GCS free tier): **Leaves laptop:** only the approved JPEG bytes; deleted immediately after `FINISHED`/timeout.
- **Ephemeral outbound tunnel** (e.g., Cloudflare quick tunnel) in front of the one-time-token staging server: **Leaves laptop:** only the approved JPEG bytes during the single fetch window; token invalidated on first read.
- **Keep manual (`posted_manually`)** if you prefer zero public media hosting.

## 4. Enabling the Kill Switch (Dual Gate)
Publishing requires **BOTH** gates ON:
1. Environment flag in your `.env`: `CAREEROS_LINKEDIN_ENABLED=true` and/or `CAREEROS_INSTAGRAM_ENABLED=true`, then start the optional profile:
   ```powershell
   docker compose --env-file deploy\inference\.env -f deploy\part5\compose.part5-adapters.yaml --profile linkedin up -d
   ```
2. Console DB toggle at `http://127.0.0.1:8787/calendar` (audited in `audit_events`). Turning **either** gate OFF immediately blocks execution.

## 5. What Could Not Be Verified
- LinkedIn Help Center "Prohibited Software" page (blocked by robots; automation beyond official APIs treated as prohibited).
- Exact `w_member_social` token lifetime and refresh flow.
- Exact `v2/ugcPosts` deprecation timeline vs `/rest/posts`.
- Instagram App Review scope for personal-use Creator accounts.
- Instagram 24-hour API publishing limit discrepancy (`100` vs `50` in Meta documentation; query `/{ig-user-id}/content_publishing_limit` live before raising caps).
- Live media-staging tunnel/object-store latency and cleanup behavior (only the in-memory loopback interface is built in v1).
