# Phase 5E Live Enablement Runbook (User Steps Only)

> All Phase 5E fetchers and the optional LinkedIn dummy-account reader ship **OFF by default** and are tested strictly against local mocks. Never enable them without reviewing each source's current terms and creating your own credentials locally.

## 1. Source Policy Summary (Checked 2026-12-22)

| Source | Hostname | Auth | Terms / Limits | Status |
|---|---|---|---|---|
| **Greenhouse** | `boards-api.greenhouse.io` | None (read-only) | No hard published numeric limit; dynamically rate-limited for traffic/security -> backoff on `429` | Adopted (mock-only in v1) |
| **Lever** | `api.lever.co` | None (read-only) | Public JSON/XML/RSS postings endpoint (`/v0/postings/{client}`) | Adopted (mock-only in v1) |
| **Ashby** | `api.ashbyhq.com` | None (read-only) | Public posting API (`/posting-api/job-board/{board}`) | Adopted (mock-only in v1) |
| **Adzuna (India)** | `api.adzuna.com` | Free `app_id` + `app_key` | Free tier for **personal job search** (commercial limited to 14d trial); India code `in`; attribution required (`"Adzuna"` 116x23px link if published publicly) | Adopted for personal use (mock-only in v1) |
| **LinkedIn Job-Alert Emails** | Via existing Gmail connector | Existing read-only Gmail token | Untrusted, processed transiently, links kept inert | Adopted |
| **LinkedIn Dummy-Account Reader** | `www.linkedin.com` | User's dummy-account creds | **Account-restriction/ban risk accepted by user (Charter Amendment 12).** Never uses real account. Max 30 GETs/day, stops on any challenge/CAPTCHA/429. | Optional, OFF by default (mock-only in v1) |

**What leaves the laptop (jobs fetcher):** ONLY your approved preference keywords and locations (plus `app_id`/`app_key` for Adzuna if enabled). Private `profile_facts`, email content, and contacts **never** leave the laptop.

## 2. Enabling Public ATS / Adzuna Fetcher
1. Register a free personal key at Adzuna (`developer.adzuna.com`) if you want India job-search results. Store credentials locally (never commit or paste into chat).
2. Create `%LOCALAPPDATA%\CareerOS\secrets\jobs_fetcher_broker_token.txt` (256-bit random hex, single-user ACL).
3. Enable `CAREEROS_JOBS_FETCHER_ENABLED=true` in `.env` and start:
   ```powershell
   docker compose --env-file deploy\inference\.env -f deploy\part5\compose.part5e-jobs.yaml --profile jobs up -d
   ```
4. Enable only the sources you want in the console (`job_sources`). Keep **applying manual** via the host-validated `https://` links in `/jobs`.

## 3. Enabling the Optional LinkedIn Dummy-Account Reader (High Ban Risk)
- **Do NOT use your real LinkedIn account.** Create a separate dummy account manually.
- Save dummy credentials to `%LOCALAPPDATA%\CareerOS\secrets\linkedin_dummy_creds.json` (single-user ACL) and create `%LOCALAPPDATA%\CareerOS\secrets\linkedin_reader_broker_token.txt`.
- Set `CAREEROS_LINKEDIN_READER_ENABLED=true` and run with `--profile linkedin-reader`.
- If the reader encounters **any** login challenge, CAPTCHA, `429`, or restriction notice, it **halts immediately** and stays halted until you manually clear the alert and re-enable it. CareerOS never solves CAPTCHAs, spoofs fingerprints, rotates proxies, applies, messages, connects, likes, or follows.

## 4. What Could Not Be Verified
- Exact numeric free-tier daily quota for Adzuna (shown only inside each user's developer dashboard).
- Greenhouse / Lever / Ashby exact per-IP defensive throttling thresholds.
- Live LinkedIn HTML DOM selectors (built and tested strictly against synthetic mock HTML fixtures).
- Live `qwen3.5:4b` criteria extraction latency on full real job descriptions.
