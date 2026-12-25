# CareerOS Test Policy & Tiered Verification Map

Because the local laptop has a **4 GB RTX 3050 GPU** with `OLLAMA_MAX_LOADED_MODELS=1`, switching between `qwen3.5:4b` and `qwen3-embedding:0.6b` triggers a ~2–3 minute cold reload. Running the full suite on every small edit wastes ~40 minutes. This policy defines three tiers so routine changes stay fast while full acceptance gates remain strict.

## Tiers (`tests/part1/run-part1-acceptance.ps1`)

| Tier | Command Example | What Runs |
|---|---|---|
| **`fast`** | `.\tests\part1\run-part1-acceptance.ps1 -Tier fast -SecretsDir .tmp\... -CanaryDir .tmp\... -AllowSyntheticWrites` | All `fast` modules across Parts 1–5, plus the `fast` (non-LLM, non-Hermes) subset of `mixed` modules (`02`, `05`, `10`, `11`, `12`, `15`, `16`). Skips `08-gmail-phaseB` and all LLM/Hermes checks. |
| **`area`** | `.\tests\part1\run-part1-acceptance.ps1 -Tier area -Area part5 -SecretsDir .tmp\... -CanaryDir .tmp\... -AllowSyntheticWrites` | Everything (`fast` + `slow`) for the selected Part (`part1`, `part2`, `part3`, or `part5`), plus `fast` for all other Parts. |
| **`full`** | `.\tests\part1\run-part1-acceptance.ps1 -Tier full -SecretsDir .tmp\... -CanaryDir .tmp\... -AllowSyntheticWrites` | Every test in all 19 modules (`01`–`18`, incl. `03b`) across Parts 1–5. |

## Module Classification

| Module | Area | Label | Fast-Tier Behavior |
|---|---|---|---|
| `01-hygiene-and-config` | `part1` | `fast` | Runs fully (secret scan + `validate-config.ps1`). |
| `02-inference-isolation` | `part1` | `mixed` | Runs H1–H17, H19–H28, ADD-413, ADD-FAILCLOSED, ADD-CANARY. Skips `H18` (chat/embed) and `ADD-ROUTING` (Hermes). |
| `03-hermes-policy` | `part1` | `fast` | Runs fully (caps, config, skill allowlist). |
| `03b-hermes-tripwire` | `part1` | `fast` | Runs fully (clean volume, unexpected file, non-root skill, allowed/disallowed `skills/.hub`, and exact `skills/.curator_state` regular-file <=64 KiB uid 0/10000 checks per `/opt/hermes/agent/curator.py:52`). |
| `04-db-and-broker` | `part1` | `fast` | Runs fully (schema, PRAGMAs, backup/restore, authz matrix, caps, net matrix). |
| `05-analysis-worker` | `part1` | `mixed` | Runs `1.7-INSPECT`, `1.7-NET-ISOLATION`, `1.7-SCHEMA-VALIDATION`. Skips `1.7-TOKEN-SCOPE` and `1.7-PROMPT-INJECTION`. |
| `06-approval-audit-console` | `part1` | `fast` | Runs fully (state machine, approvals, XSS, audit chain). |
| `07-gmail-phaseA` | `part2` | `fast` | Runs fully (schema v3, Squid allowlist, mock token scopes, net matrix, sync faults). |
| `08-gmail-phaseB` | `part2` | `slow` | **Skipped** in `fast` (LLM email pipeline, injection fixtures, real Hermes injection). |
| `09-gmail-phaseC` | `part2` | `fast` | Runs fully (HMAC executor, send policy, dashboard isolation, mock reconciliation, audit). |
| `10-memory-phaseA` | `part3` | `mixed` | Runs `3.1-*` and `3.2-HERMES-CHANNELS`. Skips `3.2-HERMES-WRITE-DENY` and `3.3-LIVE-SNAPSHOT-FIRST`. |
| `11-knowledge-hybrid-phaseB` | `part3` | `mixed` | Runs `3.5-VECTOR-BENCH-CAP` and `3.6-COMMITMENT-GATE`. Skips `3.4-*`, `3.5-HYBRID-RRF`, `3.5-REINDEX-DIGEST`. |
| `12-cascade-eval-restore-phaseC` | `part3` | `mixed` | Runs `3.7-HISTORY-SCRUB-HMAC`, `3.7-SENTINEL-RAWBYTES`, `3.8-BACKUP-RESTORE`. Skips `3.7-CONSOLE-XSS-EXPORT` and `3.8-EVAL-30Q`. |
| `13-part5-contacts` | `part5` | `fast` | Runs fully (migration v6, channel extensibility, candidate heuristic, merge/cascade, redaction, no-egress, `/contacts` XSS). |
| `14-part5-drafts-caps` | `part5` | `fast` | Runs fully (60+ adversarial grounding cases, re-validation, cap/cooldown race, ceiling 100, all-`send_email` cap, no-CV, commitment link). |
| `15-part5-linkedin-calendar` | `part5` | `mixed` | Runs fast alert parser, mock adapter isolation/kill-switch/default-off/staging/CSP/XSS checks; skips slow worker alert extraction in `fast`. |
| `16-part5-eval-hardening` | `part5` | `mixed` | Runs candidate eval, sentinel deleted PII, backup/restore v6, replay dedupe; skips slow `5.7-DRAFT-EVAL-30` in `fast`. |
| `17-part5e-jobs` | `part5` | `fast` | Runs fully (migration v7, dedupe, 60-job deterministic fit, XSS/URL safety, retention, alert parser, fetcher/reader guards). |
| `18-part5f-monitor-ask` | `part5` | `fast` | Runs fully (real 429 Retry-After, HTTP mock reader log, v7 backup/restore, v8 monitor 120-mail eval, Ask 50-question eval). |

## Change Map (What to Run)

| Files / Area Changed | Required Verification |
|---|---|
| `deploy/`, networks, token/secrets scripts, broker authentication, or schema migrations | **Part 1 isolation modules** (`-Modules 01,02,03,03b,04`) **plus `-Tier fast`** (all parts). |
| `deploy/hermes/`, `SOUL.md`, skills, or Hermes config | **`3.2-HERMES-WRITE-DENY`**, **`3.3-LIVE-SNAPSHOT-FIRST`**, **`ADD-ROUTING`**, and the **tripwire module (`03b-hermes-tripwire`)**. |
| `services/worker/`, extraction schemas, or system prompts | Same as above **plus injection & ingestion modules** (`05`, `08`, `11`). |
| `services/broker/part5.py`, `jobs_5e.py`, `monitor_5f.py`, `ask_5f.py`, `services/part5-adapters/`, or `deploy/part5/` | **`-Tier area -Area part5`** (`13`–`18`) **plus `-Tier fast`** (`01`–`12`). |
| Single feature area (e.g. Gmail connector, memory console UI) | **`-Tier area -Area <part>`** (full for that area + `fast` for the rest). |
| **Each development batch** | That batch's new tests **plus `-Tier fast`** of earlier parts. |
| **End of a Part** or **before a production upgrade** | Full run waived by user decision 2026-12-22. Run `-Tier full` only when (a) the user asks, (b) a fast or area failure cannot be explained by a targeted rerun, or (c) a change touches network isolation, token scoping, authentication or migrations in a way the change-map rows do not cover. |

## Script Coverage Note

`scripts/upgrade-production.ps1`, `scripts/stack.ps1`, and `scripts/smoke-real.ps1` have **no automated acceptance module** in the runner and are covered only by manual throwaway runs.

## Reporting Rules

- Every runner invocation prints each skipped module/test and the exact reason it was skipped.
- Skipped (`NOT RUN` in fast/area mode) checks do **not** fail the tier exit code, but are listed explicitly in the generated markdown report.
