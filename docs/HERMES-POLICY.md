# CareerOS Hermes Integration Policy (Part 1.3)

## Objective
Run upstream Hermes Agent unmodified from a pinned container digest under least privilege, with predictable failure behavior, no bundled skills enabled by default, and a tested rollback and data-volume backup/restore procedure.

## Components
- **Pinned image:** `nousresearch/hermes-agent@sha256:9e2becbb852d515be0261ae813bffbfc5bd0389446e90e7518f93b4d58be90a0` (`Hermes Agent v1.0.8 (2026.9.24) · upstream a6a70598`, Python `3.14.9`, OpenAI SDK `2.54.0`).
- **Config template:** `deploy/hermes/config.example.yaml` (`model.provider: custom`, `model.base_url: http://inference:8080/v1`, `model.key_env: CAREEROS_INFERENCE_API_KEY`, `agent.reasoning_effort: none`, `agent.offline_wait_minutes: 0`).
- **Skill allowlist:** `deploy/hermes/allowed-skills.txt` (initially empty). Disable bundled skills via `/opt/data/.no-bundled-skills` (`hermes skills opt-out --remove --yes`). **Note:** 42 of 43 bundled skills are disabled and absent; `hermes-agent` is hardcoded in upstream `/opt/hermes/agent/skill_utils.py:240` as `ESSENTIAL_SKILLS = frozenset({"hermes-agent"})` ("Never disableable") and auto-restores on CLI launch without modifying Hermes core (forbidden by Charter Principle 9).
- **Backup/restore script:** `scripts/backup-hermes-data.ps1` (supports `-Action Backup` and `-Action Restore` against any named Docker volume, using `--network none`).
- **Tripwire allowlist (`scripts/check-hermes-data-integrity.ps1`):** In addition to exact `skills/.hub` entries, exact path `skills/.curator_state` is allowed **only** as a regular file (no symlink, no directory), size `<= 64 KiB` (`65536` bytes), owner uid `0` or `10000`. Source evidence in pinned image: `/opt/hermes/agent/curator.py:52` (`get_hermes_home() / "skills" / ".curator_state"` scheduler state JSON; 7 keys, no code-side byte cap; production baseline `337` bytes, mode `0o644`, uid `10000`). Variants such as `skills/.curator_state.bak` and `skills/curator_state` remain rejected.
- **Compose stack:** `deploy/hermes/compose.hermes.yaml` (`careeros-hermes`).

## Trust Boundaries
- **Hardening:** `mem_limit: 2g`, `pids_limit: 512`, `read_only: true`, `tmpfs: [/tmp:rw,noexec,nosuid, /run:rw,exec,nosuid]`, `cap_drop: [ALL]`, `cap_add: [SETUID, SETGID, CHOWN, DAC_OVERRIDE]`, `security_opt: [no-new-privileges:true]`.
  - **`FOWNER` intentionally omitted:** `cont-init.d/02-reconcile-profiles` logs a non-fatal warning (`chmod: changing permissions of '/run/hermes-service': Operation not permitted`, exit `1`). This warning is **accepted**; supervision and `gateway run` remain healthy.
  - **`/run` requires `exec`:** Docker mounts `tmpfs` with `noexec` by default, which breaks `s6-overlay` (`/run/s6/basedir/bin/init: Permission denied`).
  - **`CAP_KILL` dropped:** Container `root` cannot kill `hermes`-owned processes (`Operation not permitted`); stop hung CLI probes via `docker exec -u hermes` or container restart.
- **Fail-fast offline behavior:** Upstream default `agent.offline_wait_minutes` is `360` (`21600s`). Setting `agent.offline_wait_minutes: 0` eliminates the 6-hour offline wait; Hermes still runs its finite 5-cycle auto-recovery retry ladder (`APIConnectionError`, e.g. cycle 2/5 retrying in 34s) with zero cloud fallback. Always pair caller scripts with explicit hard timeouts (`timeout -s KILL` / `Invoke-ProcessWithTimeout`) as defense in depth.
- **Default thinking mode:** `agent.reasoning_effort: none` prevents Qwen3.5 thinking stalls (~90s–6m) on the 4 GB GPU; workflows may override per request.
- **No core edits & no cloud fallback:** No patches to `/opt/hermes`, no host workspace mounts, no Docker socket, no unrelated LLM provider keys.
- **Rollback:** Retain the previous pinned `HERMES_IMAGE` digest in release notes/evidence, back up `careeros_hermes_data` via `scripts/backup-hermes-data.ps1 -Action Backup` before any upgrade, restore the prior digest in `deploy/inference/.env`, and restore the backup volume if schema migration occurred.

## Tests
- Fresh volume boot with `config.example.yaml` applied: verifies schema migration preserves `model:` and `agent:` settings.
- Skill gate verification: run `hermes skills opt-out --remove --yes`, then `hermes skills list` shows `0` bundled skills active.
- Offline outage test: stop `careeros-caddy`, run `hermes chat -q ... --oneshot -Q`, confirm bounded failure with `APIConnectionError` and zero cloud fallback.
- Backup/restore drill: `scripts/backup-hermes-data.ps1` tested on a throwaway volume (`careeros-test-hermes-bk` → tar → `careeros-test-hermes-rst`) confirming exact file restoration.

## Acceptance
- Container runs with pinned digest and the 4-cap hardening profile (no `FOWNER`).
- `hermes skills list` confirms zero enabled skills matching empty `allowed-skills.txt`.
- Proxy outage fails within a bounded time without waiting 6 hours or falling back.
- Backup and restore script succeeds on a throwaway volume and fails cleanly on invalid input.

## Open Questions
- Whether future Part 2+ workflows should enable specific Hermes skills (via `allowed-skills.txt`) or rely solely on custom CareerOS broker tools.
- Whether Hermes's `/opt/data/gateway.sock` or `platforms.api_server` loopback listener (`127.0.0.1:8642`) is preferred when integrating scheduled tasks in Part 7.
