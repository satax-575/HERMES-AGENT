# CareerOS Part 1.2g / 1.2h — Local Inference & Agent Isolation Architecture

## Objective
Run local Ollama inference behind an authenticated allowlist reverse proxy (Caddy) so Hermes can run inference locally with zero direct access to Ollama, the host, model-management APIs, or the internet.

## Components
- **Pinned images:**
  - `ollama/ollama@sha256:d77166071334b4e4f1047054cbf9492e444b2d34dcd4b4dea571ef3aeeed896d` (`0.40.25`)
  - `caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0` (`v2.11.9`)
  - `nousresearch/hermes-agent@sha256:9e2becbb852d515be0261ae813bffbfc5bd0389446e90e7518f93b4d58be90a0` (`v1.0.8 (2026.9.24) · upstream a6a70598`)
- **Production stacks:**
  - `careeros-inference` (`deploy/inference/compose.yaml`): `careeros-ollama` (GPU, `/models:ro`, `OLLAMA_NO_CLOUD=1`, `OLLAMA_NOPRUNE=1`, `OLLAMA_CONTEXT_LENGTH=64000`, `OLLAMA_MAX_LOADED_MODELS=1`, `OLLAMA_NUM_PARALLEL=1`, `OLLAMA_MAX_QUEUE=8`, `read_only: true`, `tmpfs: /tmp`, `no-new-privileges:true`) and `careeros-caddy` (alias `inference`, `cap_drop: ALL`, `read_only: true`, Compose secret `/run/secrets/careeros_proxy_token`).
  - `careeros-hermes` (`deploy/hermes/compose.hermes.yaml`): `careeros-hermes` (`gateway run`, named volume `careeros_hermes_data:/opt/data`, `env_file` from `${CAREEROS_SECRETS_DIR}/hermes.env`, `mem_limit: 2g`, `pids_limit: 512`, `read_only: true`, `tmpfs: [/tmp:rw,noexec,nosuid, /run:rw,exec,nosuid]`, `cap_drop: [ALL]`, `cap_add: [SETUID, SETGID, CHOWN, DAC_OVERRIDE]`, `no-new-privileges:true`).
- **Temporary downloader:** `careeros-model-fetch` (`deploy/inference/compose.download.yaml`), no GPU, `OLLAMA_NOPRUNE=1`, `deploy/inference/allowed-models.txt` (`qwen3.5:4b`, `qwen3-embedding:0.6b`).
- **Proxy (`deploy/inference/Caddyfile`):** Plain HTTP `:8080`, `admin off`, `auto_https off`, `max_size 4MB` (HTTP `413`), 20m upstream timeouts, strict allowlist (`POST /v1/chat/completions`, `POST /v1/embeddings`, `GET /v1/models`), bearer auth, `header_up -Authorization`, default `404`.
- **Operations:** `scripts/pin-images.ps1`, `scripts/seed-model-volume.ps1` (copies `manifests`, `blobs`, `manifests-v2`, `metadata`), `scripts/stack.ps1`, `scripts/validate-config.ps1`, `scripts/rotate-secrets.ps1`, `scripts/scan-secrets.ps1`, `scripts/backup-hermes-data.ps1`.

## Trust Boundaries
- **Networks:**
  - `careeros_agent_internal` (`internal: true`): `careeros-hermes`, `careeros-caddy` (alias `inference`).
  - `careeros_model_internal` (`internal: true`): `careeros-caddy`, `careeros-ollama`.
  - `careeros_model_fetch_net` (internet-capable, temporary only): `careeros-model-fetch`.
- **No published ports, no host networking, no Docker socket, no host workspace mounts.**
- **Accepted v1 limitations (Charter Amendment 8):**
  - Plain HTTP on `careeros_agent_internal` (no TLS in v1).
  - Hermes receives `CAREEROS_INFERENCE_API_KEY` via `env_file`, which is **not** equivalent to Docker secret-mount isolation (visible in `docker inspect` / `/proc/<pid>/environ`).
- **Verified Round 2 runtime constraints:**
  - Single Ollama instance at a time (4 GB VRAM GPU).
  - Ollama `0.40.25` requires `manifests-v2` and `metadata` pre-seeded alongside `manifests` and `blobs` when `/models` is mounted `:ro`.
  - Hermes `cap_add` requires `[SETUID, SETGID, CHOWN, DAC_OVERRIDE]`; `FOWNER` is intentionally omitted (accepted non-fatal `02-reconcile-profiles` `chmod` warning).
  - Hermes `/run` `tmpfs` requires `exec` for `s6-overlay` (`/run/s6/basedir/bin/init`).
  - `CAP_KILL` is dropped in Hermes, so container `root` cannot kill `hermes`-owned processes (`docker exec -u hermes` is required).
  - Default Qwen3.5 thinking is disabled on `/v1/chat/completions` via `"reasoning_effort": "none"` (`"think": false` is ignored).
  - `agent.offline_wait_minutes: 0` eliminates Hermes's 6-hour (`21600s`) offline wait; Hermes still runs a finite 5-cycle auto-recovery ladder, so callers must enforce hard timeouts.
  - Docker admin remains a trusted boundary; `/models:ro` is runtime read-only, not cryptographically immutable.

## Tests
- `tests/isolation/run-1.2h.ps1`: H1–H28, `ADD-413` (via `http.client`), `ADD-FAILCLOSED`, `ADD-ROUTING` (with bounded timeout as `-u hermes`), `ADD-CANARY` (`lstat`, `stat.S_ISREG`, `O_RDONLY|O_NONBLOCK`, skips `/proc`/`/sys`/`/dev`, 2 MB cap, 90s scan timeout).
- Wire-level `Authorization`-strip proof against a mock `ThreadingHTTPServer` upstream (`tests/isolation/results/part-b4-auth-strip.txt`).
- Unified runner `tests/part1/run-part1-acceptance.ps1` running modules `01-hygiene-and-config`, `02-inference-isolation`, and `03-hermes-policy`.

## Acceptance
- All 37 checks pass (32/32 in `02-inference-isolation`, 2/2 in `01-hygiene-and-config`, 3/3 in `03-hermes-policy`), `0` `TIMEOUT`, `0` `NOT RUN`.
- `careeros_ollama_models` preserved across teardown; `ollama-test` and native Ollama untouched; evidence recorded in `docs/evidence/1.2g-run-20261221.md` and `docs/evidence/batchA-20261221.md`.

## Open Questions
- Whether `careeros-model-fetch` (`compose.download.yaml`) should later be exercised end-to-end when adding a future model (currently validated via `compose config` only because models were seeded).
- Whether Part 7 scheduled tasks should invoke Hermes via `/opt/data/gateway.sock` or enable `platforms.api_server` on loopback `127.0.0.1:8642`.
