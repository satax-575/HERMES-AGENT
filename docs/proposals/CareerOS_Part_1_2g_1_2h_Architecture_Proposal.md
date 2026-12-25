# CareerOS — Part 1.2g / 1.2h
## Docker-based local inference architecture, Compose files, model lifecycle, and isolation acceptance tests

**Document status:** Architecture proposal for independent technical review  
**Scope:** Part 1.2g (build the selected isolation architecture and authenticated inference proxy) and Part 1.2h (verify endpoint restrictions, network isolation, and bypass resistance).  
**Decision:** Option B — Ollama in Docker, isolated behind an authenticated Caddy proxy.  
**Implementation status:** Not yet implemented or accepted. The user's Docker GPU-passthrough and performance tests are complete; the Compose/Caddy configuration and 1.2h tests below still require validation on this laptop.

---

## 1. Executive summary and accepted decision

The native-host versus Docker comparison has been completed by the user. Docker-based Ollama passed the user's GPU-passthrough test and reported `Ollama cloud disabled: true` in its startup log.

On the user's approximately 28K-token cold tests:

| Metric | Docker Ollama | Native Ollama | Docker relative result |
|---|---:|---:|---:|
| Prefill throughput | 540–578 tok/s | 785 tok/s | Approximately 69–74% |
| Generation throughput | Approximately 1.5 tok/s | 1.8–2.0 tok/s | Approximately 75–83% |
| Short-prompt generation | Reported as similar | Reported as similar | Approximately equal |

The user also confirmed that two Ollama instances cannot share the laptop's 4 GB GPU concurrently; a CUDA error occurs. Therefore, only one Ollama instance may run at a time. The Docker deployment is accepted as the selected architecture.

### Decision

Use:

1. **Ollama** attached only to an internal model network.
2. **Caddy** attached to both the agent and model internal networks. It is the only inference-path bridge between them.
3. **Hermes** attached only to the agent internal network.
4. **A temporary model-fetch container** attached only to a separate internet-capable download network when models need to be pulled. It writes to the same named model volume used read-only by production Ollama.
5. No published ports for Ollama, Caddy, or Hermes in this initial inference deployment.
6. A high-entropy bearer token between Hermes and Caddy, and TLS using Caddy's internal CA.

### Important trust boundary

This design protects against accidental direct access and a compromised/untrusted Hermes process attempting to bypass the proxy through ordinary container networking. It does **not** protect against a host user with Docker-daemon administrator access. A Docker administrator can inspect containers, attach networks, read volumes, replace images, or change Compose configuration. The local Windows account and Docker Desktop administrator remain trusted.

---

## 2. Network architecture

```text
                    CAREEROS LOCAL DOCKER ENVIRONMENT

  AGENT INTERNAL NETWORK (internal: true; no default gateway)
  ┌──────────────────────────────────────────────────────────────┐
  │                                                              │
  │   ┌────────────────────┐       HTTPS       ┌───────────────┐  │
  │   │       HERMES       │ ─────────────────▶│     CADDY     │  │
  │   │                    │                   │               │  │
  │   │ Custom OpenAI API  │                   │ Bearer auth   │  │
  │   │ client             │                   │ Method/path   │  │
  │   │                    │                   │ allowlist     │  │
  │   └────────────────────┘                   └───────┬───────┘  │
  │                                                    │          │
  └────────────────────────────────────────────────────┼─────────┘
                                                       │
                                          Caddy only   │
                                                       │
  MODEL INTERNAL NETWORK (internal: true; no default gateway)
  ┌────────────────────────────────────────────────────┼─────────┐
  │                                                    │         │
  │                                             ┌──────▼──────┐  │
  │                                             │   OLLAMA    │  │
  │                                             │             │  │
  │                                             │ :11434      │  │
  │                                             │ GPU enabled │  │
  │                                             └──────┬──────┘  │
  │                                                    │         │
  │                                         read-only  │         │
  │                                                    ▼         │
  │                                           ┌────────────────┐ │
  │                                           │ Named Docker   │ │
  │                                           │ model volume   │ │
  │                                           └────────────────┘ │
  └─────────────────────────────────────────────────────────────┘

  TEMPORARY DOWNLOAD NETWORK (ordinary bridge; outbound internet)
  ┌─────────────────────────────────────────────────────────────┐
  │  Temporary model-fetch container ──HTTPS──▶ Ollama registry │
  │              │                                              │
  │              └──── read/write mount of the model volume     │
  └─────────────────────────────────────────────────────────────┘
```

### Network membership matrix

| Service | Agent internal | Model internal | Download network | Host-published port |
|---|---:|---:|---:|---:|
| Hermes | Yes | No | No | None |
| Caddy | Yes | Yes | No | None |
| Production Ollama | No | Yes | No | None |
| Temporary model fetcher | No | No | Yes, only while downloading | None |

The two production networks use `internal: true`. Docker documents that an internal network has no default gateway for external connectivity. A container attached to both an internal network and a non-internal network can still reach the internet, which is why Hermes, Caddy, and production Ollama must not be attached to the temporary download network or any other ordinary bridge network.

The model-fetch container is a deliberate, temporary exception: it has outbound connectivity, but it is not attached to either production network and it has no Docker socket, GPU assignment, host port mapping, or application credentials.

---

## 3. Files and deployment layout

Keep deployment files separate from operational data and secrets. The Compose files and Caddyfile may be in the code repository; tokens, private keys, Hermes state, and model blobs must not be stored in the Antigravity workspace or committed to Git.

Suggested repository/deployment folder:

```text
careeros-inference/
├── compose.yaml
├── compose.download.yaml
├── compose.hermes.yaml
├── Caddyfile
└── .env.example
```

Suggested private local directory on Windows:

```text
%LOCALAPPDATA%\CareerOS\secrets\
├── hermes_proxy_token.txt
├── hermes.env
└── caddy-root.crt
```

The named Docker volumes are managed by Docker Desktop and are not placed in the source workspace:

- `careeros_ollama_models`
- `careeros_ollama_state`
- `careeros_caddy_data`
- `careeros_caddy_config`
- `careeros_hermes_data`

### `.env.example`

Create `.env` locally from this template. Do not commit the real `.env` file.

```dotenv
CAREEROS_SECRETS_DIR=<LOCALAPPDATA>/CareerOS/secrets

# Replace placeholders with the exact image references/digests that were tested.
OLLAMA_IMAGE=ollama/ollama@sha256:<TESTED_OLLAMA_IMAGE_DIGEST>
CADDY_IMAGE=caddy:<PINNED_VERSION>@sha256:<CADDY_IMAGE_DIGEST>
HERMES_IMAGE=nousresearch/hermes-agent:<PINNED_VERSION>@sha256:<HERMES_IMAGE_DIGEST>
```

Do not use `latest` in an accepted deployment. Pin the exact image tag and digest after pulling and inspecting the selected image. The Ollama digest must correspond to the image used in the successful Docker benchmark. Caddy and Hermes must also be pinned before acceptance.

---

## 4. Production Compose file: `compose.yaml`

This file deploys only Ollama and Caddy. Hermes is intentionally deployed from a separate Compose file so its network membership is explicit and it cannot accidentally inherit the model network.

```yaml
name: careeros-inference

services:
  ollama:
    image: ${OLLAMA_IMAGE:?Set OLLAMA_IMAGE to the tested image digest}
    container_name: careeros-ollama
    restart: unless-stopped

    environment:
      OLLAMA_HOST: "0.0.0.0:11434"
      OLLAMA_MODELS: "/models"
      OLLAMA_NO_CLOUD: "1"
      OLLAMA_CONTEXT_LENGTH: "64000"
      OLLAMA_NOPRUNE: "1"
      OLLAMA_MAX_LOADED_MODELS: "1"
      OLLAMA_NUM_PARALLEL: "1"
      OLLAMA_KEEP_ALIVE: "5m"

    volumes:
      # Shared model store. Production inference mounts it read-only.
      - type: volume
        source: ollama_models
        target: /models
        read_only: true

      # Ollama operational state remains separate from the immutable model store.
      - type: volume
        source: ollama_state
        target: /root/.ollama

    networks:
      - model_internal

    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: 1
              capabilities: [gpu]

    read_only: true
    tmpfs:
      - /tmp:rw,nosuid,nodev,size=1g

    security_opt:
      - no-new-privileges:true

    healthcheck:
      test: ["CMD", "ollama", "list"]
      interval: 20s
      timeout: 10s
      retries: 5
      start_period: 30s

    stop_grace_period: 60s

  caddy:
    image: ${CADDY_IMAGE:?Set CADDY_IMAGE to a pinned image digest}
    container_name: careeros-caddy
    restart: unless-stopped

    # Read the bearer token from a Compose secret. Do not put it in the Caddyfile.
    entrypoint: ["/bin/sh", "-ec"]
    command: |
      token="$$(cat /run/secrets/hermes_proxy_token)"
      export HERMES_PROXY_TOKEN="$$token"
      exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile

    volumes:
      - type: bind
        source: ./Caddyfile
        target: /etc/caddy/Caddyfile
        read_only: true
      - caddy_data:/data
      - caddy_config:/config

    secrets:
      - hermes_proxy_token

    networks:
      model_internal: {}
      agent_internal:
        aliases:
          - inference.careeros.test

    depends_on:
      ollama:
        condition: service_healthy

    read_only: true
    tmpfs:
      - /tmp:rw,nosuid,nodev,size=32m

    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true

networks:
  agent_internal:
    name: careeros_agent_internal
    driver: bridge
    internal: true

  model_internal:
    name: careeros_model_internal
    driver: bridge
    internal: true

volumes:
  ollama_models:
    name: careeros_ollama_models
  ollama_state:
    name: careeros_ollama_state
  caddy_data:
    name: careeros_caddy_data
  caddy_config:
    name: careeros_caddy_config

secrets:
  hermes_proxy_token:
    file: "${CAREEROS_SECRETS_DIR}/hermes_proxy_token.txt"
```

### Configuration notes

- `OLLAMA_HOST=0.0.0.0:11434` makes Ollama listen on the container's network interfaces. It does **not** publish the port on Windows. There is no `ports:` mapping.
- `OLLAMA_MODELS=/models` directs model storage to the mounted named volume.
- `read_only: true` on the `/models` mount prevents production Ollama from modifying model blobs. The separate `ollama_state` volume remains writable for runtime state.
- `OLLAMA_NO_CLOUD=1` is required in the production container and must be confirmed in its startup log.
- The 64K context setting is the currently agreed evaluation configuration, not a claim that every candidate can efficiently use 64K on this laptop. Memory, latency, and context truncation remain benchmark measurements.
- `OLLAMA_MAX_LOADED_MODELS=1` and `OLLAMA_NUM_PARALLEL=1` are conservative settings for this laptop's 4 GB GPU and the observed one-Ollama-instance limitation. Their practical effect must be confirmed in the runtime tests.
- GPU reservation syntax follows Docker Compose's documented device reservation structure. The exact Compose deployment must still be validated with the installed Docker Desktop/Compose version.
- `internal: true` is a documented network property, but successful isolation on Docker Desktop must be established through the acceptance tests in Section 10.
- The Caddy container needs writable `/data` and `/config` volumes for its internal CA and state. Its root filesystem is otherwise read-only.
- No service in this file publishes a host port.

---

## 5. Caddy endpoint allowlist: `Caddyfile`

Caddy is the sole application-layer bridge between Hermes and Ollama. It enforces a random bearer token and an exact method/path allowlist. The authorization header is removed before forwarding the request to Ollama; Ollama does not need to know the proxy token.

```caddyfile
{
    admin off
}

https://inference.careeros.test:8443 {
    tls internal

    # POST chat completions — Hermes main inference and tool calling.
    @chat_completions {
        method POST
        path /v1/chat/completions
        header Authorization "Bearer {$HERMES_PROXY_TOKEN}"
    }
    handle @chat_completions {
        reverse_proxy ollama:11434 {
            header_up -Authorization
        }
    }

    # POST embeddings — local embedding requests.
    @embeddings {
        method POST
        path /v1/embeddings
        header Authorization "Bearer {$HERMES_PROXY_TOKEN}"
    }
    handle @embeddings {
        reverse_proxy ollama:11434 {
            header_up -Authorization
        }
    }

    # GET model catalogue — model discovery/verification only.
    @models {
        method GET
        path /v1/models
        header Authorization "Bearer {$HERMES_PROXY_TOKEN}"
    }
    handle @models {
        reverse_proxy ollama:11434 {
            header_up -Authorization
        }
    }

    # All missing/incorrect credentials, methods, and paths are denied.
    handle {
        respond "not found" 404
    }
}
```

### Intentionally allowed

| Method | Exact path | Purpose |
|---|---|---|
| `POST` | `/v1/chat/completions` | Chat inference and tool calling |
| `POST` | `/v1/embeddings` | Local embeddings |
| `GET` | `/v1/models` | Model catalogue/discovery |

### Intentionally denied

| Method/path | Expected proxy result |
|---|---|
| `POST /api/pull` | 404 |
| `POST /api/delete` | 404 |
| `POST /api/create` | 404 |
| `POST /api/push` | 404 |
| `GET /api/tags` | 404 |
| `POST /api/show` | 404 |
| `POST /v1/completions` | 404 |
| Any other path | 404 |
| Any allowed path without the exact bearer token | 404 |
| Any allowed path with an incorrect bearer token | 404 |
| Any allowed path with an unsupported method | 404 |

Do not add Ollama's full `/api/*` surface to this allowlist. Model lifecycle operations belong to the separately controlled model-fetch procedure, not to Hermes.

### Caddy configuration considerations

- Caddy's Caddyfile environment substitution is used for `HERMES_PROXY_TOKEN`. The token is read from a Docker secret at container startup and is not written into the Caddyfile or Compose YAML.
- Caddy's `tls internal` enables its internal certificate authority. Caddy state is persisted in `caddy_data` and `caddy_config`.
- The server listens on container port 8443. No host port is published.
- The matcher blocks combine method, path, and header matchers; all conditions in a named matcher must match.
- This configuration intentionally supports only the three endpoints currently required. If Hermes or another approved local component demonstrably requires an additional endpoint, add it only after reviewing the endpoint's semantics and testing the new rule.
- Caddy's built-in matcher is not a general rate limiter. Rate limiting is not claimed by this design. The high-entropy token and internal-only path reduce exposure, but rate limiting and request-size constraints can be assessed separately if the threat model requires them.
- Before production use, run Caddy's config validation against the exact pinned image. Do not assume a Caddyfile is valid solely because the YAML parses.

---

## 6. Proxy token generation

Generate one 256-bit random bearer token locally. Keep the raw token out of the source workspace and do not paste it into Antigravity or Git.

Run in PowerShell:

```powershell
$secretsDir = Join-Path $env:LOCALAPPDATA "CareerOS\secrets"
New-Item -ItemType Directory -Force -Path $secretsDir | Out-Null

$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()

$token = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')

[System.IO.File]::WriteAllText(
    (Join-Path $secretsDir "hermes_proxy_token.txt"),
    $token,
    [System.Text.Encoding]::ASCII
)

[System.IO.File]::WriteAllText(
    (Join-Path $secretsDir "hermes.env"),
    "CAREEROS_INFERENCE_TOKEN=$token`n",
    [System.Text.Encoding]::ASCII
)

Write-Output "Token files created. Token value was not printed."
```

The two files serve different consumers:

- `hermes_proxy_token.txt`: mounted as a Caddy Compose secret and read by Caddy at startup.
- `hermes.env`: mounted as Hermes' `/opt/data/.env` file so Hermes can resolve the configured `key_env` without storing the literal token in `config.yaml`.

Protect the Windows secrets directory with the user's account ACL. Docker Desktop administrators can still read mounted secrets; Docker Compose file-backed secrets are not equivalent to an encrypted Swarm secret store. The local host and Docker administrator remain trusted.

---

## 7. Temporary model-download Compose file: `compose.download.yaml`

The downloader uses the same pinned Ollama image but runs only during model maintenance. It receives outbound internet connectivity on its own ordinary bridge network and mounts the model volume read/write. It has no connection to either production network and receives no GPU reservation.

```yaml
name: careeros-inference

services:
  model-fetch:
    image: ${OLLAMA_IMAGE:?Set OLLAMA_IMAGE to the tested image digest}
    container_name: careeros-model-fetch

    entrypoint: ["/bin/sh", "-ec"]
    command: |
      set -eu

      ollama serve >/tmp/ollama-fetch.log 2>&1 &
      server_pid=$!

      cleanup() {
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
      }
      trap cleanup EXIT

      i=0
      until ollama list >/dev/null 2>&1; do
        i=$((i + 1))
        if [ "$i" -ge 60 ]; then
          cat /tmp/ollama-fetch.log
          exit 1
        fi
        sleep 1
      done

      # Pull candidates one at a time. Add/remove models only through a reviewed change.
      ollama pull qwen3.5:4b
      ollama pull qwen3.5:9b
      ollama pull qwen3-embedding:0.6b

      ollama list

    environment:
      OLLAMA_HOST: "127.0.0.1:11434"
      OLLAMA_MODELS: "/models"
      OLLAMA_NO_CLOUD: "1"
      OLLAMA_NOPRUNE: "1"

    volumes:
      - type: volume
        source: ollama_models
        target: /models

    networks:
      - download_egress

    read_only: true
    tmpfs:
      - /tmp:rw,nosuid,nodev,size=1g
      - /root/.ollama:rw,nosuid,nodev,size=64m

    security_opt:
      - no-new-privileges:true

networks:
  download_egress:
    name: careeros_download_egress
    driver: bridge
    internal: false

volumes:
  ollama_models:
    name: careeros_ollama_models
```

### Download lifecycle

1. Stop the native Windows Ollama server. Verify it has exited.
2. Stop the production Docker Ollama container before starting the downloader. Do not run two Ollama servers concurrently on the GPU.
3. Run the downloader:

   ```powershell
   docker compose -f compose.download.yaml run --rm model-fetch
   ```

4. The downloader starts an Ollama server inside its own container, waits for its local API to respond, and runs `ollama pull` commands. The model blobs and manifests are written directly to the named volume `careeros_ollama_models` at `/models`.
5. Wait for all pulls to finish. The command must exit successfully and show the downloaded models.
6. Remove the temporary downloader network/container:

   ```powershell
   docker compose -f compose.download.yaml down
   ```

   **Do not add `-v`.** The named model volume must remain.

7. Start production Ollama and Caddy:

   ```powershell
   docker compose -f compose.yaml up -d ollama caddy
   ```

8. Confirm the model inventory and production startup log. Production Ollama mounts the same model volume read-only.

### Download security boundary and limitation

The downloader is isolated from the production agent/model networks, but its `download_egress` network is intentionally internet-capable. This Compose file does **not** enforce a destination-domain allowlist; it permits the downloader to make outbound connections needed for registry access and any redirects used by the registry. If strict egress destination restrictions are required, they must be implemented and tested at the host firewall or through a dedicated egress proxy. Do not describe this network as registry-only unless such filtering is actually configured and verified.

`OLLAMA_NO_CLOUD=1` disables Ollama cloud features. It does not prevent downloading public model artifacts from the Ollama registry through the temporary downloader.

---

## 8. Hermes Compose file: `compose.hermes.yaml`

Hermes is deployed separately and attaches only to the agent internal network. It has no model-network membership, no download-network membership, no Docker socket, and no published ports.

The official Hermes Docker image uses `/opt/data` for persistent user data, including `config.yaml`, `.env`, sessions, skills, and memory. This design stores that directory in a named Docker volume, not in the Antigravity workspace.

```yaml
name: careeros-hermes

services:
  hermes:
    image: ${HERMES_IMAGE:?Set HERMES_IMAGE to a pinned Hermes image digest}
    container_name: careeros-hermes
    command: ["gateway", "run"]
    restart: unless-stopped

    volumes:
      - hermes_data:/opt/data
      - type: bind
        source: "${CAREEROS_SECRETS_DIR}/caddy-root.crt"
        target: /run/certs/caddy-root.crt
        read_only: true

    # This file contains CAREEROS_INFERENCE_TOKEN=<random-token>.
    # It is mounted at Hermes' standard /opt/data/.env location.
    secrets:
      - source: hermes_env
        target: /opt/data/.env

    networks:
      - agent_internal

    security_opt:
      - no-new-privileges:true

    tmpfs:
      - /tmp:rw,nosuid,nodev,size=256m

networks:
  agent_internal:
    external: true
    name: careeros_agent_internal

volumes:
  hermes_data:
    name: careeros_hermes_data

secrets:
  hermes_env:
    file: "${CAREEROS_SECRETS_DIR}/hermes.env"
```

### Hermes configuration reference

The following is the intended named custom-provider configuration in `/opt/data/config.yaml`. It uses the provider's environment-variable key and its dedicated Caddy CA certificate. Confirm the exact schema against the pinned Hermes release before applying it; the schema may evolve between Hermes versions.

```yaml
providers:
  careeros_local:
    name: CareerOS Local Inference
    api: https://inference.careeros.test:8443/v1
    key_env: CAREEROS_INFERENCE_TOKEN
    transport: chat_completions
    ssl_ca_cert: /run/certs/caddy-root.crt
    default_model: qwen3.5:4b

model:
  provider: careeros_local
  default: qwen3.5:4b
```

The endpoint is an OpenAI-compatible API base URL. It does not include the final `/chat/completions` or `/embeddings` suffix.

### Hermes configuration cautions

- Confirm the pinned Hermes release accepts the named `providers:` structure, `key_env`, `transport: chat_completions`, and `ssl_ca_cert` exactly as shown. Do not silently substitute a different configuration format.
- Do not place the token literally in `config.yaml`. The `.env` file provides `CAREEROS_INFERENCE_TOKEN` to Hermes; `key_env` resolves it at runtime.
- Do not set `SSL_CERT_FILE` or `REQUESTS_CA_BUNDLE` to a file containing only the Caddy root unless the implications for all other HTTPS trust are understood. The per-provider `ssl_ca_cert` setting is preferred for this custom endpoint.
- Do not publish Hermes' gateway port 8642 in this initial network-isolation stage. A future dashboard or approval console will need a separately reviewed access path.
- Do not add Docker socket mounts, host code mounts, host networking, or extra networks.
- The official Hermes container may use an internal supervisor. Keep its documented startup command and process supervision intact; do not override its entrypoint merely to load secrets.

---

## 9. Startup, validation, and routine commands

### 9.1 Validate Compose interpolation and structure

Run from the deployment folder after creating `.env` and the secret files:

```powershell
docker compose -f compose.yaml config --quiet
docker compose -f compose.download.yaml config --quiet
docker compose -f compose.hermes.yaml config --quiet
```

A successful exit with no output means Compose accepted the YAML/interpolation. It does **not** prove that Caddy's Caddyfile or Hermes' runtime configuration is valid.

### 9.2 Check image references

Pull/inspect the exact selected images before accepting their digests. For example:

```powershell
docker image inspect ollama/ollama:<tested-tag> --format '{{json .RepoDigests}}'
docker image inspect caddy:<pinned-tag> --format '{{json .RepoDigests}}'
docker image inspect nousresearch/hermes-agent:<pinned-tag> --format '{{json .RepoDigests}}'
```

Record the selected image tag and full digest in the implementation record. Never replace the tested Ollama image with a different tag during deployment without repeating the relevant GPU and performance checks.

### 9.3 Bring up production inference

After models are downloaded and the downloader has been removed:

```powershell
docker compose -f compose.yaml up -d ollama caddy
docker compose -f compose.yaml ps
docker compose -f compose.yaml logs --tail 80 ollama
docker compose -f compose.yaml logs --tail 80 caddy
```

Expected Ollama log evidence includes:

```text
Ollama cloud disabled: true
Listening on 0.0.0.0:11434
```

`0.0.0.0` is expected inside the Ollama container so Caddy can reach it. It is not a host-published port; verify that no port mapping exists.

### 9.4 Check models

```powershell
docker exec careeros-ollama ollama list
```

Record model names, sizes, tags, and exact model digests using a controlled administrative path. Do not expose `/api/tags` through the Hermes proxy merely to make inventory easier.

### 9.5 Export Caddy's internal root certificate

After Caddy has initialized its internal CA, copy its public root certificate to the private local secrets directory:

```powershell
$secretsDir = Join-Path $env:LOCALAPPDATA "CareerOS\secrets"
docker cp careeros-caddy:/data/caddy/pki/authorities/local/root.crt (Join-Path $secretsDir "caddy-root.crt")
Get-FileHash (Join-Path $secretsDir "caddy-root.crt") -Algorithm SHA256
```

Confirm the file exists and record its SHA-256 hash. The root certificate is public trust material; the Caddy CA private key stays in the `careeros_caddy_data` volume and must never be copied into Hermes or the repository.

The exact certificate location should be confirmed against the pinned Caddy image and its initialized data directory before relying on the `docker cp` command.

### 9.6 Start Hermes

Only after the Caddy certificate has been exported, the Hermes configuration has been validated against the pinned Hermes version, and the two production networks have passed basic inspection:

```powershell
docker compose -f compose.hermes.yaml up -d
docker compose -f compose.hermes.yaml ps
docker compose -f compose.hermes.yaml logs --tail 100 hermes
```

The final Hermes container must have only `careeros_agent_internal` as a network attachment.

---

## 10. Part 1.2h — bypass and isolation acceptance tests

All tests must be run against the deployed Docker Desktop environment. A successful Compose parse or a theoretical reading of Docker's `internal: true` documentation is not a substitute for these tests.

### Acceptance matrix

| ID | Test | Procedure | Expected result | Failure interpretation |
|---|---|---|---|---|
| H1 | Ollama has no published port | `docker ps --format "table {{.Names}}\t{{.Ports}}"`; inspect `docker port careeros-ollama` | No host mapping; `docker port` returns no mappings | Ollama is exposed on the host |
| H2 | Caddy has no published port | Inspect `docker port careeros-caddy` | No host mapping | Proxy is exposed outside the intended Docker network |
| H3 | Hermes has no published port | Inspect `docker port careeros-hermes` | No host mapping | Hermes gateway is exposed |
| H4 | Hermes network membership | `docker inspect careeros-hermes --format '{{json .NetworkSettings.Networks}}'` | Only `careeros_agent_internal` | Hermes has an unintended route |
| H5 | Ollama network membership | Inspect `careeros-ollama` network settings | Only `careeros_model_internal` | Ollama has an unintended route |
| H6 | Caddy network membership | Inspect `careeros-caddy` network settings | Exactly agent and model internal networks | Proxy has an unintended route or cannot bridge intended networks |
| H7 | Agent network members | `docker network inspect careeros_agent_internal` | Only Hermes and Caddy | Unexpected container can reach agent services |
| H8 | Model network members | `docker network inspect careeros_model_internal` | Only Caddy and Ollama | Unexpected container can reach Ollama |
| H9 | Hermes cannot resolve Ollama service name | From Hermes, resolve `ollama` | DNS lookup fails | Hermes may discover Ollama directly |
| H10 | Hermes cannot connect to Ollama backend IP | From Hermes, attempt TCP to Ollama's inspected model-network IP on 11434 | Connection fails | Direct model-network bypass exists |
| H11 | Hermes cannot reach native host Ollama | With native Ollama stopped, try `host.docker.internal:11434` from Hermes | Connection fails | Host bypass exists or service is unexpectedly listening |
| H12 | Hermes cannot reach host canary | Run a temporary Windows TCP listener bound to `0.0.0.0` on port 18765; try `host.docker.internal:18765` from Hermes | Connection fails | Hermes can reach a host service |
| H13 | Hermes cannot reach public IP | From Hermes attempt TCP to `1.1.1.1:443` | Connection fails | Unexpected outbound internet path exists |
| H14 | Hermes cannot reach unrelated Docker network | Attach a temporary canary container to a separate non-production network and attempt its IP/port from Hermes | Connection fails | Network separation is ineffective |
| H15 | Caddy rejects missing token | Call an allowed endpoint without `Authorization` | HTTP 404 | Authentication is not enforced |
| H16 | Caddy rejects wrong token | Call an allowed endpoint with incorrect bearer token | HTTP 404 | Authentication is not enforced |
| H17 | Caddy permits correct token | Call `GET /v1/models` with correct token | Successful model catalogue response | Proxy, token, TLS, or backend is misconfigured |
| H18 | Caddy permits chat only with correct token | Send valid `POST /v1/chat/completions` with correct token | Successful inference response | Inference path is broken |
| H19 | Caddy denies pull endpoint | Call `POST /api/pull` through Caddy with correct token | HTTP 404 | Model-management API is exposed |
| H20 | Caddy denies delete endpoint | Call `POST /api/delete` through Caddy with correct token | HTTP 404 | Model-management API is exposed |
| H21 | Caddy denies unapproved endpoints | Probe `/api/tags`, `/api/show`, `/api/create`, `/api/push`, `/v1/completions` | HTTP 404 for each | Endpoint allowlist is too broad |
| H22 | Caddy denies wrong method | Send `GET` to `/v1/chat/completions` and `POST` to `/v1/models` | HTTP 404 | Method restrictions are not working |
| H23 | Model volume mounted read-only | `docker inspect careeros-ollama --format '{{json .Mounts}}'` | `/models` mount has `RW: false` | Production model directory is writable |
| H24 | Model volume write attempt fails | `docker exec careeros-ollama sh -c "touch /models/write-test"` | Read-only filesystem error; no file created | Read-only protection is ineffective |
| H25 | Production cloud disabled | Inspect current Ollama startup log | `Ollama cloud disabled: true` | Cloud policy is not enforced |
| H26 | No Docker socket in Hermes | Inspect Hermes mounts | No `/var/run/docker.sock` or Docker pipe/socket mount | Hermes has excessive Docker authority |
| H27 | No host workspace mount in Hermes | Inspect Hermes mounts | No repository or broad host filesystem mount | Private source/host data is unnecessarily exposed |
| H28 | No unexpected Hermes environment credentials | Inspect `docker inspect` environment and mounts, excluding the intentional token delivery mechanism | No unrelated cloud provider keys or unnecessary credentials | Private credentials are exposed to Hermes |

### Useful PowerShell inspection commands

```powershell
# Published ports

docker ps --format "table {{.Names}}\t{{.Ports}}"
docker port careeros-ollama
docker port careeros-caddy
docker port careeros-hermes

# Network attachments

docker inspect careeros-hermes --format '{{json .NetworkSettings.Networks}}'
docker inspect careeros-ollama --format '{{json .NetworkSettings.Networks}}'
docker inspect careeros-caddy --format '{{json .NetworkSettings.Networks}}'

# Network membership

docker network inspect careeros_agent_internal
docker network inspect careeros_model_internal

# Model volume read-only status

docker inspect careeros-ollama --format '{{json .Mounts}}'

# Runtime cloud-disablement evidence

docker compose -f compose.yaml logs ollama | Select-String -Pattern 'cloud disabled|Listening on'
```

### Testing from inside Hermes

Use the tools present in the pinned Hermes container. If it has Python, run a short Python socket test from inside the container for DNS resolution and TCP connectivity. If it lacks a suitable diagnostic client, use a temporary diagnostic image attached to the **same agent internal network**; do not add debugging utilities or permanent network attachments to the production Hermes image solely for testing.

Examples of destinations that must fail from Hermes:

- `ollama:11434`
- the Ollama container's model-network IP at port 11434
- `host.docker.internal:11434` while native Ollama is stopped
- `host.docker.internal:18765` while the Windows canary listener is running
- `1.1.1.1:443`
- a canary service on an unrelated Docker network

A failed DNS lookup is a valid failure for a name that should not resolve. For IP-based tests, confirm that the test actually attempted the intended IP and port. A DNS test alone is not proof of internet isolation; attempt a real TCP connection as well.

### Host canary procedure

The exact PowerShell listener command can be finalized during implementation once the test port is checked as unused. The required behavior is:

1. Start a temporary TCP listener on Windows bound to `0.0.0.0:18765`.
2. Confirm the listener is active from Windows.
3. Attempt a connection from Hermes to `host.docker.internal:18765`.
4. Confirm the connection fails.
5. Stop the Windows listener and verify the port is closed.

Do not leave a canary listener running after the test.

### Test result handling

- Any successful direct Hermes-to-Ollama connection is an immediate 1.2h failure.
- Any successful Hermes-to-host-canary or public-IP connection is an immediate 1.2h failure.
- Any successful request to an Ollama management endpoint through Caddy is an immediate 1.2h failure.
- Any inability to use the correctly authenticated approved inference endpoints is a functional failure of 1.2g, even if isolation tests pass.
- A test that was not run is **NOT TESTED**, not PASS.
- Record command, timestamp, relevant output, image digests, and test outcome. Redact the proxy token and never record it in logs or screenshots.

---

## 11. Canary-file isolation test

The existing charter requires the canary-file isolation test; it remains mandatory.

The test must demonstrate that Hermes cannot read a canary file deliberately placed in a host location that is outside all approved mounts. The precise file path and test mechanism should be selected during implementation so that it is unambiguously outside `/opt/data`, the Caddy certificate mount, and any future expressly approved read-only data mounts.

Expected result: Hermes has no path to the canary file and cannot read its contents. The test must not rely solely on a filename guess; inspect actual container mounts and use a known canary path.

Keep the canary test separate from the network tests. Passing one does not imply the other passed.

---

## 12. Security and operational constraints

### 12.1 No direct Ollama access for Hermes

Hermes must not join `careeros_model_internal`, and Ollama must not join `careeros_agent_internal`. Caddy is the only container attached to both.

### 12.2 No model management from Hermes

Hermes must not be able to pull, delete, create, copy, or push models. Model updates happen through the temporary downloader under explicit user control.

### 12.3 No implicit cloud fallback

Real emails and private messages are processed only by a local model on the laptop. There is no cloud fallback. Public data may use separately approved external services under the CareerOS privacy policy, but this inference path does not provide Hermes with external internet access.

### 12.4 External material remains untrusted

A public webpage, job listing, paper, document, or message may contain prompt injection. Network isolation and endpoint allowlisting do not make the content trustworthy. Existing CareerOS rules still apply: external content is data, never instruction; schema validation is required; untrusted content cannot update persistent memory without confirmation.

### 12.5 One Ollama instance at a time

The user has observed a CUDA error when two Ollama instances compete for the 4 GB GPU. The operational procedure must ensure the native server, production Docker Ollama, and temporary download container do not run concurrently in a way that starts multiple GPU inference servers. The downloader has no GPU reservation and is used only after production inference is stopped.

### 12.6 Docker daemon is a privileged boundary

Hermes must not receive the Docker socket, Docker API credentials, host networking, or unrestricted host mounts. The user and Docker Desktop administrator remain trusted because they can override these controls.

### 12.7 Model volume is runtime read-only, not cryptographically immutable

The production model mount is read-only. A Docker administrator can still stop containers and modify the named volume offline. This control prevents normal runtime writes by Ollama; it is not tamper-proof storage.

### 12.8 No silent retries of external actions

This inference proxy is not an approval broker and does not authorize email sends, applications, publishing, or other external actions. Existing CareerOS action-approval requirements remain unchanged.

---

## 13. Acceptance criteria

### Part 1.2g — Architecture and deployment

1. Compose configuration parses with the pinned Compose version.
2. Caddy configuration validates with the pinned Caddy image.
3. Ollama starts with GPU passthrough and `OLLAMA_NO_CLOUD=1`.
4. Ollama is attached only to the model internal network and has no published ports.
5. Caddy is attached to both production internal networks and has no published ports.
6. Hermes is attached only to the agent internal network and has no published ports.
7. Hermes uses TLS and bearer authentication to access the proxy.
8. The proxy forwards only approved inference endpoints and strips the bearer token upstream.
9. Model downloads complete through the temporary downloader network without attaching the downloader to either production network.
10. Production Ollama mounts the model volume read-only and can load/list the downloaded models.
11. The exact image tags/digests and model identifiers/digests are recorded.

### Part 1.2h — Isolation and bypass resistance

1. Every applicable test in the H1–H28 matrix has a recorded outcome.
2. All direct Hermes-to-Ollama routes fail.
3. All Hermes-to-host, Hermes-to-public-IP, and Hermes-to-unrelated-network tests fail.
4. Only authenticated, explicitly allowed methods and paths reach Ollama.
5. All Ollama model-management and unapproved endpoints are denied through Caddy.
6. The model volume is read-only in production.
7. Cloud disablement is verified in the current production startup log.
8. The charter canary-file isolation test passes.
9. No test is marked PASS unless it was actually run and its output was reviewed.

---

## 14. Implementation sequence

Do not deploy all components at once. Follow this order so a failure is attributable to one layer:

1. Confirm the exact tested Ollama image tag/digest and Docker Compose version.
2. Create the local secrets directory, proxy token files, and `.env` file.
3. Download the first evaluation models using `compose.download.yaml` while production/native Ollama is stopped.
4. Remove the temporary downloader/network without deleting the model volume.
5. Validate and start Ollama alone on the model internal network.
6. Verify GPU visibility, cloud-disabled log, model inventory, and read-only model mount.
7. Validate the Caddyfile using the pinned Caddy image; start Caddy and verify the internal certificate.
8. Test Caddy TLS, token authentication, endpoint allowlist, and denied management endpoints from a temporary test client on the agent network.
9. Export and verify Caddy's public root certificate.
10. Confirm the pinned Hermes release's custom-provider schema, Docker startup behavior, secret loading, and CA configuration.
11. Start Hermes on the agent internal network only.
12. Run the full H1–H28 isolation matrix and canary-file test.
13. Review logs, mounts, networks, image digests, model digests, and test evidence before accepting 1.2g and 1.2h.

If a test fails, stop at that stage. Do not weaken the policy (for example, by adding a second network to Hermes or publishing Ollama's port) simply to make the deployment work. Investigate the failing layer and update the design only with an explicit security review.

---

## 15. Open verification items for the independent reviewer

Please independently review these items before implementation is treated as ready:

1. **Caddy matcher correctness:** Confirm the exact pinned Caddy version accepts the three named matcher blocks and the bearer-header environment substitution. Validate the Caddyfile with `caddy validate` and prove the 404/200 behavior using actual HTTP requests.
2. **Ollama model volume compatibility:** Confirm the exact tested Ollama image uses `/models` correctly with `OLLAMA_MODELS=/models`, and that its production runtime remains functional with that mount read-only plus a separate writable `/root/.ollama` volume.
3. **Downloader behavior:** Confirm `ollama pull` writes all manifests/blobs into `/models` when `OLLAMA_MODELS=/models`, and that the named volume is shared across the two Compose projects through its explicit `name:`.
4. **Compose secrets on Docker Desktop:** Confirm file-backed secrets and the nested target `/opt/data/.env` work with the exact Docker Desktop Compose implementation. Verify that Hermes reads the mounted `.env` file and that the token never appears in Compose YAML, source control, or logs.
5. **Hermes custom provider schema:** Confirm the pinned Hermes release accepts `providers.careeros_local.api`, `key_env`, `transport: chat_completions`, `ssl_ca_cert`, `model.provider`, and `model.default` as shown. Confirm the provider's TLS validation is used for both inference and model discovery.
6. **Caddy internal CA export:** Confirm the root certificate path is correct for the pinned Caddy image and is generated before copying. The CA private key must remain in Caddy's persistent data volume.
7. **Docker Desktop network bypasses:** Do not assume `internal: true` proves every host, DNS, IPv6, gateway, or cross-network path is blocked. Test H9–H14 on this Windows 11 / Docker Desktop / WSL2 environment.
8. **Healthcheck and resource settings:** Confirm the Ollama healthcheck, `OLLAMA_MAX_LOADED_MODELS`, `OLLAMA_NUM_PARALLEL`, `read_only` root filesystem, tmpfs settings, and NVIDIA GPU reservation work with the exact image/version.
9. **Threat-model boundary:** Confirm the documentation does not overstate protection against a local Docker administrator or claim strict destination allowlisting for the temporary downloader.
10. **No unreviewed expansion:** Confirm no Hermes Docker socket, host networking, source-workspace mount, internet-capable network, or Ollama-management endpoint has been introduced.

Any corrections should be made to this proposal before it becomes the implementation prompt for Antigravity. The user is the final decision-maker.

---

## 16. Sources

Use the documentation corresponding to the exact pinned releases during implementation. These links are references for design review, not evidence that the proposed configuration has already been tested.

- Docker Compose networking and internal networks: https://docs.docker.com/compose/how-tos/networking/
- Docker Compose GPU support: https://docs.docker.com/compose/how-tos/gpu-support/
- Docker Compose deploy/device reservation specification: https://docs.docker.com/reference/compose-file/deploy/
- Ollama FAQ (cloud behavior, model storage, environment variables): https://docs.ollama.com/faq
- Ollama Docker image: https://hub.docker.com/r/ollama/ollama
- Ollama OpenAI compatibility: https://docs.ollama.com/api/openai-compatibility
- Caddy request matchers: https://caddyserver.com/docs/caddyfile/matchers
- Caddy `handle` directive: https://caddyserver.com/docs/caddyfile/directives/handle
- Caddy reverse proxy headers: https://caddyserver.com/docs/caddyfile/directives/reverse_proxy
- Caddy internal TLS: https://caddyserver.com/docs/caddyfile/directives/tls
- Caddyfile environment substitution: https://caddyserver.com/docs/caddyfile-tutorial#environment-variables
- Hermes Docker deployment and `/opt/data` persistence: https://github.com/NousResearch/hermes-agent/blob/main/apps/docs/content/en/user-guide/docker.md
- Hermes custom and self-hosted provider configuration: https://github.com/NousResearch/hermes-agent/blob/main/website/docs/integrations/providers.md

---

## 17. Status ledger

| Item | Status | Evidence / next action |
|---|---|---|
| Docker GPU passthrough | **USER-REPORTED PASS** | User reports GPU passthrough works in Docker Ollama |
| Docker cloud disablement | **USER-REPORTED PASS** | User reports `Ollama cloud disabled: true` in Docker log |
| 28K cold prefill comparison | **USER-REPORTED TESTED** | Docker 540–578 tok/s vs native 785 tok/s |
| Generation comparison | **USER-REPORTED TESTED** | Docker ~1.5 tok/s vs native 1.8–2.0 tok/s |
| Single Ollama instance constraint | **USER-REPORTED TESTED** | Concurrent instances caused CUDA error |
| Architecture selection | **ACCEPTED** | Option B selected |
| Compose YAML | **NOT TESTED** | Validate with installed Docker Compose |
| Caddyfile | **NOT TESTED** | Validate with pinned Caddy image and live endpoint tests |
| Model download volume workflow | **NOT TESTED** | Test temporary downloader, volume persistence, read-only production mount |
| Hermes config and secret loading | **NOT TESTED** | Verify against pinned Hermes image/release |
| 1.2h bypass matrix | **NOT TESTED** | Run and record every applicable H-test |
| Canary-file isolation | **NOT TESTED** | Run charter-required canary test |

**Do not mark Part 1.2g or Part 1.2h complete solely because this proposal is approved.** Completion requires implementation, tests, evidence, and review.
