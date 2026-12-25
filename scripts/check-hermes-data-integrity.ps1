<#
.SYNOPSIS
Tripwire that checks a Hermes /opt/data volume for checksum drift, ownership/mode violations, or unexpected files.

.DESCRIPTION
Compares protected files (config.yaml, SOUL.md, skills/careeros-broker/*) against
SHA-256 hashes computed from the repository's deploy/hermes/ source files (or an
optional manifest JSON). Enforces as hard failures (ok=false, exit 1):
- Any SHA-256 drift or missing protected file
- Any protected file (or skills/careeros-broker dir) owned by non-root (uid != 0) or writable by uid 10000
- Any forbidden persistent memory file (memories/MEMORY.md, memories/USER.md)
- Any unexpected file/dir outside allowlisted Hermes runtime paths
- Any entry under skills/.hub/ not matching the exact allowlist (lock.json, audit.log,
  taps.json, empty quarantine/, index-cache/*.json non-exec with size caps; NO SKILL.md,
  NO executables, NO symlinks)
- Exact path skills/.curator_state (from /opt/hermes/agent/curator.py:52) is allowed
  ONLY if regular file (no symlink, no dir), size <= 64 KiB, owner uid 0 or 10000
Runs inside a throwaway --network none container against -HermesVolume:ro.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string]$HermesVolume = "careeros_hermes_data",
    [string]$ManifestPath = "",
    [string]$WriteManifestPath = ""
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$repoRoot = Split-Path -Parent $PSScriptRoot
$hermesSrc = Join-Path (Join-Path $repoRoot "deploy") "hermes"

$protectedMap = [ordered]@{
    "config.yaml"                              = (Join-Path $hermesSrc "config.example.yaml")
    "SOUL.md"                                  = (Join-Path $hermesSrc "SOUL.md")
    "skills/careeros-broker/SKILL.md"          = (Join-Path (Join-Path (Join-Path $hermesSrc "skills") "careeros-broker") "SKILL.md")
    "skills/careeros-broker/propose_client.py" = (Join-Path (Join-Path (Join-Path $hermesSrc "skills") "careeros-broker") "propose_client.py")
}

$expectedHashes = @{}
if (-not [string]::IsNullOrWhiteSpace($ManifestPath) -and (Test-Path -LiteralPath $ManifestPath)) {
    $mj = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    foreach ($p in $mj.protected.PSObject.Properties) {
        $expectedHashes[$p.Name] = ([string]$p.Value).ToLowerInvariant()
    }
} else {
    foreach ($rel in $protectedMap.Keys) {
        $fp = $protectedMap[$rel]
        if (-not (Test-Path -LiteralPath $fp)) {
            throw "Missing source file for integrity manifest: '$fp'"
        }
        $expectedHashes[$rel] = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

if (-not [string]::IsNullOrWhiteSpace($WriteManifestPath)) {
    $mObj = [ordered]@{
        generated_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        protected    = $expectedHashes
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $parentDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($WriteManifestPath))
    if (-not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    [System.IO.File]::WriteAllText([System.IO.Path]::GetFullPath($WriteManifestPath), ($mObj | ConvertTo-Json -Depth 4), $utf8NoBom)
}

$envPath = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "inference") ".env"
$img = "python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"
if (Test-Path -LiteralPath $envPath) {
    foreach ($ln in (Get-Content -LiteralPath $envPath)) {
        if ($ln.Trim() -match '^PYTHON_IMAGE=(.+)$') { $img = $Matches[1].Trim() }
    }
}

$payload = [ordered]@{
    expected = $expectedHashes
} | ConvertTo-Json -Compress -Depth 4

$pyScript = @'
import hashlib, json, os, re, stat, sys

cfg = json.load(sys.stdin)
expected = cfg["expected"]
root = "/opt/data"

ALLOWED_ROOT_FILES = {
    ".bash_logout", ".bashrc", ".profile", ".disk_reserve", ".env", ".env.lock",
    ".no-bundled-skills", ".skills_prompt_snapshot.json", "auth.lock",
    "channel_directory.json", "config.yaml.lock", "gateway-starts.log",
    "gateway.lock", "gateway.pid", "gateway.sock", "gateway_state.json",
    "kanban.db", "kanban.db-wal", "kanban.db-shm", "kanban.db.dispatch.lock",
    "kanban.db.init.lock", "log_hash_salt", "projects.db", "projects.db-wal",
    "projects.db-shm", "response_store.db", "response_store.db-wal",
    "response_store.db-shm", "runs_idempotency.db", "runs_idempotency.db-wal",
    "runs_idempotency.db-shm", "spawn-ledger.json", "spawn-ledger.json.lock",
    "state.db", "state.db-wal", "state.db-shm", "state.db.fts_rebuild.lock",
    "state.db.quarantine.lock", "state.db.auto-maintenance.lock",
}
ALLOWED_RUNTIME_DIRS = {
    "sessions", "logs", "cache", "audio_cache", "image_cache", "backups",
    "cron", "home", "hooks", "installs", "kanban", "pairing",
    "pending_messages", "plans", "platforms", "plugin-update-checks",
    "plugins", "runtime", "skins", "state", ".local",
}
ALLOWED_SKILLS_META = {".bundled_manifest", ".bundled_references.json"}
CURATOR_STATE_NAME = ".curator_state"   # /opt/hermes/agent/curator.py:52 (regular JSON scheduler state)
CURATOR_STATE_MAX_BYTES = 65536         # 64 KiB cap (baseline=337B; no code-side cap in save_state)

# Exact skills/.hub/ allowlist from /opt/hermes/tools/skills_hub.py:525-536 (never allowlist whole dir!)
HUB_ALLOWED_FILES = {
    "lock.json": 65536,     # max 64 KB
    "audit.log": 1048576,   # max 1 MB
    "taps.json": 65536,     # max 64 KB
}
HUB_CACHE_MAX_FILES = 32          # max 32 files (baseline=0)
HUB_CACHE_MAX_BYTES = 262144      # max 256 KiB per file (baseline=0)
HUB_CACHE_MAX_TOTAL = 2097152     # max 2 MiB total (baseline=0)
HUB_CACHE_NAME_RE = re.compile(r"^[a-z0-9._-]{1,59}\.json$")  # max 64 chars total incl. .json

drift = []
missing = []
ownership_violations = []
forbidden_mem = []
unexpected = []

def check_hub(hub_dir):
    for entry in sorted(os.listdir(hub_dir)):
        fp = os.path.join(hub_dir, entry)
        rel = f"skills/.hub/{entry}"
        lst = os.lstat(fp)
        if stat.S_ISLNK(lst.st_mode):
            unexpected.append(rel + ":symlink")
            continue
        if entry in HUB_ALLOWED_FILES:
            if not stat.S_ISREG(lst.st_mode):
                unexpected.append(rel + ":not_regular_file")
            elif (lst.st_mode & 0o111) != 0:
                unexpected.append(rel + ":executable")
            elif lst.st_size > HUB_ALLOWED_FILES[entry]:
                unexpected.append(f"{rel}:oversize({lst.st_size})")
        elif entry == "quarantine":
            if not stat.S_ISDIR(lst.st_mode):
                unexpected.append(rel + ":not_dir")
            else:
                children = sorted(os.listdir(fp))
                for ch in children:
                    unexpected.append(f"skills/.hub/quarantine/{ch}")
        elif entry == "index-cache":
            if not stat.S_ISDIR(lst.st_mode):
                unexpected.append(rel + ":not_dir")
            else:
                children = sorted(os.listdir(fp))
                if len(children) > HUB_CACHE_MAX_FILES:
                    unexpected.append(f"{rel}:too_many_files({len(children)}>{HUB_CACHE_MAX_FILES})")
                total_cache_bytes = 0
                for ch in children:
                    cfp = os.path.join(fp, ch)
                    crel = f"skills/.hub/index-cache/{ch}"
                    clst = os.lstat(cfp)
                    if stat.S_ISLNK(clst.st_mode):
                        unexpected.append(crel + ":symlink")
                    elif stat.S_ISDIR(clst.st_mode):
                        unexpected.append(crel + ":subdirectory")
                    elif not stat.S_ISREG(clst.st_mode):
                        unexpected.append(crel + ":disallowed_type")
                    else:
                        if not HUB_CACHE_NAME_RE.fullmatch(ch) or ch.lower() == "skill.md":
                            unexpected.append(crel + ":disallowed_name")
                        elif (clst.st_mode & 0o111) != 0:
                            unexpected.append(crel + ":executable")
                        elif clst.st_size > HUB_CACHE_MAX_BYTES:
                            unexpected.append(f"{crel}:oversize({clst.st_size})")
                        else:
                            total_cache_bytes += clst.st_size
                            try:
                                with open(cfp, "rb") as jf:
                                    json.loads(jf.read().decode("utf-8"))
                            except Exception:
                                unexpected.append(crel + ":invalid_json")
                if total_cache_bytes > HUB_CACHE_MAX_TOTAL:
                    unexpected.append(f"{rel}:total_oversize({total_cache_bytes}>{HUB_CACHE_MAX_TOTAL})")
        else:
            unexpected.append(rel)

# Check protected files: checksum + root ownership + non-writable by uid 10000 (mode 0644 or 0444)
for rel, exp_sha in expected.items():
    fp = os.path.join(root, rel)
    if not os.path.exists(fp):
        missing.append(rel)
        continue
    lst = os.lstat(fp)
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        ownership_violations.append(f"{rel}:not_regular_file")
        continue
    h = hashlib.sha256()
    with open(fp, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    actual = h.hexdigest().lower()
    if actual != exp_sha:
        drift.append({"path": rel, "expected": exp_sha, "actual": actual})
    mode = stat.S_IMODE(lst.st_mode)
    if lst.st_uid != 0:
        ownership_violations.append(f"{rel}:uid={lst.st_uid}(expected_0)")
    if (mode & 0o022) != 0 or (mode & 0o111) != 0:
        ownership_violations.append(f"{rel}:mode={oct(mode)}(expected_0644_or_0444)")

# Check skills/careeros-broker directory ownership and mode (uid 0, mode 0755)
broker_skill_dir = os.path.join(root, "skills", "careeros-broker")
if os.path.isdir(broker_skill_dir):
    dst = os.lstat(broker_skill_dir)
    dmode = stat.S_IMODE(dst.st_mode)
    if dst.st_uid != 0:
        ownership_violations.append(f"skills/careeros-broker:uid={dst.st_uid}(expected_0)")
    if (dmode & 0o022) != 0:
        ownership_violations.append(f"skills/careeros-broker:mode={oct(dmode)}(writable_by_non_root)")

if os.path.isdir(root):
    for entry in sorted(os.listdir(root)):
        full = os.path.join(root, entry)
        if entry in expected:
            continue
        if entry == "memories":
            if os.path.isdir(full):
                for mf in sorted(os.listdir(full)):
                    forbidden_mem.append("memories/" + mf)
            continue
        if entry == "workspace":
            if os.path.isdir(full):
                for r2, _, f2s in os.walk(full):
                    for fn in sorted(f2s):
                        rel_w = os.path.relpath(os.path.join(r2, fn), root).replace("\\", "/")
                        unexpected.append(rel_w)
            continue
        if entry == "skills":
            if os.path.isdir(full):
                for se in sorted(os.listdir(full)):
                    se_path = os.path.join(full, se)
                    if se in ALLOWED_SKILLS_META:
                        continue
                    if se == CURATOR_STATE_NAME:
                        cst = os.lstat(se_path)
                        if stat.S_ISLNK(cst.st_mode):
                            unexpected.append("skills/.curator_state:symlink")
                        elif not stat.S_ISREG(cst.st_mode):
                            unexpected.append("skills/.curator_state:not_regular_file")
                        elif cst.st_size > CURATOR_STATE_MAX_BYTES:
                            unexpected.append(f"skills/.curator_state:oversize({cst.st_size})")
                        elif cst.st_uid not in (0, 10000):
                            unexpected.append(f"skills/.curator_state:bad_owner({cst.st_uid})")
                        continue
                    if se == ".hub" and os.path.isdir(se_path):
                        check_hub(se_path)
                        continue
                    if se == "careeros-broker" and os.path.isdir(se_path):
                        for bf in sorted(os.listdir(se_path)):
                            rel_b = f"skills/careeros-broker/{bf}"
                            if rel_b not in expected:
                                unexpected.append(rel_b)
                        continue
                    if se == "autonomous-ai-agents":
                        continue
                    unexpected.append("skills/" + se)
            continue
        if os.path.isdir(full):
            if entry not in ALLOWED_RUNTIME_DIRS:
                unexpected.append(entry + "/")
        else:
            if entry not in ALLOWED_ROOT_FILES:
                unexpected.append(entry)

ok = (
    len(drift) == 0
    and len(missing) == 0
    and len(ownership_violations) == 0
    and len(forbidden_mem) == 0
    and len(unexpected) == 0
)
print(json.dumps({
    "ok": ok,
    "volume": os.environ.get("CHECK_VOL", ""),
    "protected_checked": len(expected),
    "drift": drift,
    "missing_protected": missing,
    "ownership_violations": ownership_violations,
    "forbidden_memory_files": forbidden_mem,
    "unexpected_files": unexpected,
}))
sys.exit(0 if ok else 1)
'@

$b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pyScript.Replace("`r`n", "`n")))
$chkName = "careeros-test-integrity-" + ([guid]::NewGuid().ToString("N").Substring(0,8))
$res = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "-i", "--name", $chkName, "--network", "none", "-e", "CHECK_VOL=$HermesVolume", "-v", "${HermesVolume}:/opt/data:ro", "--entrypoint", "python3", $img, "-c", "import base64,sys;exec(base64.b64decode(sys.argv[1]))", $b64) -StdInText $payload
Write-Output $res.Output
exit $res.ExitCode
