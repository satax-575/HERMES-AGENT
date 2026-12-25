<#
.SYNOPSIS
Idempotent production upgrade script for CareerOS (Parts 1, 2, and 3).

.DESCRIPTION
1. Checks that nothing else is using the GPU (unless -SkipGpuCheck).
2. Verifies all required secrets exist (explicitly checking tombstone key and Gmail secrets). Never prints values.
3. Creates a timestamped, single-user ACL-restricted backup folder and backs up careeros_db and careeros_hermes_data.
4. Rebuilds local images (broker, worker, console, gmail-connector, gmail-executor).
5. Syncs deploy/hermes/config.example.yaml, SOUL.md, and skills/careeros-broker/* into the Hermes volume
   (root:root, mode 644/755, never touching sessions or state.db) and verifies SHA-256 checksums.
6. Starts ALL stacks (inference, gmail, control, hermes).
7. Confirms DB migration version equals head (14) and all containers are running/healthy.
8. Runs scripts/check-hermes-data-integrity.ps1.
9. Runs scripts/smoke-real.ps1 (unless -SkipSmoke).
10. Prints exact rollback commands.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string]$SecretsDir = "",
    [string]$DbVolume = "careeros_db",
    [string]$HermesVolume = "careeros_hermes_data",
    [string]$AnchorVolume = "careeros_audit_anchor",
    [string]$BackupRoot = "",
    [string]$OverrideInference = "",
    [string]$OverrideControl = "",
    [string]$OverrideHermes = "",
    [switch]$MockGmail,
    [int]$ConsolePort = 8787,
    [switch]$SkipGpuCheck,
    [switch]$SkipSmoke
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$repoRoot = Split-Path -Parent $PSScriptRoot
$baseEnvPath = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "inference") ".env"
if (-not (Test-Path -LiteralPath $baseEnvPath)) {
    throw "Missing '$baseEnvPath'. Run scripts/pin-images.ps1 first."
}

$resolvedSecretsDir = if (-not [string]::IsNullOrWhiteSpace($SecretsDir)) {
    [System.IO.Path]::GetFullPath($SecretsDir)
} else {
    Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "secrets"
}

$resolvedBackupRoot = if (-not [string]::IsNullOrWhiteSpace($BackupRoot)) {
    [System.IO.Path]::GetFullPath($BackupRoot)
} else {
    Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "backups"
}

$EXPECTED_MIGRATION_HEAD = 15

# 1. GPU & conflicting Ollama check
if (-not $SkipGpuCheck) {
    Write-Host "[1/9] Checking GPU and conflicting Ollama processes..."
    $nativeOllama = @(Get-Process -Name "ollama*" -ErrorAction SilentlyContinue)
    $gpuRes = Invoke-Native -FilePath "nvidia-smi" -Arguments @("--query-compute-apps=pid,process_name,used_memory", "--format=csv,noheader")
    $ollamaTestRes = Invoke-Native -FilePath "docker" -Arguments @("inspect", "--format", "{{.State.Running}}", "ollama-test")
    if ($nativeOllama.Count -gt 0) {
        throw "Native Ollama process detected ($($nativeOllama.Name -join ', ')). Stop it before upgrading."
    }
    if ($ollamaTestRes.ExitCode -eq 0 -and $ollamaTestRes.Stdout -eq "true") {
        throw "Container 'ollama-test' is currently running and may hold the GPU. Stop it before upgrading."
    }
    if ($gpuRes.ExitCode -eq 0 -and (-not [string]::IsNullOrWhiteSpace($gpuRes.Stdout))) {
        # Allow careeros-ollama itself during idempotent re-runs
        $ownRes = Invoke-Native -FilePath "docker" -Arguments @("inspect", "--format", "{{.State.Running}}", "careeros-ollama")
        if (-not ($ownRes.ExitCode -eq 0 -and $ownRes.Stdout -eq "true")) {
            throw "Another process appears to be using the GPU: $($gpuRes.Stdout)"
        }
    }
} else {
    Write-Host "[1/9] GPU check skipped (-SkipGpuCheck)."
}

# 2. Required secrets preflight (NEVER prints values)
Write-Host "[2/9] Verifying required secrets (no values printed)..."
if (-not (Test-Path -LiteralPath $resolvedSecretsDir)) {
    throw "Secrets directory not found: '$resolvedSecretsDir'."
}
$requiredPart1 = @(
    "hermes_proxy_token.txt",
    "worker_proxy_token.txt",
    "hermes_broker_token.txt",
    "console_broker_token.txt",
    "console_session_secret.txt",
    "console_passphrase.hash",
    "hermes.env"
)
$requiredGmail = @(
    "gmail_connector_broker_token.txt",
    "executor_hmac_key.txt"
)
if (-not $MockGmail) {
    $requiredGmail += @("google_oauth_client.json", "gmail_readonly_token.json", "gmail_send_token.json")
}
$requiredPart3 = @("memory_tombstone_key.txt", "chat_proxy_token.txt", "chat_broker_token.txt")
$requiredIgBroker = @("instagram_adapter_broker_token.txt", "instagram_executor_hmac_key.txt")

$missing = New-Object System.Collections.Generic.List[string]
foreach ($sf in ($requiredPart1 + $requiredGmail + $requiredPart3 + $requiredIgBroker)) {
    $fp = Join-Path $resolvedSecretsDir $sf
    if ((-not (Test-Path -LiteralPath $fp)) -or ((Get-Item -LiteralPath $fp).Length -eq 0)) {
        $missing.Add($sf)
    }
}
if ($missing.Count -gt 0) {
    $hint = @()
    if ($missing -contains "memory_tombstone_key.txt") { $hint += "Run: .\scripts\rotate-secrets.ps1 -Target tombstone-key" }
    if ($missing -contains "gmail_connector_broker_token.txt") { $hint += "Run: .\scripts\rotate-secrets.ps1 -Target gmail-connector" }
    if ($missing -contains "executor_hmac_key.txt") { $hint += "Run: .\scripts\rotate-secrets.ps1 -Target executor-hmac" }
    if ($missing -contains "instagram_adapter_broker_token.txt") { $hint += "Run: .\scripts\setup-secrets.ps1 -OnlyMissing" }
    if ($missing -contains "instagram_executor_hmac_key.txt") { $hint += "Create instagram_executor_hmac_key.txt (64 hex chars, single-user ACL)" }
    if (($missing -contains "gmail_readonly_token.json") -or ($missing -contains "gmail_send_token.json")) { $hint += "Run: .\scripts\gmail-oauth-setup.ps1 -Role readonly / send" }
    throw "Missing or empty secret file(s) in '$resolvedSecretsDir': $($missing -join ', '). $($hint -join '; ')"
}

# Build temporary env file pointing to -SecretsDir
$tmpDir = Join-Path $repoRoot ".tmp"
if (-not (Test-Path -LiteralPath $tmpDir)) { New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null }
$tempEnvPath = Join-Path $tmpDir ("upgrade-" + ([guid]::NewGuid().ToString("N")) + ".env")
$outLines = New-Object System.Collections.Generic.List[string]
$replacedSec = $false
foreach ($line in (Get-Content -LiteralPath $baseEnvPath)) {
    if ($line.Trim() -match '^CAREEROS_SECRETS_DIR=') {
        $outLines.Add("CAREEROS_SECRETS_DIR=" + $resolvedSecretsDir)
        $replacedSec = $true
    } else {
        $outLines.Add($line)
    }
}
if (-not $replacedSec) { $outLines.Add("CAREEROS_SECRETS_DIR=" + $resolvedSecretsDir) }
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($tempEnvPath, (($outLines -join "`n") + "`n"), $utf8NoBom)

$pyImg = "python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"
$hermesImg = ""
foreach ($ln in (Get-Content -LiteralPath $baseEnvPath)) {
    if ($ln.Trim() -match '^HERMES_IMAGE=(.+)$') { $hermesImg = $Matches[1].Trim() }
}

$infCompose = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "inference") "compose.yaml"
$gmailCompose = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "gmail") "compose.gmail.yaml"
$gmailMockCompose = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "gmail") "compose.gmail.mock.yaml"
$ctrlCompose = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "control") "compose.control.yaml"
$hermesCompose = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "hermes") "compose.hermes.yaml"

try {
    # 3. Timestamped, ACL-restricted backup of careeros_db and careeros_hermes_data
    $stamp = (Get-Date).ToString("yyyyMMdd-HHmmss")
    $backupDir = Join-Path $resolvedBackupRoot ("upgrade-" + $stamp)
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $aclRes = Invoke-Native -FilePath "icacls" -Arguments @($backupDir, "/inheritance:r", "/grant:r", "${currentUser}:(OI)(CI)F")
    if ($aclRes.ExitCode -ne 0) { throw "Failed to restrict ACL on backup folder '$backupDir': $($aclRes.Output)" }
    Write-Host "[3/9] Backing up '$DbVolume' and '$HermesVolume' to '$backupDir' (ACL=$currentUser)..."

    $dbBackupFile = Join-Path $backupDir "$DbVolume-$stamp.sqlite"
    $hermesBackupFile = Join-Path $backupDir "$HermesVolume-$stamp.tar.gz"

    $brokerRes = Invoke-Native -FilePath "docker" -Arguments @("inspect", "--format", "{{.State.Running}}", "careeros-broker")
    if ($brokerRes.ExitCode -eq 0 -and $brokerRes.Stdout -eq "true") {
        & (Join-Path $PSScriptRoot "backup-db.ps1") -Action Backup -BackupDir $backupDir -BackupFile (Split-Path -Leaf $dbBackupFile) -VolumeName $DbVolume
    } else {
        $dbVolRes = Invoke-Native -FilePath "docker" -Arguments @("volume", "inspect", $DbVolume)
        if ($dbVolRes.ExitCode -eq 0) {
            $bName = Split-Path -Leaf $dbBackupFile
            $bkpRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--name", "careeros-test-upgrade-dbbkp", "--network", "none", "-v", "${DbVolume}:/data:ro", "-v", "${backupDir}:/backup", "--entrypoint", "python3", $pyImg, "-c", "import os, shutil; src='/data/careeros.db'; dst='/backup/$bName'; shutil.copy2(src, dst) if os.path.isfile(src) else open(dst,'wb').close(); print('DB_OFFLINE_BACKUP=OK')")
            if ($bkpRes.ExitCode -ne 0) { throw "Offline DB backup failed for volume '$DbVolume': $($bkpRes.Output)" }
        } else {
            Write-Host "  (Volume '$DbVolume' does not exist yet; fresh volume will be created on start.)"
        }
    }

    $hermesRes = Invoke-Native -FilePath "docker" -Arguments @("inspect", "--format", "{{.State.Running}}", "careeros-hermes")
    if ($hermesRes.ExitCode -eq 0 -and $hermesRes.Stdout -eq "true") {
        Write-Host "  Stopping careeros-hermes cleanly for consistent backup..."
        $null = Invoke-Native -FilePath "docker" -Arguments @("stop", "careeros-hermes")
    }
    $hVolRes = Invoke-Native -FilePath "docker" -Arguments @("volume", "inspect", $HermesVolume)
    if ($hVolRes.ExitCode -eq 0) {
        & (Join-Path $PSScriptRoot "backup-hermes-data.ps1") -Action Backup -VolumeName $HermesVolume -BackupDir $backupDir -BackupFile (Split-Path -Leaf $hermesBackupFile)
    } else {
        $cvRes = Invoke-Native -FilePath "docker" -Arguments @("volume", "create", $HermesVolume)
        if ($cvRes.ExitCode -ne 0) { throw "Failed creating volume '$HermesVolume': $($cvRes.Output)" }
        Write-Host "  (Created fresh volume '$HermesVolume'.)"
    }

    # 4. Rebuild local service images
    Write-Host "[4/9] Rebuilding local service images..."
    $gFiles = @("-f", $gmailCompose)
    if ($MockGmail) { $gFiles += @("-f", $gmailMockCompose) }
    $gbArgs = @("compose", "--env-file", $tempEnvPath) + $gFiles + @("build")
    $gbRes = Invoke-Native -FilePath "docker" -Arguments $gbArgs -StreamStdout
    if ($gbRes.ExitCode -ne 0) { throw "Failed building gmail stack images: $($gbRes.Stderr)" }
    $cFiles = @("-f", $ctrlCompose)
    if (-not [string]::IsNullOrWhiteSpace($OverrideControl)) { $cFiles += @("-f", $OverrideControl) }
    $cbArgs = @("compose", "--env-file", $tempEnvPath) + $cFiles + @("build")
    $cbRes = Invoke-Native -FilePath "docker" -Arguments $cbArgs -StreamStdout
    if ($cbRes.ExitCode -ne 0) { throw "Failed building control stack images: $($cbRes.Stderr)" }

    # 5. Verify :ro mount sources (config.yaml, SOUL.md, skills/careeros-broker/*) and ensure .no-bundled-skills in volume.
    #    Policy/skill files are now mounted :ro by compose.hermes.yaml (Batch I item 2), so we refresh/verify
    #    mount sources instead of writing them into the writable data volume.
    Write-Host "[5/9] Verifying Hermes :ro mount sources and .no-bundled-skills in '$HermesVolume'..."
    $hermesSrc = Join-Path (Join-Path $repoRoot "deploy") "hermes"
    $syncFiles = @(
        @{ Src = (Join-Path $hermesSrc "config.example.yaml"); Dst = "config.yaml" },
        @{ Src = (Join-Path $hermesSrc "SOUL.md"); Dst = "SOUL.md" },
        @{ Src = (Join-Path (Join-Path (Join-Path $hermesSrc "skills") "careeros-broker") "SKILL.md"); Dst = "skills/careeros-broker/SKILL.md" },
        @{ Src = (Join-Path (Join-Path (Join-Path $hermesSrc "skills") "careeros-broker") "propose_client.py"); Dst = "skills/careeros-broker/propose_client.py" }
    )
    $expectedJson = @{}
    foreach ($sf in $syncFiles) {
        if (-not (Test-Path -LiteralPath $sf.Src)) { throw "Missing Hermes :ro mount source: '$($sf.Src)'" }
        $expectedJson[$sf.Dst] = (Get-FileHash -LiteralPath $sf.Src -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $syncPy = @'
import hashlib, json, os, shutil, sys
cfg = json.load(sys.stdin)
for item in cfg["items"]:
    src = "/src/" + item["src_rel"]
    h = hashlib.sha256(open(src, "rb").read()).hexdigest().lower()
    if h != item["sha256"]:
        raise RuntimeError(f"Source checksum mismatch for {item['dst_rel']}: {h} != {item['sha256']}")
    # Keep root-owned copy in underlying volume as well for offline tripwire compatibility
    dst = "/opt/data/" + item["dst_rel"]
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    os.chown(dst, 0, 0)
    os.chmod(dst, 0o644)
for d in ("/opt/data/skills", "/opt/data/skills/careeros-broker"):
    os.makedirs(d, exist_ok=True)
    os.chmod(d, 0o755)
os.chown("/opt/data/skills/careeros-broker", 0, 0)
# Prevent Hermes v1.0.8 from unpacking 43 bundled skills on a fresh volume
nbs = "/opt/data/.no-bundled-skills"
if not os.path.exists(nbs):
    open(nbs, "wb").close()
    os.chown(nbs, 0, 0)
    os.chmod(nbs, 0o644)
print("RO_SOURCES_VERIFIED_COUNT=" + str(len(cfg["items"])))
'@
    $syncItems = @(
        @{ src_rel = "config.example.yaml"; dst_rel = "config.yaml"; sha256 = $expectedJson["config.yaml"] },
        @{ src_rel = "SOUL.md"; dst_rel = "SOUL.md"; sha256 = $expectedJson["SOUL.md"] },
        @{ src_rel = "skills/careeros-broker/SKILL.md"; dst_rel = "skills/careeros-broker/SKILL.md"; sha256 = $expectedJson["skills/careeros-broker/SKILL.md"] },
        @{ src_rel = "skills/careeros-broker/propose_client.py"; dst_rel = "skills/careeros-broker/propose_client.py"; sha256 = $expectedJson["skills/careeros-broker/propose_client.py"] }
    )
    $syncPayload = @{ items = $syncItems } | ConvertTo-Json -Compress -Depth 4
    $syncB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($syncPy.Replace("`r`n", "`n")))
    $syncRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "-i", "--name", "careeros-test-upgrade-sync", "--network", "none", "-v", "${HermesVolume}:/opt/data", "-v", "${hermesSrc}:/src:ro", "--entrypoint", "python3", $pyImg, "-c", "import base64,sys;exec(base64.b64decode(sys.argv[1]))", $syncB64) -StdInText $syncPayload
    if ($syncRes.ExitCode -ne 0) { throw "Hermes config/skill sync failed: $($syncRes.Output)" }
    Write-Host "  $($syncRes.Stdout)"

    # 6. Start ALL services (Part 1, Part 2, Part 3)
    Write-Host "[6/9] Starting ALL stacks (inference, gmail, control, hermes)..."
    $iFiles = @("-f", $infCompose)
    if (-not [string]::IsNullOrWhiteSpace($OverrideInference)) { $iFiles += @("-f", $OverrideInference) }
    $iuRes = Invoke-Native -FilePath "docker" -Arguments (@("compose", "--env-file", $tempEnvPath) + $iFiles + @("up", "-d", "--wait")) -StreamStdout
    if ($iuRes.ExitCode -ne 0) { throw "Failed starting careeros-inference: $($iuRes.Stderr)" }

    $guRes = Invoke-Native -FilePath "docker" -Arguments (@("compose", "--env-file", $tempEnvPath) + $gFiles + @("up", "-d")) -StreamStdout
    if ($guRes.ExitCode -ne 0) { throw "Failed starting careeros-gmail: $($guRes.Stderr)" }

    $cuRes = Invoke-Native -FilePath "docker" -Arguments (@("compose", "--env-file", $tempEnvPath) + $cFiles + @("up", "-d")) -StreamStdout
    if ($cuRes.ExitCode -ne 0) { throw "Failed starting careeros-control: $($cuRes.Stderr)" }

    $hFiles = @("-f", $hermesCompose)
    if (-not [string]::IsNullOrWhiteSpace($OverrideHermes)) { $hFiles += @("-f", $OverrideHermes) }
    $huRes = Invoke-Native -FilePath "docker" -Arguments (@("compose", "--env-file", $tempEnvPath) + $hFiles + @("up", "-d")) -StreamStdout
    if ($huRes.ExitCode -ne 0) { throw "Failed starting careeros-hermes: $($huRes.Stderr)" }

    Start-Sleep -Seconds 5

    # 7. Confirm migration version == head and all containers running/healthy
    Write-Host "[7/9] Confirming DB migration version == $EXPECTED_MIGRATION_HEAD and container health..."
    $migRes = Invoke-Native -FilePath "docker" -Arguments @("exec", "careeros-broker", "python3", "-c", "import json,sqlite3; c=sqlite3.connect('/data/careeros.db'); print(json.dumps({'version': c.execute('SELECT MAX(version) FROM schema_migrations').fetchone()[0]}))")
    if ($migRes.ExitCode -ne 0) { throw "Failed checking DB migration version: $($migRes.Output)" }
    $migVer = ($migRes.Stdout | ConvertFrom-Json).version
    if ($migVer -ne $EXPECTED_MIGRATION_HEAD) {
        throw "DB migration version mismatch: got $migVer, expected head $EXPECTED_MIGRATION_HEAD."
    }
    Write-Host "  DB migration version confirmed: $migVer (head)"

    $expectedContainers = @(
        "careeros-ollama", "careeros-caddy",
        "careeros-egress-proxy", "careeros-gmail-connector", "careeros-gmail-executor",
        "careeros-broker", "careeros-worker", "careeros-console", "careeros-chat", "careeros-edge-proxy",
        "careeros-hermes"
    )
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($cn in $expectedContainers) {
        $stRes = Invoke-Native -FilePath "docker" -Arguments @("inspect", "--format", "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}", $cn)
        if ($stRes.ExitCode -ne 0) { $bad.Add("$cn=missing"); continue }
        $parts = $stRes.Stdout -split '\|'
        if ($parts[0] -ne "running" -or ($parts[1] -notin @("none", "healthy"))) {
            $bad.Add("$cn=$($parts[0])/$($parts[1])")
        }
    }
    if ($bad.Count -gt 0) { throw "Unhealthy or stopped container(s): $($bad -join ', ')" }
    Write-Host "  All $($expectedContainers.Count) containers running/healthy."

    # 7b. :ro bind mounts (config.yaml, SOUL.md, skills/careeros-broker) cannot be chowned inside the running container;
    #     ignore EROFS on those mount targets and proceed to offline volume tripwire.
    $reownCmd = "(chown root:root /opt/data/SOUL.md /opt/data/skills/careeros-broker /opt/data/skills/careeros-broker/SKILL.md /opt/data/skills/careeros-broker/propose_client.py /opt/data/config.yaml 2>/dev/null || true) && (chmod 644 /opt/data/SOUL.md /opt/data/skills/careeros-broker/SKILL.md /opt/data/skills/careeros-broker/propose_client.py /opt/data/config.yaml 2>/dev/null || true) && (chmod 755 /opt/data/skills/careeros-broker 2>/dev/null || true)"
    $roRes = Invoke-Native -FilePath "docker" -Arguments @("exec", "-u", "0", "careeros-hermes", "sh", "-c", $reownCmd)
    if ($roRes.ExitCode -ne 0) { throw "Failed re-asserting root ownership on Hermes protected files: $($roRes.Output)" }

    # 8. Run Hermes data integrity tripwire (strict: zero drift, zero ownership violations, exact .hub allowlist)
    Write-Host "[8/9] Running Hermes /opt/data integrity tripwire..."
    $manifestOut = Join-Path $backupDir "hermes-integrity-manifest.json"
    $intOut = (& (Join-Path $PSScriptRoot "check-hermes-data-integrity.ps1") -HermesVolume $HermesVolume -WriteManifestPath $manifestOut 2>&1 | Out-String).Trim()
    $intExit = $LASTEXITCODE
    Write-Host "  $intOut"
    if ($intExit -ne 0) {
        Write-Warning "Integrity tripwire detected drift or unexpected files (exit $intExit)."
        throw "Integrity tripwire failed: $intOut"
    }

    # 9. Run smoke checks
    if (-not $SkipSmoke) {
        Write-Host "[9/9] Running scripts/smoke-real.ps1..."
        & (Join-Path $PSScriptRoot "smoke-real.ps1") -SecretsDir $resolvedSecretsDir -ConsolePort $ConsolePort
        if ($LASTEXITCODE -ne 0) { throw "smoke-real.ps1 failed with exit code $LASTEXITCODE." }
    } else {
        Write-Host "[9/9] Smoke check skipped (-SkipSmoke)."
    }

    Write-Host ""
    Write-Host "=== UPGRADE COMPLETE ==="
    Write-Host "Backup directory: $backupDir"
    Write-Host "Rollback commands (if needed):"
    Write-Host "  .\scripts\stack.ps1 -Action Down -Stack all"
    Write-Host "  .\scripts\backup-db.ps1 -Action Restore -BackupFile `"$dbBackupFile`" -VolumeName $DbVolume"
    Write-Host "  .\scripts\backup-hermes-data.ps1 -Action Restore -BackupFile `"$hermesBackupFile`" -VolumeName $HermesVolume -Force"
    Write-Host "  .\scripts\stack.ps1 -Action Up -Stack all"
}
finally {
    if (Test-Path -LiteralPath $tempEnvPath) {
        Remove-Item -LiteralPath $tempEnvPath -Force -ErrorAction SilentlyContinue
    }
}
