<#
.SYNOPSIS
Creates the CareerOS secrets directory and generates separate 256-bit tokens for each service role.

.DESCRIPTION
Writes under %LOCALAPPDATA%\CareerOS\secrets (or -SecretsDir):
  - hermes_proxy_token.txt      (Caddy secret for Hermes inference)
  - worker_proxy_token.txt      (Caddy + worker secret for worker inference)
  - hermes_broker_token.txt     (Broker agent-role token)
  - console_broker_token.txt    (Broker console-role token)
  - console_session_secret.txt      (Approval console cookie signing secret)
  - gmail_connector_broker_token.txt (Broker :8003 connector-role token)
  - executor_hmac_key.txt           (Broker <-> gmail-executor HMAC-SHA256 key)
  - memory_tombstone_key.txt        (Keyed HMAC tombstone key; never touched by -OnlyMissing)
  - chat_proxy_token.txt            (Caddy secret for careeros-chat inference)
  - chat_broker_token.txt           (Broker read-only chat-role token)
  - instagram_adapter_broker_token.txt (Broker :8004 ig_adapter-role token)
  - hermes.env                      (CAREEROS_INFERENCE_API_KEY + CAREEROS_BROKER_TOKEN)
With -OnlyMissing, creates only missing secret files (never overwrites or rotates
existing files, and never creates, modifies, or resets ACLs on memory_tombstone_key.txt).
Restricts directory ACL to the current Windows user via icacls. Never prints any token.
Run scripts/set-console-passphrase.ps1 separately to store the Argon2id console passphrase hash.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$OnlyMissing,
    [string]$SecretsDir = ""
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

if ([string]::IsNullOrWhiteSpace($SecretsDir)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw "LOCALAPPDATA environment variable is not set."
    }
    $careerOsDir = Join-Path $env:LOCALAPPDATA "CareerOS"
    $resolvedSecretsDir = Join-Path $careerOsDir "secrets"
    if (-not (Test-Path -LiteralPath $careerOsDir)) {
        New-Item -ItemType Directory -Path $careerOsDir -Force | Out-Null
    }
} else {
    $resolvedSecretsDir = [System.IO.Path]::GetFullPath($SecretsDir)
}

if (-not (Test-Path -LiteralPath $resolvedSecretsDir)) {
    New-Item -ItemType Directory -Path $resolvedSecretsDir -Force | Out-Null
}

function New-HexToken256 {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $hex = ([System.BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
    [System.Array]::Clear($bytes, 0, $bytes.Length)
    return $hex
}

if ($Force -and $OnlyMissing) {
    throw "Cannot combine -Force and -OnlyMissing. Use -OnlyMissing to create missing files safely without overwriting."
}

$files = @(
    "hermes_proxy_token.txt",
    "worker_proxy_token.txt",
    "hermes_broker_token.txt",
    "console_broker_token.txt",
    "console_session_secret.txt",
    "gmail_connector_broker_token.txt",
    "executor_hmac_key.txt",
    "memory_tombstone_key.txt",
    "chat_proxy_token.txt",
    "chat_broker_token.txt",
    "instagram_adapter_broker_token.txt",
    "hermes.env"
)

if ((-not $Force) -and (-not $OnlyMissing)) {
    foreach ($f in $files) {
        if (Test-Path -LiteralPath (Join-Path $resolvedSecretsDir $f)) {
            throw "Secret file '$f' already exists under '$resolvedSecretsDir'. Re-run with -Force to overwrite or -OnlyMissing to create only missing files."
        }
    }
}

$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
if ([string]::IsNullOrWhiteSpace($currentUser)) {
    throw "Unable to determine current Windows user identity."
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$created = New-Object System.Collections.Generic.List[string]
$skipped = New-Object System.Collections.Generic.List[string]
$tombstoneFile = "memory_tombstone_key.txt"

$generated = @{}
try {
    foreach ($f in $files) {
        $fp = Join-Path $resolvedSecretsDir $f
        if ($OnlyMissing -and ($f -eq $tombstoneFile)) {
            $skipped.Add("$f (tombstone key never touched by -OnlyMissing)")
            continue
        }
        if ($OnlyMissing -and (Test-Path -LiteralPath $fp)) {
            $skipped.Add($f)
            continue
        }
        if ($f -eq "hermes.env") {
            $hpPath = Join-Path $resolvedSecretsDir "hermes_proxy_token.txt"
            $hbPath = Join-Path $resolvedSecretsDir "hermes_broker_token.txt"
            $hpVal = if ($generated.ContainsKey("hermes_proxy_token.txt")) {
                $generated["hermes_proxy_token.txt"]
            } elseif (Test-Path -LiteralPath $hpPath) {
                [System.IO.File]::ReadAllText($hpPath, $utf8NoBom).Trim()
            } else {
                $tmpHp = New-HexToken256
                $generated["hermes_proxy_token.txt"] = $tmpHp
                $tmpHp
            }
            $hbVal = if ($generated.ContainsKey("hermes_broker_token.txt")) {
                $generated["hermes_broker_token.txt"]
            } elseif (Test-Path -LiteralPath $hbPath) {
                [System.IO.File]::ReadAllText($hbPath, $utf8NoBom).Trim()
            } else {
                $tmpHb = New-HexToken256
                $generated["hermes_broker_token.txt"] = $tmpHb
                $tmpHb
            }
            $hermesEnvContent = "CAREEROS_INFERENCE_API_KEY=$hpVal`nCAREEROS_BROKER_TOKEN=$hbVal`n"
            [System.IO.File]::WriteAllText($fp, $hermesEnvContent, $utf8NoBom)
            $hpVal = $null; $hbVal = $null; $hermesEnvContent = $null
            $created.Add($f)
            continue
        }
        $tok = New-HexToken256
        $generated[$f] = $tok
        [System.IO.File]::WriteAllText($fp, $tok, $utf8NoBom)
        $created.Add($f)
    }
} finally {
    $generated.Clear()
}

$aclRes = Invoke-Native -FilePath "icacls" -Arguments @($resolvedSecretsDir, "/inheritance:r", "/grant:r", "${currentUser}:(OI)(CI)F")
if ($aclRes.ExitCode -ne 0) { throw "icacls failed on '$resolvedSecretsDir' with exit code $($aclRes.ExitCode): $($aclRes.Output)" }
foreach ($f in $created) {
    $fp = Join-Path $resolvedSecretsDir $f
    $rstRes = Invoke-Native -FilePath "icacls" -Arguments @($fp, "/reset")
    if ($rstRes.ExitCode -ne 0) { throw "icacls reset failed on '$fp' with exit code $($rstRes.ExitCode): $($rstRes.Output)" }
}

Write-Host "Secrets initialized in: $resolvedSecretsDir"
Write-Host "  - Created ($($created.Count)): $(if ($created.Count -gt 0) { $created -join ', ' } else { '(none)' })"
if ($OnlyMissing -or $skipped.Count -gt 0) {
    Write-Host "  - Skipped ($($skipped.Count)): $(if ($skipped.Count -gt 0) { $skipped -join ', ' } else { '(none)' })"
}
Write-Host "  - ACL restricted to: $currentUser"
Write-Host "  - Next: run scripts/set-console-passphrase.ps1 to create console_passphrase.hash (Argon2id)."
