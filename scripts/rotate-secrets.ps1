<#
.SYNOPSIS
Rotates per-client CareerOS bearer tokens independently.

.DESCRIPTION
Supports -Target: hermes | worker | broker-agent | broker-console | console-session | all.
Writes UTF-8 without BOM, keeps unrelated lines in hermes.env, enforces single-user
ACL via icacls, and never prints old or new token values.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string]$SecretsDir = "",
    [ValidateSet("hermes", "worker", "broker-agent", "broker-console", "console-session", "gmail-connector", "executor-hmac", "tombstone-key", "chat-proxy", "chat-broker", "all")]
    [string]$Target = "hermes"
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

if ([string]::IsNullOrWhiteSpace($SecretsDir)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw "LOCALAPPDATA environment variable is not set."
    }
    $resolvedSecretsDir = Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "secrets"
} else {
    $resolvedSecretsDir = [System.IO.Path]::GetFullPath($SecretsDir)
}

if (-not (Test-Path -LiteralPath $resolvedSecretsDir)) {
    New-Item -ItemType Directory -Path $resolvedSecretsDir -Force | Out-Null
}

$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$hermesEnvPath = Join-Path $resolvedSecretsDir "hermes.env"

function New-HexToken256 {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $hex = ([System.BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
    [System.Array]::Clear($bytes, 0, $bytes.Length)
    return $hex
}

function Set-EnvFileKey {
    param([string]$Path, [string]$Key, [string]$Value)
    $lines = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $Path) {
        foreach ($ln in (Get-Content -LiteralPath $Path)) {
            if ($ln -notmatch ("^" + [regex]::Escape($Key) + "=")) {
                $lines.Add($ln)
            }
        }
    }
    $lines.Add("$Key=$Value")
    [System.IO.File]::WriteAllText($Path, (($lines -join "`n") + "`n"), $utf8NoBom)
}

function Update-TokenFile {
    param([string]$FileName, [string]$EnvKey = "")
    $fp = Join-Path $resolvedSecretsDir $FileName
    $oldHash = if (Test-Path -LiteralPath $fp) { (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash } else { $null }
    $tok = New-HexToken256
    try {
        [System.IO.File]::WriteAllText($fp, $tok, $utf8NoBom)
        if (-not [string]::IsNullOrWhiteSpace($EnvKey)) {
            Set-EnvFileKey -Path $hermesEnvPath -Key $EnvKey -Value $tok
        }
    } finally {
        $tok = $null
    }
    $newHash = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash
    Write-Host "  - Rotated $FileName (changed=$($oldHash -ne $newHash))"
}

$targets = if ($Target -eq "all") {
    @("hermes", "worker", "broker-agent", "broker-console", "console-session", "gmail-connector", "executor-hmac", "tombstone-key", "chat-proxy", "chat-broker")
} else {
    @($Target)
}

Write-Host "Rotating secrets in: $resolvedSecretsDir (target=$Target)"
foreach ($t in $targets) {
    switch ($t) {
        "hermes"          { Update-TokenFile -FileName "hermes_proxy_token.txt" -EnvKey "CAREEROS_INFERENCE_API_KEY" }
        "worker"          { Update-TokenFile -FileName "worker_proxy_token.txt" }
        "broker-agent"    { Update-TokenFile -FileName "hermes_broker_token.txt" -EnvKey "CAREEROS_BROKER_TOKEN" }
        "broker-console"  { Update-TokenFile -FileName "console_broker_token.txt" }
        "console-session" { Update-TokenFile -FileName "console_session_secret.txt" }
        "gmail-connector" { Update-TokenFile -FileName "gmail_connector_broker_token.txt" }
        "executor-hmac"   { Update-TokenFile -FileName "executor_hmac_key.txt" }
        "tombstone-key"   { Update-TokenFile -FileName "memory_tombstone_key.txt" }
        "chat-proxy"      { Update-TokenFile -FileName "chat_proxy_token.txt" }
        "chat-broker"     { Update-TokenFile -FileName "chat_broker_token.txt" }
    }
}

$aclRes = Invoke-Native -FilePath "icacls" -Arguments @($resolvedSecretsDir, "/inheritance:r", "/grant:r", "${currentUser}:(OI)(CI)F")
if ($aclRes.ExitCode -ne 0) { throw "icacls failed on '$resolvedSecretsDir' with exit code $($aclRes.ExitCode): $($aclRes.Output)" }
foreach ($f in (Get-ChildItem -LiteralPath $resolvedSecretsDir -File)) {
    $rstRes = Invoke-Native -FilePath "icacls" -Arguments @($f.FullName, "/reset")
    if ($rstRes.ExitCode -ne 0) { throw "icacls reset failed on '$($f.FullName)' with exit code $($rstRes.ExitCode): $($rstRes.Output)" }
}
Write-Host "  - ACL restricted to: $currentUser"
Write-Host "  - Reminder: restart affected services to load rotated tokens."
