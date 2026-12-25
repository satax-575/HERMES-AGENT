<#
.SYNOPSIS
Validates CareerOS deployment configuration and secret-directory hygiene.

.DESCRIPTION
Checks required files exist, accepted configs contain no :latest tags, no
placeholder values, no Docker socket, no host networking, and no published ports.
Validates the secrets directory ACL is restricted to the current Windows user.
Never prints secret values. Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string]$SecretsDir = "",
    [switch]$SkipAclCheck,
    [switch]$RequireGmailOAuth
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$repoRoot = Split-Path -Parent $PSScriptRoot
$errors = New-Object System.Collections.Generic.List[string]
$checks = New-Object System.Collections.Generic.List[string]

$requiredFiles = @(
    "deploy\inference\compose.yaml",
    "deploy\inference\compose.download.yaml",
    "deploy\inference\Caddyfile",
    "deploy\inference\allowed-models.txt",
    "deploy\inference\scripts\pull-models.sh",
    "deploy\inference\.env.example",
    "deploy\inference\.env",
    "deploy\hermes\compose.hermes.yaml",
    "deploy\hermes\config.example.yaml",
    "deploy\hermes\allowed-skills.txt",
    "deploy\control\compose.control.yaml",
    "deploy\edge\Caddyfile",
    "deploy\gmail\compose.gmail.yaml",
    "deploy\gmail\compose.gmail.mock.yaml",
    "deploy\egress\squid.conf",
    ".gitignore",
    ".gitattributes"
)

foreach ($rel in $requiredFiles) {
    $full = Join-Path $repoRoot $rel
    if (-not (Test-Path -LiteralPath $full)) {
        $errors.Add("Missing required file: $rel")
    }
}
$checks.Add("Required files check ($($requiredFiles.Count) files)")

# Check production compose files and .env for forbidden patterns
$composeFiles = @(
    "deploy\inference\compose.yaml",
    "deploy\inference\compose.download.yaml",
    "deploy\hermes\compose.hermes.yaml",
    "deploy\gmail\compose.gmail.yaml"
)
foreach ($rel in $composeFiles) {
    $full = Join-Path $repoRoot $rel
    if (-not (Test-Path -LiteralPath $full)) { continue }
    $txt = Get-Content -LiteralPath $full -Raw
    if ($txt -match ':latest\b') { $errors.Add("${rel}: contains forbidden ':latest' tag.") }
    if ($txt -match 'docker\.sock|docker_engine') { $errors.Add("${rel}: references Docker socket.") }
    if ($txt -match 'network_mode\s*:\s*["'']?host') { $errors.Add("${rel}: uses host networking.") }
    if ($txt -match '(?m)^\s+ports\s*:') { $errors.Add("${rel}: declares published ports.") }
}
# Control compose allows ONLY loopback 127.0.0.1 binding on edge-proxy
$ctrlPath = Join-Path $repoRoot "deploy\control\compose.control.yaml"
if (Test-Path -LiteralPath $ctrlPath) {
    $ct = Get-Content -LiteralPath $ctrlPath -Raw
    if ($ct -match ':latest\b') { $errors.Add("deploy\control\compose.control.yaml: contains forbidden ':latest' tag.") }
    if ($ct -match 'docker\.sock|docker_engine') { $errors.Add("deploy\control\compose.control.yaml: references Docker socket.") }
    if ($ct -match 'network_mode\s*:\s*["'']?host') { $errors.Add("deploy\control\compose.control.yaml: uses host networking.") }
    foreach ($pl in ($ct -split "`r?`n" | Where-Object { $_ -match '^\s*-\s*["'']?[^#]*:\d+' -and $_ -match '8080' })) {
        if ($pl -notmatch '127\.0\.0\.1:') {
            $errors.Add("deploy\control\compose.control.yaml: non-loopback port publish found: $pl")
        }
    }
}
# Production Gmail compose must remain pinned to exact Google hosts (no mock override)
$gmailProd = Join-Path $repoRoot "deploy\gmail\compose.gmail.yaml"
if (Test-Path -LiteralPath $gmailProd) {
    $gt = Get-Content -LiteralPath $gmailProd -Raw
    if ($gt -match 'mock-gmail|www\.googleapis\.com|CAREEROS_GMAIL_API_BASE:\s*http://|CAREEROS_OAUTH_TOKEN_URL:\s*http://') {
        $errors.Add("deploy\gmail\compose.gmail.yaml: must be pinned strictly to Google HTTPS hosts (no mock or http:// override).")
    }
    if ($gt -notmatch 'https://gmail\.googleapis\.com/gmail/v1' -or $gt -notmatch 'https://oauth2\.googleapis\.com/token') {
        $errors.Add("deploy\gmail\compose.gmail.yaml: missing pinned Google API / OAuth HTTPS URLs.")
    }
}
$checks.Add("Compose policy checks (no :latest, socket, host net, or non-loopback ports)")

# Validate deploy/inference/.env
$envPath = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "inference") ".env"
$envMap = @{}
if (Test-Path -LiteralPath $envPath) {
    $rawBytes = [System.IO.File]::ReadAllBytes($envPath)
    if ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF) {
        $errors.Add("deploy\inference\.env has a UTF-8 BOM (must be UTF-8 without BOM).")
    }
    foreach ($line in (Get-Content -LiteralPath $envPath)) {
        $t = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($t) -or $t.StartsWith("#")) { continue }
        $idx = $t.IndexOf('=')
        if ($idx -gt 0) {
            $envMap[$t.Substring(0, $idx).Trim()] = $t.Substring($idx + 1).Trim()
        }
    }
    foreach ($imgKey in @("OLLAMA_IMAGE", "CADDY_IMAGE", "HERMES_IMAGE", "SQUID_IMAGE")) {
        if (-not $envMap.ContainsKey($imgKey) -or [string]::IsNullOrWhiteSpace($envMap[$imgKey])) {
            $errors.Add(".env missing $imgKey")
        } elseif ($envMap[$imgKey] -match 'REPLACE_WITH') {
            $errors.Add(".env $imgKey still has placeholder value.")
        } elseif ($envMap[$imgKey] -match ':latest\b') {
            $errors.Add(".env $imgKey uses ':latest'.")
        } elseif ($envMap[$imgKey] -notmatch '@sha256:[0-9a-f]{64}$') {
            $errors.Add(".env $imgKey is not pinned to a sha256 digest.")
        }
    }
    foreach ($metaKey in @("HERMES_VERSION", "CAREEROS_SECRETS_DIR")) {
        if (-not $envMap.ContainsKey($metaKey) -or [string]::IsNullOrWhiteSpace($envMap[$metaKey]) -or ($envMap[$metaKey] -match 'REPLACE_WITH')) {
            $errors.Add(".env missing or placeholder $metaKey")
        }
    }
    if ($envMap.ContainsKey("HERMES_VERSION") -and ($envMap["HERMES_VERSION"] -match '[^\x20-\x7E]')) {
        $errors.Add(".env HERMES_VERSION contains non-ASCII/mojibake characters.")
    }
    $checks.Add(".env digest, BOM, placeholder, and ASCII checks")
}

# Validate secrets directory presence and ACL
$resolvedSecretsDir = if (-not [string]::IsNullOrWhiteSpace($SecretsDir)) {
    [System.IO.Path]::GetFullPath($SecretsDir)
} elseif ($envMap.ContainsKey("CAREEROS_SECRETS_DIR")) {
    $envMap["CAREEROS_SECRETS_DIR"]
} else {
    ""
}

if ([string]::IsNullOrWhiteSpace($resolvedSecretsDir) -or (-not (Test-Path -LiteralPath $resolvedSecretsDir))) {
    $errors.Add("Secrets directory not found: '$resolvedSecretsDir'")
} else {
    foreach ($sf in @("hermes_proxy_token.txt", "worker_proxy_token.txt", "hermes_broker_token.txt", "console_broker_token.txt", "console_session_secret.txt", "gmail_connector_broker_token.txt", "executor_hmac_key.txt", "memory_tombstone_key.txt", "chat_proxy_token.txt", "chat_broker_token.txt", "hermes.env")) {
        $sp = Join-Path $resolvedSecretsDir $sf
        if (-not (Test-Path -LiteralPath $sp)) {
            $errors.Add("Missing secret file: $sf")
        } else {
            $sb = [System.IO.File]::ReadAllBytes($sp)
            if ($sb.Length -eq 0) {
                $errors.Add("Secret file is empty: $sf")
            }
            if ($sb.Length -ge 3 -and $sb[0] -eq 0xEF -and $sb[1] -eq 0xBB -and $sb[2] -eq 0xBF) {
                $errors.Add("Secret file has UTF-8 BOM: $sf")
            }
        }
    }
    # Check Gmail OAuth JSON files (required when -RequireGmailOAuth; validated if present)
    foreach ($oa in @(
        @{ File = "google_oauth_client.json"; ExpectedScope = "" },
        @{ File = "gmail_readonly_token.json"; ExpectedScope = "https://www.googleapis.com/auth/gmail.readonly" },
        @{ File = "gmail_send_token.json"; ExpectedScope = "https://www.googleapis.com/auth/gmail.send" }
    )) {
        $op = Join-Path $resolvedSecretsDir $oa.File
        if (-not (Test-Path -LiteralPath $op)) {
            if ($RequireGmailOAuth) { $errors.Add("Missing Gmail OAuth file: $($oa.File)") }
            continue
        }
        try {
            $ob = [System.IO.File]::ReadAllBytes($op)
            if ($ob.Length -ge 3 -and $ob[0] -eq 0xEF -and $ob[1] -eq 0xBB -and $ob[2] -eq 0xBF) {
                $errors.Add("OAuth file has UTF-8 BOM: $($oa.File)")
            }
            $oj = Get-Content -LiteralPath $op -Raw | ConvertFrom-Json
            if ($oa.ExpectedScope) {
                if ([string]$oj.scope -ne $oa.ExpectedScope) {
                    $errors.Add("$($oa.File) has wrong scope (expected '$($oa.ExpectedScope)').")
                }
                if ([string]::IsNullOrWhiteSpace([string]$oj.refresh_token)) {
                    $errors.Add("$($oa.File) missing refresh_token.")
                }
            } elseif (-not $oj.installed) {
                $errors.Add("$($oa.File) must be a Desktop ('installed') OAuth client JSON.")
            }
        } catch {
            $errors.Add("Failed to parse JSON for $($oa.File)")
        }
    }
    # Verify hermes.env contains CAREEROS_INFERENCE_API_KEY and CAREEROS_BROKER_TOKEN without printing values
    $hePath = Join-Path $resolvedSecretsDir "hermes.env"
    if (Test-Path -LiteralPath $hePath) {
        $hasKey = $false
        $hasBrokerKey = $false
        foreach ($ln in (Get-Content -LiteralPath $hePath)) {
            if ($ln -match '^CAREEROS_INFERENCE_API_KEY=.{16,}$') { $hasKey = $true }
            if ($ln -match '^CAREEROS_BROKER_TOKEN=.{16,}$') { $hasBrokerKey = $true }
        }
        if (-not $hasKey) {
            $errors.Add("hermes.env missing valid CAREEROS_INFERENCE_API_KEY entry (>=16 chars).")
        }
        if (-not $hasBrokerKey) {
            $errors.Add("hermes.env missing valid CAREEROS_BROKER_TOKEN entry (>=16 chars).")
        }
    }
    # Ensure Hermes proxy token and worker proxy token are distinct
    $hpPath = Join-Path $resolvedSecretsDir "hermes_proxy_token.txt"
    $wpPath = Join-Path $resolvedSecretsDir "worker_proxy_token.txt"
    if ((Test-Path -LiteralPath $hpPath) -and (Test-Path -LiteralPath $wpPath)) {
        $hh = (Get-FileHash -LiteralPath $hpPath -Algorithm SHA256).Hash
        $wh = (Get-FileHash -LiteralPath $wpPath -Algorithm SHA256).Hash
        if ($hh -eq $wh) {
            $errors.Add("hermes_proxy_token.txt and worker_proxy_token.txt must be distinct.")
        }
    }
    $checks.Add("Secret files presence, BOM, and key-name check (no values printed)")

    if (-not $SkipAclCheck) {
        $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $aclRes = Invoke-Native -FilePath "icacls" -Arguments @($resolvedSecretsDir)
        $aclOut = $aclRes.Output
        $principals = New-Object System.Collections.Generic.List[string]
        foreach ($al in ($aclOut -split "`r?`n")) {
            $trimmed = $al.Trim()
            if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
            if ($trimmed -match '^Successfully processed') { continue }
            if ($trimmed.StartsWith($resolvedSecretsDir)) {
                $trimmed = $trimmed.Substring($resolvedSecretsDir.Length).Trim()
            }
            if ($trimmed -match '^([^:]+):') {
                $p = $Matches[1].Trim()
                if (-not [string]::IsNullOrWhiteSpace($p)) {
                    $principals.Add($p)
                }
            }
        }
        $unexpected = @($principals | Where-Object { $_ -ine $currentUser })
        if ($principals.Count -eq 0) {
            $errors.Add("Could not parse ACL entries for secrets directory.")
        } elseif ($unexpected.Count -gt 0) {
            $errors.Add("Secrets directory ACL has unexpected principals: $($unexpected -join ', ') (expected only $currentUser).")
        }
        $checks.Add("Secrets directory ACL check (single user: $currentUser)")
    }
}

foreach ($c in $checks) {
    Write-Host "Checked: $c"
}
if ($errors.Count -gt 0) {
    Write-Host "FAIL: $($errors.Count) validation error(s):"
    foreach ($e in $errors) {
        Write-Host "  - $e"
    }
    exit 1
}
Write-Host "PASS: Configuration and secret-directory hygiene validated."
exit 0
