<#
.SYNOPSIS
Checks which Google account each stored Gmail OAuth token authenticates (host-side).

.DESCRIPTION
Reads google_oauth_client.json, gmail_readonly_token.json, and gmail_send_token.json
from %LOCALAPPDATA%\CareerOS\secrets (or -SecretsDir), refreshes each access token
strictly in memory via https://oauth2.googleapis.com/token, calls Gmail users.getProfile,
and prints ONLY the two authenticated email addresses and whether they match.
Never prints tokens, client secrets, or raw error bodies.
Compatible with Windows PowerShell 5.1. ASCII only.
#>
[CmdletBinding()]
param(
    [string]$SecretsDir = ""
)

$ErrorActionPreference = 'Stop'

$resolvedSecrets = if (-not [string]::IsNullOrWhiteSpace($SecretsDir)) {
    [System.IO.Path]::GetFullPath($SecretsDir)
} else {
    Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "secrets"
}

$clientPath = Join-Path $resolvedSecrets "google_oauth_client.json"
$roPath = Join-Path $resolvedSecrets "gmail_readonly_token.json"
$sendPath = Join-Path $resolvedSecrets "gmail_send_token.json"

foreach ($p in @($clientPath, $roPath, $sendPath)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "Missing required OAuth file: $p"
    }
}

$clientRaw = Get-Content -LiteralPath $clientPath -Raw | ConvertFrom-Json
$client = if ($null -ne $clientRaw.installed) { $clientRaw.installed } else { $clientRaw }
$clientId = [string]$client.client_id
$clientSecret = [string]$client.client_secret

function Get-AuthenticatedMailbox {
    param([string]$TokenPath, [string]$RoleLabel)
    $tok = Get-Content -LiteralPath $TokenPath -Raw | ConvertFrom-Json
    $refreshTok = [string]$tok.refresh_token
    if ([string]::IsNullOrWhiteSpace($refreshTok)) {
        throw "$RoleLabel token file is missing refresh_token."
    }
    $body = @{
        client_id     = $clientId
        client_secret = $clientSecret
        refresh_token = $refreshTok
        grant_type    = "refresh_token"
    }
    $accessTok = ""
    try {
        $tr = Invoke-RestMethod -Method Post -Uri "https://oauth2.googleapis.com/token" -Body $body -ContentType "application/x-www-form-urlencoded"
        $accessTok = [string]$tr.access_token
    } catch {
        throw "$RoleLabel token refresh failed (details omitted to avoid leaking secrets)."
    } finally {
        $body = $null
        $refreshTok = $null
    }
    if ([string]::IsNullOrWhiteSpace($accessTok)) {
        throw "$RoleLabel token refresh returned empty access_token."
    }
    $hdrs = @{ Authorization = "Bearer $accessTok" }
    try {
        $pr = Invoke-RestMethod -Method Get -Uri "https://gmail.googleapis.com/gmail/v1/users/me/profile" -Headers $hdrs
        return ([string]$pr.emailAddress).Trim().ToLowerInvariant()
    } catch {
        throw "$RoleLabel users.getProfile failed (details omitted to avoid leaking secrets)."
    } finally {
        $accessTok = $null
        $hdrs = $null
    }
}

$roEmail = Get-AuthenticatedMailbox -TokenPath $roPath -RoleLabel "readonly"
$sendEmail = Get-AuthenticatedMailbox -TokenPath $sendPath -RoleLabel "send"
$clientSecret = $null

Write-Host "readonly_mailbox=$roEmail"
Write-Host "send_mailbox=$sendEmail"
Write-Host "match=$($roEmail -eq $sendEmail)"
if ($roEmail -ne $sendEmail) {
    exit 1
}
exit 0
