<#
.SYNOPSIS
Local host-side diagnostic that parses ONE Gmail message ID and prints ONLY pass/fail and field counts.

.DESCRIPTION
Reads google_oauth_client.json and gmail_readonly_token.json from %LOCALAPPDATA%\CareerOS\secrets
(or -SecretsDir), refreshes the read-only access token strictly in memory, fetches the single
specified message ID via https://gmail.googleapis.com, pipes it transiently into the repo's
sanitizer + jobs_5e parser via Python stdin, and prints ONLY:
  - parse_ok (true/false)
  - is_job_alert_sender (true/false)
  - jobs_parsed_count
  - field_counts (title, company, location, posted_at, url_inert)
Never prints tokens, subjects, sender addresses, bodies, URLs, or raw errors.
Windows PowerShell 5.1. ASCII only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$MessageId,

    [string]$SecretsDir = ""
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$cleanMid = $MessageId.Trim()
if ($cleanMid -notmatch '^[A-Za-z0-9_-]{6,64}$') {
    throw "Invalid -MessageId format (expected Gmail hex/base64url message id)."
}

$resolvedSecrets = if (-not [string]::IsNullOrWhiteSpace($SecretsDir)) {
    [System.IO.Path]::GetFullPath($SecretsDir)
} else {
    Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "secrets"
}

$clientPath = Join-Path $resolvedSecrets "google_oauth_client.json"
$roPath = Join-Path $resolvedSecrets "gmail_readonly_token.json"
foreach ($p in @($clientPath, $roPath)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "Missing required OAuth file: $p"
    }
}

$clientRaw = Get-Content -LiteralPath $clientPath -Raw | ConvertFrom-Json
$client = if ($null -ne $clientRaw.installed) { $clientRaw.installed } else { $clientRaw }
$tok = Get-Content -LiteralPath $roPath -Raw | ConvertFrom-Json

$refreshTok = [string]$tok.refresh_token
if ([string]::IsNullOrWhiteSpace($refreshTok)) {
    throw "gmail_readonly_token.json is missing refresh_token."
}

$accessTok = ""
$msgJson = ""
try {
    $body = @{
        client_id     = [string]$client.client_id
        client_secret = [string]$client.client_secret
        refresh_token = $refreshTok
        grant_type    = "refresh_token"
    }
    $tr = Invoke-RestMethod -Method Post -Uri "https://oauth2.googleapis.com/token" -Body $body -ContentType "application/x-www-form-urlencoded"
    $accessTok = [string]$tr.access_token
    $body = $null
    if ([string]::IsNullOrWhiteSpace($accessTok)) {
        throw "Token refresh returned empty access token."
    }
    $hdrs = @{ Authorization = "Bearer $accessTok" }
    $uri = "https://gmail.googleapis.com/gmail/v1/users/me/messages/${cleanMid}?format=full"
    $resp = Invoke-RestMethod -Method Get -Uri $uri -Headers $hdrs
    $msgJson = $resp | ConvertTo-Json -Depth 20 -Compress
} catch {
    throw "Gmail diagnostic fetch failed (details omitted to avoid leaking secrets or message content)."
} finally {
    $refreshTok = $null
    $accessTok = $null
    $hdrs = $null
    $clientRaw = $null
    $client = $null
    $tok = $null
}

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$pyCode = @"
import json, os, sys
from datetime import datetime, timezone
root = sys.argv[1]
sys.path.insert(0, os.path.join(root, 'services', 'broker'))
sys.path.insert(0, os.path.join(root, 'services', 'gmail-connector'))
from sanitizer import parse_gmail_message
from jobs_5e import parse_linkedin_job_alerts
from monitor_5f import is_job_alert_sender_addr
msg = json.load(sys.stdin)
parsed = parse_gmail_message(msg)
is_alert = is_job_alert_sender_addr(parsed.get('sender_addr', ''))
fb_date = ''
try:
    ms = int(str(parsed.get('received_ts') or ''))
    fb_date = datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).strftime('%Y-%m-%d')
except Exception:
    fb_date = ''
jobs = parse_linkedin_job_alerts(
    parsed.get('subject_sanitized', ''),
    parsed.get('_transient_text', ''),
    fallback_posted_at=fb_date,
)
parsed['_transient_text'] = ''
out = {
    'parse_ok': len(jobs) > 0,
    'is_job_alert_sender': bool(is_alert),
    'jobs_parsed_count': len(jobs),
    'field_counts': {
        'title': sum(1 for j in jobs if j.get('title')),
        'company': sum(1 for j in jobs if j.get('company')),
        'location': sum(1 for j in jobs if j.get('location')),
        'posted_at': sum(1 for j in jobs if j.get('posted_at')),
        'url_inert': sum(1 for j in jobs if j.get('url_inert')),
    },
    'hidden_html_dropped': int(parsed.get('hidden_html_dropped') or 0),
    'has_body_text': bool(parsed.get('body_sha256')),
}
print(json.dumps(out, sort_keys=True))
"@

$prevEap = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $pyOut = $msgJson | & python -c $pyCode $repoRoot
    $pyCodeExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevEap
    $msgJson = ""
}

if ($pyCodeExit -ne 0) {
    throw "Local parser execution failed (exit $pyCodeExit)."
}
Write-Output $pyOut
exit 0
