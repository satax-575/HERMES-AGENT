<#
.SYNOPSIS
Manual OAuth 2.0 Desktop loopback consent helper for CareerOS Gmail credentials.

.DESCRIPTION
Run by the USER ONLY (never by coding agents).
Mints TWO separate least-privileged refresh-token files under %LOCALAPPDATA%\CareerOS\secrets:
  -Role readonly -> gmail_readonly_token.json (https://www.googleapis.com/auth/gmail.readonly ONLY)
  -Role send     -> gmail_send_token.json     (https://www.googleapis.com/auth/gmail.send ONLY)

Uses an ephemeral IPv4 loopback redirect (http://127.0.0.1:<port>) with PKCE (S256)
and state validation. Refuses if Google grants any scope other than the requested one.
Never prints access tokens, refresh tokens, or client secrets.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("readonly", "send")]
    [string]$Role,

    [string]$SecretsDir = ""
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

$clientJsonPath = Join-Path $resolvedSecretsDir "google_oauth_client.json"
if (-not (Test-Path -LiteralPath $clientJsonPath)) {
    throw "Missing '$clientJsonPath'. Download your Desktop OAuth client JSON there first (see docs/PART2-USER-STEPS.md)."
}

$scope = if ($Role -eq "readonly") {
    "https://www.googleapis.com/auth/gmail.readonly"
} else {
    "https://www.googleapis.com/auth/gmail.send"
}
$outFileName = if ($Role -eq "readonly") {
    "gmail_readonly_token.json"
} else {
    "gmail_send_token.json"
}
$outPath = Join-Path $resolvedSecretsDir $outFileName

# Parse Desktop OAuth client JSON ("installed")
$clientObj = Get-Content -LiteralPath $clientJsonPath -Raw | ConvertFrom-Json
if (-not $clientObj.installed) {
    throw "google_oauth_client.json must contain an 'installed' (Desktop app) OAuth client."
}
$clientId = [string]$clientObj.installed.client_id
$clientSecret = [string]$clientObj.installed.client_secret
$tokenUri = if ($clientObj.installed.token_uri) { [string]$clientObj.installed.token_uri } else { "https://oauth2.googleapis.com/token" }
$authUri = if ($clientObj.installed.auth_uri) { [string]$clientObj.installed.auth_uri } else { "https://accounts.google.com/o/oauth2/v2/auth" }

if ([string]::IsNullOrWhiteSpace($clientId) -or [string]::IsNullOrWhiteSpace($clientSecret)) {
    throw "OAuth client JSON missing client_id or client_secret."
}

# Pick an ephemeral free loopback port on 127.0.0.1
$tcp = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
$tcp.Start()
$port = ([System.Net.IPEndPoint]$tcp.LocalEndpoint).Port
$tcp.Stop()
$redirectUri = "http://127.0.0.1:$port/"

# Generate CSRF state and PKCE verifier/challenge (S256)
function New-RandomBytes([int]$Count) {
    $b = New-Object byte[] $Count
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    return $b
}
function ConvertTo-Base64Url([byte[]]$Bytes) {
    return [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

$state = ConvertTo-Base64Url (New-RandomBytes 24)
$codeVerifier = ConvertTo-Base64Url (New-RandomBytes 32)
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
    $codeChallenge = ConvertTo-Base64Url ($sha.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($codeVerifier)))
} finally {
    $sha.Dispose()
}

$query = @(
    "client_id=" + [Uri]::EscapeDataString($clientId)
    "redirect_uri=" + [Uri]::EscapeDataString($redirectUri)
    "response_type=code"
    "scope=" + [Uri]::EscapeDataString($scope)
    "access_type=offline"
    "prompt=consent"
    "state=" + [Uri]::EscapeDataString($state)
    "code_challenge=" + [Uri]::EscapeDataString($codeChallenge)
    "code_challenge_method=S256"
) -join "&"
$fullAuthUrl = "${authUri}?${query}"

$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add($redirectUri)
$listener.Start()
try {
    Write-Host "Opening browser for Gmail OAuth consent (role=$Role, scope=$scope)..."
    Start-Process $fullAuthUrl | Out-Null

    $async = $listener.BeginGetContext($null, $null)
    if (-not $async.AsyncWaitHandle.WaitOne(180000)) {
        throw "Timed out waiting for OAuth callback after 180s."
    }
    $ctx = $listener.EndGetContext($async)
    $reqQuery = [System.Web.HttpUtility]::ParseQueryString($ctx.Request.Url.Query)
    $errParam = $reqQuery["error"]
    $gotState = $reqQuery["state"]
    $code = $reqQuery["code"]

    $respHtml = if ($errParam -or ($gotState -ne $state) -or (-not $code)) {
        "<html><body><h3>OAuth consent failed or state mismatch. You may close this tab.</h3></body></html>"
    } else {
        "<html><body><h3>CareerOS consent received for role '$Role'. You may close this tab.</h3></body></html>"
    }
    $respBytes = [System.Text.Encoding]::UTF8.GetBytes($respHtml)
    $ctx.Response.ContentType = "text/html; charset=utf-8"
    $ctx.Response.ContentLength64 = $respBytes.Length
    $ctx.Response.OutputStream.Write($respBytes, 0, $respBytes.Length)
    $ctx.Response.OutputStream.Close()

    if ($errParam) { throw "OAuth returned error: $errParam" }
    if ($gotState -ne $state) { throw "OAuth state mismatch (CSRF protection triggered)." }
    if ([string]::IsNullOrWhiteSpace($code)) { throw "OAuth callback missing authorization code." }
} finally {
    $listener.Stop()
    $listener.Close()
}

# Exchange code for tokens (never print response body!)
$formBody = @{
    code          = $code
    client_id     = $clientId
    client_secret = $clientSecret
    redirect_uri  = $redirectUri
    grant_type    = "authorization_code"
    code_verifier = $codeVerifier
}
$tokenResp = Invoke-RestMethod -Method Post -Uri $tokenUri -Body $formBody -ContentType "application/x-www-form-urlencoded"
if ([string]::IsNullOrWhiteSpace([string]$tokenResp.refresh_token)) {
    throw "Google did not return a refresh_token. Ensure prompt=consent and retry."
}

$grantedScopes = @(([string]$tokenResp.scope -split '\s+') | Where-Object { $_ } | Sort-Object -Unique)
if (($grantedScopes.Count -ne 1) -or ($grantedScopes[0] -ne $scope)) {
    throw "Scope mismatch! Requested '$scope' ONLY, got: $($grantedScopes -join ', '). Refusing to store token."
}

# Store ONLY refresh-token metadata (no access_token persisted on disk)
$storedObj = [ordered]@{
    type          = "careeros_gmail_refresh_token"
    role          = $Role
    scope         = $scope
    token_uri     = $tokenUri
    refresh_token = [string]$tokenResp.refresh_token
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($outPath, (($storedObj | ConvertTo-Json -Depth 4) + "`n"), $utf8NoBom)

# Clear sensitive vars from memory
$code = $null; $codeVerifier = $null; $clientSecret = $null; $tokenResp = $null; $storedObj = $null

# Restrict ACL to current Windows user
$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$aclRes = Invoke-Native -FilePath "icacls" -Arguments @($resolvedSecretsDir, "/inheritance:r", "/grant:r", "${currentUser}:(OI)(CI)F")
if ($aclRes.ExitCode -ne 0) { throw "icacls failed on '$resolvedSecretsDir' (exit $($aclRes.ExitCode)): $($aclRes.Output)" }
$rstRes = Invoke-Native -FilePath "icacls" -Arguments @($outPath, "/reset")
if ($rstRes.ExitCode -ne 0) { throw "icacls reset failed on '$outPath' (exit $($rstRes.ExitCode)): $($rstRes.Output)" }

Write-Host "Stored least-privileged refresh token in: $outPath (role=$Role, scope=$scope, ACL=$currentUser)."
Write-Host "Access token was NOT written to disk and NOT printed."
