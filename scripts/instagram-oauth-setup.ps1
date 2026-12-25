<#
.SYNOPSIS
User-run OAuth helper for Instagram API with Unified Login (Facebook Login for Business).

.DESCRIPTION
Works with ANY public HTTPS redirect URI controlled by the user (for example
https://<username>.github.io/<repo>/callback.html) via paste mode with NO local
listener required. Generates a random CSRF state value, verifies the pasted
callback URL (https only, exact redirect URI match, matching state, present code),
and ALWAYS sends the exact same redirect_uri on token exchange.
NEVER prints authorization codes, app secrets, or access tokens.
Compatible with Windows PowerShell 5.1. ASCII only.
#>
[CmdletBinding()]
param(
    [string]$SecretsDir = "",
    [string]$ConfigId = "",
    [string]$RedirectUri = "",
    [string]$ApiVersion = "v21.0"
)

$ErrorActionPreference = 'Stop'
. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")
. (Join-Path (Join-Path $PSScriptRoot "lib") "Instagram-OAuth-Helpers.ps1")

$resolvedSecrets = if (-not [string]::IsNullOrWhiteSpace($SecretsDir)) {
    [System.IO.Path]::GetFullPath($SecretsDir)
} else {
    Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "secrets"
}
if (-not (Test-Path -LiteralPath $resolvedSecrets)) {
    New-Item -ItemType Directory -Path $resolvedSecrets -Force | Out-Null
}

if ([string]::IsNullOrWhiteSpace($RedirectUri)) {
    $RedirectUri = (Read-Host "Enter your public HTTPS redirect URI (e.g. https://<user>.github.io/<repo>/callback.html)").Trim()
}
$RedirectUri = Test-HttpsRedirectUri -Uri $RedirectUri

$appId = (Read-Host "Enter your Meta App ID").Trim()
if ([string]::IsNullOrWhiteSpace($appId)) { throw "Meta App ID is required." }

if ([string]::IsNullOrWhiteSpace($ConfigId)) {
    $ConfigId = (Read-Host "Enter your Facebook Login for Business config_id (permissions: instagram_basic, instagram_content_publish ONLY)").Trim()
}
if ([string]::IsNullOrWhiteSpace($ConfigId)) { throw "config_id is required for Unified Login." }

$appSecretSecure = Read-Host "Enter your Meta App Secret (input hidden)" -AsSecureString
$bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($appSecretSecure)
$appSecret = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
[System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
if ([string]::IsNullOrWhiteSpace($appSecret)) { throw "Meta App Secret is required." }

$oauthState = New-OAuthState
$encRedirect = [System.Uri]::EscapeDataString($RedirectUri)
$encConfig = [System.Uri]::EscapeDataString($ConfigId)
$encApp = [System.Uri]::EscapeDataString($appId)
$authUrl = "https://www.facebook.com/dialog/oauth?client_id=$encApp&redirect_uri=$encRedirect&config_id=$encConfig&response_type=code&state=$oauthState"

Write-Host ""
Write-Host "1. Ensure this exact redirect URI is registered in Meta App Dashboard:"
Write-Host "   $RedirectUri"
Write-Host "2. Open this URL in your browser and approve access with your Business Instagram account:"
Write-Host "   $authUrl"
Write-Host "3. After Meta redirects to your HTTPS page, copy the FULL redirected URL from the address bar"
Write-Host "   (or paste just the code value; you will then be prompted for the returned state)."

$rawInput = (Read-Host "Paste redirected URL or authorization code").Trim()
$suppliedState = ""
if ($rawInput -notmatch '^[a-zA-Z][a-zA-Z0-9+\-.]*://') {
    $suppliedState = (Read-Host "Paste returned state value").Trim()
}

$parsedCb = Parse-OAuthCallbackInput -RawInput $rawInput -ExpectedRedirectUri $RedirectUri -ExpectedState $oauthState -SuppliedState $suppliedState
$code = $parsedCb.Code
$rawInput = $null
$suppliedState = $null

# Step 2: Code-to-token exchange via graph.facebook.com (ALWAYS sends exact same redirect_uri)
$tokUrl = Build-InstagramTokenExchangeUrl -ApiVersion $ApiVersion -AppId $appId -AppSecret $appSecret -Code $code -RedirectUri $RedirectUri
$code = $null

$tokResp = $null
$accessTok = ""
$expiresIn = $null
try {
    $tokResp = Invoke-RestMethod -Method Get -Uri $tokUrl
    $accessTok = [string]$tokResp.access_token
    if ($null -ne $tokResp.expires_in) {
        $expiresIn = [int]$tokResp.expires_in
    }
} catch {
    $appSecret = $null; $tokUrl = $null
    throw "Code-to-token exchange failed (details omitted to avoid leaking secrets)."
}
$tokUrl = $null
if ([string]::IsNullOrWhiteSpace($accessTok)) {
    $appSecret = $null
    throw "Meta did not return an access_token."
}

$headers = @{ Authorization = "Bearer $accessTok" }

# Step 3: Capture client_business_id for BISU token management
$clientBizId = ""
try {
    $meResp = Invoke-RestMethod -Method Get -Uri "https://graph.facebook.com/$ApiVersion/me?fields=client_business_id" -Headers $headers
    $clientBizId = [string]$meResp.client_business_id
} catch {
    Write-Host "WARNING: Could not read client_business_id from /me (token saved without it)."
}

# Step 4: Discover assigned Instagram professional account ID
$igResp = $null
try {
    $igResp = Invoke-RestMethod -Method Get -Uri "https://graph.facebook.com/$ApiVersion/me/assigned_instagram_accounts?fields=id,username" -Headers $headers
} catch {
    $accessTok = $null; $appSecret = $null
    throw "Failed to query /me/assigned_instagram_accounts (ensure account is assigned in Meta Business Settings)."
}
$accts = @($igResp.data)
if ($accts.Count -eq 0) {
    $accessTok = $null; $appSecret = $null
    throw "No assigned Instagram accounts returned. Assign your Business Instagram account to the Business Portfolio in Meta Business Settings and retry."
}
$chosen = $accts[0]
if ($accts.Count -gt 1) {
    Write-Host "Multiple assigned Instagram accounts found:"
    for ($i = 0; $i -lt $accts.Count; $i++) {
        Write-Host ("  [{0}] id={1} username={2}" -f $i, $accts[$i].id, $accts[$i].username)
    }
    $pick = [int](Read-Host "Enter account index")
    if ($pick -lt 0 -or $pick -ge $accts.Count) {
        $accessTok = $null; $appSecret = $null
        throw "Invalid account index."
    }
    $chosen = $accts[$pick]
}

$igUserId = [string]$chosen.id
$igUsername = [string]$chosen.username
$nowUtc = (Get-Date).ToUniversalTime()
$expiresAt = if ($null -ne $expiresIn -and $expiresIn -gt 0) {
    $nowUtc.AddSeconds($expiresIn).ToString("yyyy-MM-ddTHH:mm:ssZ")
} else {
    $null
}

$outObj = [ordered]@{
    auth_flow          = "unified_login"
    token_type         = "bisu"
    user_id            = $igUserId
    username           = $igUsername
    client_business_id = $clientBizId
    config_id          = $ConfigId
    redirect_uri       = $RedirectUri
    api_version        = $ApiVersion
    permissions        = @("instagram_basic", "instagram_content_publish")
    access_token       = $accessTok
    expires_in         = $expiresIn
    expires_at         = $expiresAt
    created_at         = $nowUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")
}
$outPath = Join-Path $resolvedSecrets "instagram_oauth_token.json"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($outPath, ($outObj | ConvertTo-Json -Depth 4), $utf8NoBom)

$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$aclRes = Invoke-Native -FilePath "icacls" -Arguments @($resolvedSecrets, "/inheritance:r", "/grant:r", "${me}:(OI)(CI)F")
if ($aclRes.ExitCode -ne 0) { throw "icacls failed: $($aclRes.Output)" }
$rstRes = Invoke-Native -FilePath "icacls" -Arguments @($outPath, "/reset")
if ($rstRes.ExitCode -ne 0) { throw "icacls reset failed: $($rstRes.Output)" }

$appSecret = $null; $accessTok = $null; $headers = $null; $oauthState = $null
Write-Host "Stored Instagram Unified Login (BISU) token in: $outPath (user_id=$igUserId, username=$igUsername, expires_at=$(if ($expiresAt) { $expiresAt } else { 'never/unspecified' }), ACL=$me)."
Write-Host "Authorization code, app secret, and access token were NOT printed."
