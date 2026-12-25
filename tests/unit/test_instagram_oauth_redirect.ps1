# In-process unit tests for scripts/lib/Instagram-OAuth-Helpers.ps1.
# Windows PowerShell 5.1 compatible. ASCII only.
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path (Join-Path (Join-Path $repoRoot "scripts") "lib") "Instagram-OAuth-Helpers.ps1")

$passed = 0
$failed = 0

function Assert-Ok {
    param([string]$Name, [bool]$Condition, [string]$Detail = "")
    if ($Condition) {
        $script:passed++
        Write-Host "PASS: $Name"
    } else {
        $script:failed++
        Write-Host "FAIL: $Name ($Detail)"
    }
}

function Assert-Throws {
    param([string]$Name, [scriptblock]$Block, [string]$ExpectedPattern = "")
    try {
        & $Block | Out-Null
        $script:failed++
        Write-Host "FAIL: $Name (did not throw)"
    } catch {
        $msg = $_.Exception.Message
        if ([string]::IsNullOrEmpty($ExpectedPattern) -or ($msg -match $ExpectedPattern)) {
            $script:passed++
            Write-Host "PASS: $Name"
        } else {
            $script:failed++
            Write-Host "FAIL: $Name (unexpected error: $msg)"
        }
    }
}

$redir = "https://exampleuser.github.io/careeros-oauth-callback/callback.html"
$state = New-OAuthState

# 1. Redirect URI validation
Assert-Ok "state-is-64-hex" ($state -match '^[0-9a-f]{64}$') $state
Assert-Ok "valid-https-redirect" ((Test-HttpsRedirectUri -Uri $redir) -eq $redir)
Assert-Throws "reject-http-redirect" { Test-HttpsRedirectUri -Uri "http://exampleuser.github.io/callback.html" } "https://"
Assert-Throws "reject-fragment-redirect" { Test-HttpsRedirectUri -Uri "$redir#frag" } "fragment"
Assert-Throws "reject-query-redirect" { Test-HttpsRedirectUri -Uri "${redir}?x=1" } "query"

# 2. Valid full callback URL
$secretCode = "DUMMY_AUTH_CODE_987654321"
$goodUrl = "${redir}?code=$secretCode&state=$state#_=_ "
$res = Parse-OAuthCallbackInput -RawInput $goodUrl -ExpectedRedirectUri $redir -ExpectedState $state
Assert-Ok "valid-url-mode" ($res.Mode -eq "url" -and $res.Code -eq $secretCode -and $res.RedirectUri -eq $redir)

# 3. Token exchange URL includes exact same redirect_uri
$exUrl = Build-InstagramTokenExchangeUrl -ApiVersion "v21.0" -AppId "12345" -AppSecret "DUMMY_SECRET_XYZ" -Code $res.Code -RedirectUri $res.RedirectUri
$encRedir = [System.Uri]::EscapeDataString($redir)
Assert-Ok "exchange-url-includes-exact-redirect" ($exUrl -match "redirect_uri=$([regex]::Escape($encRedir))")

# 4. State mismatch rejected (and secret code NOT leaked in error message)
$errText = ""
try {
    Parse-OAuthCallbackInput -RawInput "${redir}?code=$secretCode&state=WRONGSTATE" -ExpectedRedirectUri $redir -ExpectedState $state | Out-Null
} catch {
    $errText = $_.Exception.Message
}
Assert-Ok "state-mismatch-rejected-no-leak" (($errText -match "state mismatch") -and ($errText -notmatch $secretCode)) $errText

# 5. Missing state rejected
Assert-Throws "missing-state-rejected" {
    Parse-OAuthCallbackInput -RawInput "${redir}?code=$secretCode" -ExpectedRedirectUri $redir -ExpectedState $state
} "missing the required state"

# 6. Wrong redirect host/path rejected
Assert-Throws "wrong-redirect-host-rejected" {
    Parse-OAuthCallbackInput -RawInput "https://evil.example/callback.html?code=$secretCode&state=$state" -ExpectedRedirectUri $redir -ExpectedState $state
} "does not match"
Assert-Throws "wrong-redirect-path-rejected" {
    Parse-OAuthCallbackInput -RawInput "https://exampleuser.github.io/other.html?code=$secretCode&state=$state" -ExpectedRedirectUri $redir -ExpectedState $state
} "does not match"

# 7. Missing code rejected
Assert-Throws "missing-code-rejected" {
    Parse-OAuthCallbackInput -RawInput "${redir}?state=$state" -ExpectedRedirectUri $redir -ExpectedState $state
} "missing the required code"

# 8. Raw code mode enforces matching state
$resCode = Parse-OAuthCallbackInput -RawInput $secretCode -ExpectedRedirectUri $redir -ExpectedState $state -SuppliedState $state
Assert-Ok "raw-code-matching-state" ($resCode.Mode -eq "code" -and $resCode.Code -eq $secretCode)
Assert-Throws "raw-code-missing-state-rejected" {
    Parse-OAuthCallbackInput -RawInput $secretCode -ExpectedRedirectUri $redir -ExpectedState $state
} "State parameter is required"
Assert-Throws "raw-code-bad-state-rejected" {
    Parse-OAuthCallbackInput -RawInput $secretCode -ExpectedRedirectUri $redir -ExpectedState $state -SuppliedState "bad"
} "state mismatch"

# 9. Verify script never prints code or access_token
$scriptTxt = Get-Content -LiteralPath (Join-Path (Join-Path $repoRoot "scripts") "instagram-oauth-setup.ps1") -Raw
Assert-Ok "script-never-prints-token" (($scriptTxt -notmatch 'Write-Host[^\r\n]*\$accessTok') -and ($scriptTxt -notmatch 'Write-Host[^\r\n]*\$code\b') -and ($scriptTxt -notmatch 'Write-Host[^\r\n]*\$appSecret'))

Write-Host "SUMMARY: PASS=$passed FAIL=$failed"
if ($failed -gt 0) { exit 1 } else { exit 0 }
