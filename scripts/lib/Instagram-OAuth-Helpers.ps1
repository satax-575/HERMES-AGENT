# Pure PowerShell 5.1 helper functions for Instagram Unified Login paste-mode OAuth.
# ASCII only. Never logs or returns authorization codes or secrets in error messages.

function Test-HttpsRedirectUri {
    param([string]$Uri)
    if ([string]::IsNullOrWhiteSpace($Uri)) {
        throw "Redirect URI is required."
    }
    $parsed = $null
    if (-not [System.Uri]::TryCreate($Uri.Trim(), [System.UriKind]::Absolute, [ref]$parsed)) {
        throw "Redirect URI is not a valid absolute URL."
    }
    if ($parsed.Scheme -ne "https") {
        throw "Redirect URI must use https:// (got '$($parsed.Scheme)')."
    }
    if ([string]::IsNullOrWhiteSpace($parsed.Host)) {
        throw "Redirect URI must include a host."
    }
    if (-not [string]::IsNullOrEmpty($parsed.UserInfo)) {
        throw "Redirect URI must not contain userinfo."
    }
    if (-not [string]::IsNullOrEmpty($parsed.Fragment)) {
        throw "Redirect URI must not contain a URL fragment."
    }
    if (-not [string]::IsNullOrEmpty($parsed.Query)) {
        throw "Redirect URI must not contain a query string."
    }
    return $parsed.AbsoluteUri
}

function New-OAuthState {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RNGCryptoServiceProvider]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

function Test-FixedTimeEqual {
    param([string]$A, [string]$B)
    if ($null -eq $A -or $null -eq $B) { return $false }
    $ba = [System.Text.Encoding]::UTF8.GetBytes($A)
    $bb = [System.Text.Encoding]::UTF8.GetBytes($B)
    if ($ba.Length -ne $bb.Length) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $ba.Length; $i++) {
        $diff = $diff -bor ($ba[$i] -bxor $bb[$i])
    }
    return ($diff -eq 0)
}

function Get-QueryParamMap {
    param([string]$Query)
    $map = @{}
    if ([string]::IsNullOrWhiteSpace($Query)) { return $map }
    $q = $Query.TrimStart('?')
    foreach ($part in ($q -split '&')) {
        if ([string]::IsNullOrWhiteSpace($part)) { continue }
        $idx = $part.IndexOf('=')
        if ($idx -lt 0) {
            $k = [System.Uri]::UnescapeDataString($part)
            $map[$k] = ""
        } else {
            $k = [System.Uri]::UnescapeDataString($part.Substring(0, $idx))
            $v = [System.Uri]::UnescapeDataString($part.Substring($idx + 1).Replace('+', '%20'))
            $map[$k] = $v
        }
    }
    return $map
}

function Parse-OAuthCallbackInput {
    param(
        [string]$RawInput,
        [string]$ExpectedRedirectUri,
        [string]$ExpectedState,
        [string]$SuppliedState = ""
    )
    $validRedirect = Test-HttpsRedirectUri -Uri $ExpectedRedirectUri
    if ([string]::IsNullOrWhiteSpace($ExpectedState)) {
        throw "Expected OAuth state is missing."
    }
    if ([string]::IsNullOrWhiteSpace($RawInput)) {
        throw "Callback URL or authorization code is empty."
    }
    $trimmed = $RawInput.Trim()
    if ($trimmed -match '^[a-zA-Z][a-zA-Z0-9+\-.]*://') {
        $cb = $null
        if (-not [System.Uri]::TryCreate($trimmed, [System.UriKind]::Absolute, [ref]$cb)) {
            throw "Pasted callback URL is malformed."
        }
        if ($cb.Scheme -ne "https") {
            throw "Callback URL must use https://."
        }
        $exp = [System.Uri]$validRedirect
        $cbBase = "{0}://{1}{2}{3}" -f $cb.Scheme, $cb.Host.ToLowerInvariant(), $(if ($cb.IsDefaultPort) { "" } else { ":" + $cb.Port }), $cb.AbsolutePath
        $expBase = "{0}://{1}{2}{3}" -f $exp.Scheme, $exp.Host.ToLowerInvariant(), $(if ($exp.IsDefaultPort) { "" } else { ":" + $exp.Port }), $exp.AbsolutePath
        if ($cbBase -ne $expBase) {
            throw "Callback URL does not match the configured redirect URI."
        }
        $qmap = Get-QueryParamMap -Query $cb.Query
        if (-not $qmap.ContainsKey("state") -or [string]::IsNullOrWhiteSpace($qmap["state"])) {
            throw "Callback URL is missing the required state parameter."
        }
        if (-not (Test-FixedTimeEqual -A $qmap["state"] -B $ExpectedState)) {
            throw "OAuth state mismatch (possible CSRF); aborting."
        }
        if (-not $qmap.ContainsKey("code") -or [string]::IsNullOrWhiteSpace($qmap["code"])) {
            throw "Callback URL is missing the required code parameter."
        }
        $code = ($qmap["code"] -replace '#_.*$', '').Trim()
        if ([string]::IsNullOrWhiteSpace($code)) {
            throw "Parsed authorization code is empty."
        }
        return [pscustomobject]@{
            Code        = $code
            RedirectUri = $validRedirect
            Mode        = "url"
        }
    }

    # Raw code paste mode: still requires matching state confirmation!
    if ([string]::IsNullOrWhiteSpace($SuppliedState)) {
        throw "State parameter is required when pasting a raw authorization code."
    }
    if (-not (Test-FixedTimeEqual -A $SuppliedState.Trim() -B $ExpectedState)) {
        throw "OAuth state mismatch (possible CSRF); aborting."
    }
    $code = ($trimmed -replace '#_.*$', '').Trim()
    if ([string]::IsNullOrWhiteSpace($code)) {
        throw "Authorization code is empty."
    }
    return [pscustomobject]@{
        Code        = $code
        RedirectUri = $validRedirect
        Mode        = "code"
    }
}

function Build-InstagramTokenExchangeUrl {
    param(
        [string]$ApiVersion,
        [string]$AppId,
        [string]$AppSecret,
        [string]$Code,
        [string]$RedirectUri
    )
    $validRedirect = Test-HttpsRedirectUri -Uri $RedirectUri
    $encSecret = [System.Uri]::EscapeDataString($AppSecret)
    $encCode = [System.Uri]::EscapeDataString($Code)
    $encRedirect = [System.Uri]::EscapeDataString($validRedirect)
    $encApp = [System.Uri]::EscapeDataString($AppId)
    return "https://graph.facebook.com/$ApiVersion/oauth/access_token?client_id=$encApp&client_secret=$encSecret&redirect_uri=$encRedirect&code=$encCode"
}
