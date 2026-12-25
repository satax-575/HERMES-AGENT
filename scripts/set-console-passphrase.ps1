<#
.SYNOPSIS
Prompts for the CareerOS approval console passphrase and stores ONLY its Argon2id hash.

.DESCRIPTION
Runs a temporary --network none container from the pinned console image (or python
image with argon2-cffi) to compute an Argon2id hash and writes ONLY the hash to
<SecretsDir>\console_passphrase.hash (UTF-8 without BOM), restricting ACL via icacls.
Never echoes, logs, or writes the plaintext passphrase to disk.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string]$SecretsDir = "",
    [string]$ConsoleImage = "careeros-console:local"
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

$secure1 = Read-Host -Prompt "Enter new CareerOS console passphrase (min 12 chars)" -AsSecureString
$secure2 = Read-Host -Prompt "Confirm passphrase" -AsSecureString

$bstr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure1)
$bstr2 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure2)
try {
    $plain1 = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr1)
    $plain2 = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr2)
    if ($plain1 -ne $plain2) {
        throw "Passphrases do not match."
    }
    if ($plain1.Length -lt 12) {
        throw "Passphrase must be at least 12 characters."
    }

    $pyHash = 'import sys; from argon2 import PasswordHasher; print(PasswordHasher().hash(sys.stdin.read().rstrip("\r\n")))'
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pyHash))
    $hashRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "-i", "--name", "careeros-test-hash-pass", "--network", "none", "--entrypoint", "/usr/local/bin/python3", $ConsoleImage, "-c", "import base64,sys;exec(base64.b64decode(sys.argv[1]))", $b64) -StdInText $plain1
    if ($hashRes.ExitCode -ne 0) {
        throw "Argon2id hashing container failed (exit $($hashRes.ExitCode)). Build careeros-console image first."
    }
    $hash = $hashRes.Stdout
    if (-not $hash.StartsWith('$argon2id$')) {
        throw "Unexpected hash output format."
    }

    $hashFile = Join-Path $resolvedSecretsDir "console_passphrase.hash"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($hashFile, ($hash + "`n"), $utf8NoBom)

    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $aRes = Invoke-Native -FilePath "icacls" -Arguments @($resolvedSecretsDir, "/inheritance:r", "/grant:r", "${currentUser}:(OI)(CI)F")
    if ($aRes.ExitCode -ne 0) { throw "icacls failed on '$resolvedSecretsDir' (exit $($aRes.ExitCode))." }
    $rRes = Invoke-Native -FilePath "icacls" -Arguments @($hashFile, "/reset")
    if ($rRes.ExitCode -ne 0) { throw "icacls reset failed on '$hashFile' (exit $($rRes.ExitCode))." }
    Write-Host "Stored Argon2id passphrase hash in: $hashFile (plaintext discarded)."
} finally {
    if ($bstr1 -ne [IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr1) }
    if ($bstr2 -ne [IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr2) }
    $plain1 = $null; $plain2 = $null
}
