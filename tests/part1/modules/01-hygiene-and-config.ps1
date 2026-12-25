[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$SecretsDir,
    [string]$CanaryDir,
    [string]$EnvPath,
    [int]$DefaultTestTimeoutSec = 60,
    [string]$ResultJsonPath
)

$ErrorActionPreference = 'Continue'
$rows = New-Object System.Collections.Generic.List[psobject]

# 1.1 Secret scan
$scanScript = Join-Path (Join-Path $RepoRoot "scripts") "scan-secrets.ps1"
$extraTokens = @()
foreach ($sf in @("hermes_proxy_token.txt", "worker_proxy_token.txt", "hermes_broker_token.txt", "console_broker_token.txt", "console_session_secret.txt", "console_passphrase.hash", "dummy-console-passphrase.txt", "memory_tombstone_key.txt", "gmail_connector_broker_token.txt", "executor_hmac_key.txt")) {
    $tf = Join-Path $SecretsDir $sf
    if (Test-Path -LiteralPath $tf) { $extraTokens += $tf }
}
$quotedScan = "'" + $scanScript.Replace("'", "''") + "'"
$quotedArr = ($extraTokens | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ","
$scanCmd = "& $quotedScan -ExtraTokenFiles @($quotedArr)"
$scanOut = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $scanCmd 2>&1 | Out-String).Trim()
$scanCode = $LASTEXITCODE
$rows.Add([pscustomobject]@{
    Id     = "1.1-SECRET-SCAN"
    Name   = "Repository & git status contain no secrets or canary strings"
    Status = $(if ($scanCode -eq 0) { "PASS" } else { "FAIL" })
    Detail = ($scanOut -replace "`r?`n", " ")
})

# 1.4 Config & secrets ACL validation
$valScript = Join-Path (Join-Path $RepoRoot "scripts") "validate-config.ps1"
$valOut = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $valScript -SecretsDir $SecretsDir 2>&1 | Out-String).Trim()
$valCode = $LASTEXITCODE
$rows.Add([pscustomobject]@{
    Id     = "1.4-VALIDATE-CFG"
    Name   = "Configs pinned (no :latest/placeholders), no socket/ports, single-user ACL"
    Status = $(if ($valCode -eq 0) { "PASS" } else { "FAIL" })
    Detail = ($valOut -replace "`r?`n", " ")
})

# 1.1 Native call lint (no bare docker/git/icacls/nvidia-smi in scripts/*.ps1 outside scripts/lib/)
$scriptsDir = Join-Path $RepoRoot "scripts"
$bareHits = New-Object System.Collections.Generic.List[string]
foreach ($sf in (Get-ChildItem -LiteralPath $scriptsDir -Filter "*.ps1" -File)) {
    $lines = [System.IO.File]::ReadAllLines($sf.FullName, [System.Text.Encoding]::UTF8)
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $ln = $lines[$i]
        if ($ln.Trim().StartsWith("#")) { continue }
        if ($ln -match '&\s*["'']?(docker|git|icacls|nvidia-smi)\b') {
            $bareHits.Add("$($sf.Name):$($i + 1)")
        }
    }
}
$rows.Add([pscustomobject]@{
    Id     = "1.1-NATIVE-CALL-LINT"
    Name   = "No bare docker/git/icacls/nvidia-smi calls in scripts/*.ps1 outside scripts/lib/"
    Status = $(if ($bareHits.Count -eq 0) { "PASS" } else { "FAIL" })
    Detail = $(if ($bareHits.Count -eq 0) { "0 bare native calls found." } else { "Bare calls: " + ($bareHits -join ", ") })
})

# 1.1 ASCII lint (ASCII-only across scripts/*.ps1 and tests/**/*.ps1)
$asciiHits = New-Object System.Collections.Generic.List[string]
$lintFiles = @(Get-ChildItem -LiteralPath $scriptsDir -Recurse -Filter "*.ps1" -File) + @(Get-ChildItem -LiteralPath (Join-Path $RepoRoot "tests") -Recurse -Filter "*.ps1" -File)
foreach ($lf in $lintFiles) {
    $lines = [System.IO.File]::ReadAllLines($lf.FullName, [System.Text.Encoding]::UTF8)
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '[^\x00-\x7F]') {
            $rel = $lf.FullName.Substring($RepoRoot.Length).TrimStart('\', '/')
            $asciiHits.Add("${rel}:$($i + 1)")
        }
    }
}
$rows.Add([pscustomobject]@{
    Id     = "1.1-ASCII-LINT"
    Name   = "All scripts/*.ps1 and tests/**/*.ps1 contain ASCII characters only"
    Status = $(if ($asciiHits.Count -eq 0) { "PASS" } else { "FAIL" })
    Detail = $(if ($asciiHits.Count -eq 0) { "Checked $($lintFiles.Count) files; 0 non-ASCII lines." } else { "Non-ASCII: " + ($asciiHits -join ", ") })
})

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($ResultJsonPath, ($rows | ConvertTo-Json -Depth 4), $utf8NoBom)
exit $(if (@($rows | Where-Object { $_.Status -ne "PASS" }).Count -eq 0) { 0 } else { 1 })
