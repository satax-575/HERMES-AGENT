<#
.SYNOPSIS
Scans repository files, git status, and evidence files for leaked secrets or canary strings.

.DESCRIPTION
Checks tracked and untracked (non-ignored) repository files plus docs/evidence/
for high-confidence secret patterns, API keys, raw token assignments, and optional
canary/dummy-token values loaded from -ExtraTokenFiles (never printed).
Prints only file paths, rule names, and line numbers - never matched secret values.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string[]]$ExtraTokenFiles = @(),
    [switch]$IncludeIgnoredResults
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$repoRoot = Split-Path -Parent $PSScriptRoot
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$literalSecrets = New-Object System.Collections.Generic.List[string]
foreach ($tf in $ExtraTokenFiles) {
    if (-not [string]::IsNullOrWhiteSpace($tf) -and (Test-Path -LiteralPath $tf)) {
        $raw = [System.IO.File]::ReadAllText($tf, $utf8NoBom).Trim()
        if ($raw.Length -ge 8) {
            if ($raw -match '^[A-Za-z0-9_]+=(.+)$') {
                $literalSecrets.Add($Matches[1].Trim())
            } else {
                $literalSecrets.Add($raw)
            }
        }
    }
}

$patterns = @(
    @{ Name = "OpenAI-style key"; Regex = 'sk-[A-Za-z0-9_-]{20,}' },
    @{ Name = "Anthropic key"; Regex = 'sk-ant-[A-Za-z0-9_-]{20,}' },
    @{ Name = "Google API key"; Regex = 'AIza[0-9A-Za-z_-]{35}' },
    @{ Name = "GitHub token"; Regex = 'gh[pousr]_[A-Za-z0-9]{36,}' },
    @{ Name = "HuggingFace token"; Regex = 'hf_[A-Za-z0-9]{20,}' },
    @{ Name = "AWS access key"; Regex = 'AKIA[0-9A-Z]{16}' },
    @{ Name = "Private key block"; Regex = '-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?PRIVATE KEY-----' },
    @{ Name = "Hex bearer literal"; Regex = 'Authorization\s*:\s*Bearer\s+[0-9a-fA-F]{32,}' },
    @{ Name = "Assigned CAREEROS_INFERENCE_API_KEY"; Regex = 'CAREEROS_INFERENCE_API_KEY\s*[:=]\s*["'']?[0-9a-fA-F]{32,}["'']?' },
    @{ Name = "Assigned CAREEROS_BROKER_TOKEN"; Regex = 'CAREEROS_BROKER_TOKEN\s*[:=]\s*["'']?[0-9a-fA-F]{32,}["'']?' },
    @{ Name = "Google OAuth access token (ya29.)"; Regex = 'ya29\.[0-9A-Za-z\-_]{20,}' },
    @{ Name = "Google OAuth refresh token (1//)"; Regex = '1//[0-9A-Za-z\-_]{20,}' },
    @{ Name = "Google OAuth client secret (GOCSPX-)"; Regex = 'GOCSPX-[0-9A-Za-z\-_]{20,}' },
    @{ Name = "JSON refresh_token literal"; Regex = '"refresh_token"\s*:\s*"[^"]{16,}"' },
    @{ Name = "JSON client_secret literal"; Regex = '"client_secret"\s*:\s*"[^"]{16,}"' },
    @{ Name = "Argon2id hash literal"; Regex = '\$argon2id\$v=\d+\$' },
    @{ Name = "Canary token literal"; Regex = 'CAREEROS_CANARY_[0-9a-fA-F]{16,}' }
)

$skipDirNames = @(".git", ".tmp", "node_modules", "__pycache__")
$skipExtensions = @(".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".exe", ".dll", ".db", ".sqlite", ".wal", ".shm")

$findings = New-Object System.Collections.Generic.List[psobject]

function Test-FileForSecrets {
    param([string]$FilePath)
    $ext = [System.IO.Path]::GetExtension($FilePath).ToLowerInvariant()
    if ($skipExtensions -contains $ext) { return }
    try {
        $info = Get-Item -LiteralPath $FilePath -ErrorAction Stop
        if ($info.Length -gt 2097152) { return }
        $lines = [System.IO.File]::ReadAllLines($FilePath, $utf8NoBom)
    } catch {
        return
    }

    $rel = $FilePath.Substring($repoRoot.Length).TrimStart('\', '/')
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        foreach ($lit in $literalSecrets) {
            if ($line.Contains($lit)) {
                $findings.Add([pscustomobject]@{
                    File = $rel
                    Line = $i + 1
                    Rule = "Literal token/canary match"
                })
            }
        }
        foreach ($p in $patterns) {
            if ($line -match $p.Regex) {
                $findings.Add([pscustomobject]@{
                    File = $rel
                    Line = $i + 1
                    Rule = $p.Name
                })
            }
        }
    }
}

$stack = New-Object System.Collections.Generic.Stack[string]
$stack.Push($repoRoot)
$scannedCount = 0
while ($stack.Count -gt 0) {
    $dir = $stack.Pop()
    foreach ($entry in (Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue)) {
        if ($entry.PSIsContainer) {
            $name = $entry.Name
            if ($skipDirNames -contains $name) { continue }
            $relDir = $entry.FullName.Substring($repoRoot.Length).TrimStart('\', '/') -replace '\\', '/'
            if ((-not $IncludeIgnoredResults) -and ($relDir -eq "tests/isolation/results")) { continue }
            if ($name -eq "secrets") { continue }
            $stack.Push($entry.FullName)
        } else {
            $name = $entry.Name
            if ($name -eq ".env" -or $name -like "*.env") { continue }
            Test-FileForSecrets -FilePath $entry.FullName
            $scannedCount++
        }
    }
}

# Check git status to confirm no .env, secrets/, .tmp/, or results/ files are tracked or staged
$gitRes = Invoke-Native -FilePath "git" -Arguments @("-C", $repoRoot, "status", "--short")
$gitStatus = $gitRes.Stdout
$badGitEntries = @()
foreach ($gl in ($gitStatus -split "`r?`n")) {
    $t = $gl.Trim()
    if ([string]::IsNullOrWhiteSpace($t)) { continue }
    if ($t -match '(\.env$|/\.env$|\.tmp/|secrets/|tests/isolation/results/)') {
        $badGitEntries += $t
    }
}

if ($badGitEntries.Count -gt 0) {
    foreach ($b in $badGitEntries) {
        $findings.Add([pscustomobject]@{
            File = $b
            Line = 0
            Rule = "Sensitive path visible in git status"
        })
    }
}

Write-Host "Scanned $scannedCount file(s). Findings: $($findings.Count)."
if ($findings.Count -gt 0) {
    $findings | Format-Table -AutoSize
    exit 1
}
Write-Host "PASS: No secret patterns, canary strings, or sensitive paths found."
exit 0
