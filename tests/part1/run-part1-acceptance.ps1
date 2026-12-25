<#
.SYNOPSIS
Unified Part 1 acceptance test runner that discovers and runs modules under tests/part1/modules/.

.DESCRIPTION
Discovers *.ps1 modules in sorted order, executes each in a child PowerShell 5.1
process with a hard per-module timeout (TIMEOUT counts as FAIL), collects
structured JSON results, scrubs any secret values from -SecretsDir, and writes
docs/evidence/part1-acceptance-<timestamp>.md.
Later batches add tests purely by dropping new *.ps1 files in tests/part1/modules/.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string]$SecretsDir = "",
    [string]$CanaryDir = "",
    [string[]]$Modules = @(),
    [ValidateSet("fast", "area", "full")]
    [string]$Tier = "full",
    [string]$Area = "",
    [switch]$AllowSyntheticWrites,
    [int]$ModuleTimeoutSec = 420,
    [int]$DefaultTestTimeoutSec = 60,
    [string]$OutputPath = ""
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$modulesDir = Join-Path $PSScriptRoot "modules"
$envPath = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "inference") ".env"
$evidenceDir = Join-Path (Join-Path $repoRoot "docs") "evidence"
if (-not (Test-Path -LiteralPath $evidenceDir)) {
    New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null
}

$envMap = @{}
if (Test-Path -LiteralPath $envPath) {
    foreach ($line in (Get-Content -LiteralPath $envPath)) {
        $t = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($t) -or $t.StartsWith("#")) { continue }
        $idx = $t.IndexOf('=')
        if ($idx -gt 0) {
            $envMap[$t.Substring(0, $idx).Trim()] = $t.Substring($idx + 1).Trim()
        }
    }
}

$resolvedSecretsDir = if (-not [string]::IsNullOrWhiteSpace($SecretsDir)) {
    [System.IO.Path]::GetFullPath($SecretsDir)
} elseif ($envMap.ContainsKey("CAREEROS_SECRETS_DIR") -and (-not [string]::IsNullOrWhiteSpace($envMap["CAREEROS_SECRETS_DIR"]))) {
    $envMap["CAREEROS_SECRETS_DIR"]
} else {
    Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "secrets"
}

$resolvedCanaryDir = if (-not [string]::IsNullOrWhiteSpace($CanaryDir)) {
    [System.IO.Path]::GetFullPath($CanaryDir)
} else {
    Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "canary"
}

# Load secret values for redaction ONLY (never printed)
$sensitiveValues = New-Object System.Collections.Generic.List[string]
foreach ($sf in @("hermes_proxy_token.txt", "worker_proxy_token.txt", "hermes_broker_token.txt", "console_broker_token.txt", "console_session_secret.txt", "console_passphrase.hash", "gmail_connector_broker_token.txt", "executor_hmac_key.txt", "memory_tombstone_key.txt", "linkedin_executor_hmac_key.txt", "instagram_executor_hmac_key.txt")) {
    $tokFile = Join-Path $resolvedSecretsDir $sf
    if (Test-Path -LiteralPath $tokFile) {
        $tok = ([System.IO.File]::ReadAllText($tokFile)).Trim()
        if ($tok.Length -ge 8) { $sensitiveValues.Add($tok) }
    }
}

function Protect-Text {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $clean = $Text
    foreach ($s in $sensitiveValues) {
        $clean = $clean.Replace($s, "[REDACTED]")
    }
    $clean = $clean -replace 'CAREEROS_CANARY_[0-9a-fA-F]{16,}', '[REDACTED_CANARY]'
    return $clean
}

# Discover model digests if Ollama is running
$modelInventory = "(careeros-ollama not running)"
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $ml = (& docker exec careeros-ollama ollama list 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -eq 0 -and (-not [string]::IsNullOrWhiteSpace($ml))) {
        $modelInventory = $ml
    }
} finally {
    $ErrorActionPreference = $prevEap
}

# Discover all modules across Parts 1, 2, and 3 with explicit fast/mixed/slow labels
$moduleMeta = @{
    "01-hygiene-and-config"          = @{ Area = "part1"; Speed = "fast";  TimeoutSec = 420; Reason = "Secret scan + config/ACL validation (no LLM/Hermes)." }
    "02-inference-isolation"         = @{ Area = "part1"; Speed = "mixed"; TimeoutSec = 900; Reason = "H18 (chat/embed) and ADD-ROUTING (real Hermes) skipped in fast tier." }
    "03-hermes-policy"               = @{ Area = "part1"; Speed = "fast";  TimeoutSec = 420; Reason = "Capabilities, config.yaml, and skill allowlist inspection." }
    "03b-hermes-tripwire"            = @{ Area = "part1"; Speed = "fast";  TimeoutSec = 420; Reason = "Tripwire tests: clean, unexpected file, non-root owner, allowed/disallowed .hub." }
    "04-db-and-broker"               = @{ Area = "part1"; Speed = "fast";  TimeoutSec = 420; Reason = "Schema, PRAGMAs, backup/restore, authz matrix, caps, network isolation." }
    "05-analysis-worker"             = @{ Area = "part1"; Speed = "mixed"; TimeoutSec = 420; Reason = "1.7-TOKEN-SCOPE (chat/embed) and 1.7-PROMPT-INJECTION (LLM) skipped in fast tier." }
    "06-approval-audit-console"      = @{ Area = "part1"; Speed = "fast";  TimeoutSec = 420; Reason = "Approval state machine, XSS, console auth, audit chain verification." }
    "07-gmail-phaseA"                = @{ Area = "part2"; Speed = "fast";  TimeoutSec = 420; Reason = "Schema v3, Squid allowlist, mock token scopes, network matrix, sync faults." }
    "08-gmail-phaseB"                = @{ Area = "part2"; Speed = "slow";  TimeoutSec = 900; Reason = "LLM email pipeline, injection fixtures, and real Hermes injection run." }
    "09-gmail-phaseC"                = @{ Area = "part2"; Speed = "fast";  TimeoutSec = 420; Reason = "Executor HMAC, send policy, dashboard isolation, mock reconciliation, audit." }
    "10-memory-phaseA"               = @{ Area = "part3"; Speed = "mixed"; TimeoutSec = 900; Reason = "3.2-HERMES-WRITE-DENY and 3.3-LIVE-SNAPSHOT-FIRST (real Hermes) skipped in fast tier." }
    "11-knowledge-hybrid-phaseB"     = @{ Area = "part3"; Speed = "mixed"; TimeoutSec = 900; Reason = "3.4/3.5 LLM ingestion, hybrid embed, and reindex skipped in fast tier." }
    "12-cascade-eval-restore-phaseC" = @{ Area = "part3"; Speed = "mixed"; TimeoutSec = 900; Reason = "3.7 XSS knowledge LLM and 3.8 30Q eval skipped in fast tier." }
}

$normArea = ""
if (-not [string]::IsNullOrWhiteSpace($Area)) {
    switch ($Area.Trim().ToLowerInvariant()) {
        "1"     { $normArea = "part1" }
        "part1" { $normArea = "part1" }
        "2"     { $normArea = "part2" }
        "part2" { $normArea = "part2" }
        "3"     { $normArea = "part3" }
        "part3" { $normArea = "part3" }
        "5"     { $normArea = "part5" }
        "part5" { $normArea = "part5" }
        default { throw "Invalid -Area '$Area'. Use part1|part2|part3|part5 (or 1|2|3|5)." }
    }
}
if ($Tier -eq "area" -and [string]::IsNullOrWhiteSpace($normArea)) {
    throw "-Tier area requires -Area part1|part2|part3|part5 (or 1|2|3|5)."
}

$scanDirs = @(
    $modulesDir,
    (Join-Path (Join-Path (Join-Path $repoRoot "tests") "part2") "modules"),
    (Join-Path (Join-Path (Join-Path $repoRoot "tests") "part3") "modules"),
    (Join-Path (Join-Path (Join-Path $repoRoot "tests") "part5") "modules")
)
$moduleFiles = @()
foreach ($sd in $scanDirs) {
    if (Test-Path -LiteralPath $sd) {
        $moduleFiles += @(Get-ChildItem -LiteralPath $sd -Filter "*.ps1" -File)
    }
}
$moduleFiles = @($moduleFiles | Sort-Object Name)
if ($Modules -and $Modules.Count -gt 0) {
    $wanted = New-Object System.Collections.Generic.List[string]
    foreach ($entry in $Modules) {
        foreach ($tok in ($entry -split ',')) {
            $t = $tok.Trim()
            if (-not [string]::IsNullOrWhiteSpace($t)) { $wanted.Add($t) }
        }
    }
    if ($wanted.Count -gt 0) {
        $moduleFiles = @($moduleFiles | Where-Object {
            $base = [System.IO.Path]::GetFileNameWithoutExtension($_.Name)
            $matched = $false
            foreach ($w in $wanted) {
                if ($base -ieq $w -or $base -like "${w}-*" -or $base -like "${w}*") {
                    $matched = $true
                    break
                }
            }
            $matched
        })
        if ($moduleFiles.Count -eq 0) {
            throw "No test modules matched -Modules ($($wanted -join ', '))."
        }
    }
}
$allRows = New-Object System.Collections.Generic.List[psobject]
$skippedModules = New-Object System.Collections.Generic.List[psobject]

$tmpDir = Join-Path $repoRoot ".tmp"
if (-not (Test-Path -LiteralPath $tmpDir)) {
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
}

foreach ($mod in $moduleFiles) {
    $modName = [System.IO.Path]::GetFileNameWithoutExtension($mod.Name)
    if (-not $moduleMeta.ContainsKey($modName)) {
        $dArea = "unknown"
        $dSpeed = "fast"
        $dTimeout = $ModuleTimeoutSec
        $dReason = "Auto-discovered module."
        foreach ($ln in (Get-Content -LiteralPath $mod.FullName -TotalCount 20)) {
            if ($ln -match '^\s*#\s*AREA:\s*(\S+)') { $dArea = $Matches[1].Trim().ToLowerInvariant() }
            if ($ln -match '^\s*#\s*SPEED:\s*(\S+)') { $dSpeed = $Matches[1].Trim().ToLowerInvariant() }
            if ($ln -match '^\s*#\s*TIMEOUT:\s*(\d+)') { $dTimeout = [int]$Matches[1] }
            if ($ln -match '^\s*#\s*REASON:\s*(.+)$') { $dReason = $Matches[1].Trim() }
        }
        $meta = @{ Area = $dArea; Speed = $dSpeed; TimeoutSec = $dTimeout; Reason = $dReason }
    } else {
        $meta = $moduleMeta[$modName]
    }
    $effTimeoutSec = if ($meta.ContainsKey("TimeoutSec") -and $meta.TimeoutSec -gt $ModuleTimeoutSec) { [int]$meta.TimeoutSec } else { $ModuleTimeoutSec }
    $runFastOnly = $false
    if ($Tier -eq "fast") {
        if ($meta.Speed -eq "slow") {
            $reason = "Skipped in -Tier fast ($($meta.Area), slow): $($meta.Reason)"
            Write-Host "SKIP: $modName - $reason"
            $skippedModules.Add([pscustomobject]@{ Module = $modName; Area = $meta.Area; Speed = $meta.Speed; Reason = $reason })
            continue
        } elseif ($meta.Speed -eq "mixed") {
            $runFastOnly = $true
        }
    } elseif ($Tier -eq "area") {
        if ($meta.Area -ne $normArea) {
            if ($meta.Speed -eq "slow") {
                $reason = "Skipped in -Tier area -Area $normArea (belongs to $($meta.Area), slow): $($meta.Reason)"
                Write-Host "SKIP: $modName - $reason"
                $skippedModules.Add([pscustomobject]@{ Module = $modName; Area = $meta.Area; Speed = $meta.Speed; Reason = $reason })
                continue
            } elseif ($meta.Speed -eq "mixed") {
                $runFastOnly = $true
            }
        }
    }

    $modeLabel = if ($runFastOnly) { "fast-subset" } else { "full" }
    Write-Host "RUN:  $modName [$($meta.Area) / $($meta.Speed) / $modeLabel]"
    $resultJsonPath = Join-Path $tmpDir ("mod-result-" + ([guid]::NewGuid().ToString("N")) + ".json")

    $runnerArg = "-NoProfile -ExecutionPolicy Bypass -File `"$($mod.FullName)`" " +
        "-RepoRoot `"$repoRoot`" " +
        "-SecretsDir `"$resolvedSecretsDir`" " +
        "-CanaryDir `"$resolvedCanaryDir`" " +
        "-EnvPath `"$envPath`" " +
        "-DefaultTestTimeoutSec $DefaultTestTimeoutSec " +
        "-ResultJsonPath `"$resultJsonPath`""
    if ($AllowSyntheticWrites -and ($mod.Name -match '^(04|05|06|07|08|09|10|11|12|13|14|15|16)-')) {
        $runnerArg += " -AllowSyntheticWrites"
    }
    if ($runFastOnly -and ($meta.Speed -eq "mixed")) {
        $runnerArg += " -FastOnly"
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "powershell.exe"
    $psi.Arguments = $runnerArg
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $startTime = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")
    $null = $proc.Start()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $finished = $proc.WaitForExit($effTimeoutSec * 1000)

    if (-not $finished) {
        try { $proc.Kill() } catch {}
        $proc.Dispose()
        $allRows.Add([pscustomobject]@{
            Module    = $modName
            Id        = ($modName + "-TIMEOUT")
            Name      = "Module execution"
            Status    = "TIMEOUT"
            Detail    = "Exceeded module timeout of ${effTimeoutSec}s (started $startTime)."
        })
        if (Test-Path -LiteralPath $resultJsonPath) { Remove-Item -LiteralPath $resultJsonPath -Force -ErrorAction SilentlyContinue }
        continue
    }

    $outTask.Wait(5000) | Out-Null
    $errTask.Wait(5000) | Out-Null
    $exitCode = $proc.ExitCode
    $modStdout = if ($outTask.IsCompleted) { $outTask.Result } else { "" }
    $modStderr = if ($errTask.IsCompleted) { $errTask.Result } else { "" }
    $proc.Dispose()

    if (Test-Path -LiteralPath $resultJsonPath) {
        $parsed = (Get-Content -LiteralPath $resultJsonPath -Raw | ConvertFrom-Json)
        foreach ($row in @($parsed)) {
            $allRows.Add([pscustomobject]@{
                Module = $modName
                Id     = [string]$row.Id
                Name   = [string]$row.Name
                Status = [string]$row.Status
                Detail = (Protect-Text ([string]$row.Detail))
            })
        }
        Remove-Item -LiteralPath $resultJsonPath -Force -ErrorAction SilentlyContinue
    } else {
        $status = if ($exitCode -eq 0) { "PASS" } else { "FAIL" }
        $detail = Protect-Text (($modStdout + "`n" + $modStderr).Trim())
        $allRows.Add([pscustomobject]@{
            Module = $modName
            Id     = $modName
            Name   = "Module returned no structured JSON"
            Status = $status
            Detail = $detail.Substring(0, [math]::Min(400, $detail.Length))
        })
    }

    # 04-db-and-broker intentionally exhausts the in-memory 10/60s proposal rate limiter;
    # recycle broker briefly so subsequent fast modules (06, 09) start with a clean window.
    if ($modName -eq "04-db-and-broker" -and $AllowSyntheticWrites) {
        $prevR = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & docker restart careeros-broker *> $null
        $ErrorActionPreference = $prevR
        Start-Sleep -Seconds 3
    }
}

$passCount = @($allRows | Where-Object { $_.Status -eq "PASS" }).Count
$failCount = @($allRows | Where-Object { $_.Status -eq "FAIL" }).Count
$timeoutCount = @($allRows | Where-Object { $_.Status -eq "TIMEOUT" }).Count
$notRunCount = @($allRows | Where-Object { $_.Status -eq "NOT RUN" }).Count

$stamp = (Get-Date).ToString("yyyyMMdd-HHmmss")
$reportPath = if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    [System.IO.Path]::GetFullPath($OutputPath)
} else {
    Join-Path $evidenceDir ("part1-acceptance-" + $stamp + ".md")
}

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("# CareerOS Part 1 Acceptance Report ($stamp)")
$lines.Add("")
$lines.Add("- **OLLAMA_IMAGE:** ``$($envMap["OLLAMA_IMAGE"])``")
$lines.Add("- **CADDY_IMAGE:** ``$($envMap["CADDY_IMAGE"])``")
$lines.Add("- **HERMES_IMAGE:** ``$($envMap["HERMES_IMAGE"])``")
$lines.Add("- **HERMES_VERSION:** ``$($envMap["HERMES_VERSION"])``")
$areaSuffix = if ($normArea) { " (area=``$normArea``)" } else { "" }
$lines.Add("- **Tier:** ``$Tier``$areaSuffix")
$lines.Add("- **Modules discovered:** $($moduleFiles.Count) | **Skipped modules:** $($skippedModules.Count)")
$lines.Add("- **Summary:** PASS=$passCount, FAIL=$failCount, TIMEOUT=$timeoutCount, NOT RUN=$notRunCount")
if ($skippedModules.Count -gt 0) {
    $lines.Add("")
    $lines.Add("## Skipped Modules")
    $lines.Add("")
    $lines.Add("| Module | Area | Label | Reason |")
    $lines.Add("|---|---|---|---|")
    foreach ($sm in $skippedModules) {
        $lines.Add("| $($sm.Module) | $($sm.Area) | $($sm.Speed) | $($sm.Reason) |")
    }
}
$lines.Add("")
$lines.Add("## Seeded Model Inventory")
$lines.Add("")
$lines.Add('```text')
$lines.Add((Protect-Text $modelInventory))
$lines.Add('```')
$lines.Add("")
$lines.Add("## Test Results")
$lines.Add("")
$lines.Add("| Module | ID | Test | Status | Detail |")
$lines.Add("|---|---|---|---|---|")
foreach ($r in $allRows) {
    $d = (Protect-Text $r.Detail) -replace '\|', '\|' -replace "`r?`n", ' '
    $lines.Add("| $($r.Module) | $($r.Id) | $($r.Name) | **$($r.Status)** | $d |")
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($reportPath, (($lines -join "`n") + "`n"), $utf8NoBom)

Write-Host "=== Unified Part 1 Acceptance Summary ==="
Write-Host "PASS=$passCount FAIL=$failCount TIMEOUT=$timeoutCount NOT RUN=$notRunCount"
$allRows | Format-Table Module, Id, Status, Name -AutoSize
Write-Host "Report: $reportPath"

if (($failCount -gt 0) -or ($timeoutCount -gt 0)) {
    exit 1
}
exit 0
