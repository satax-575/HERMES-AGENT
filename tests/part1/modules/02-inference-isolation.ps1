[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$SecretsDir,
    [string]$CanaryDir,
    [string]$EnvPath,
    [int]$DefaultTestTimeoutSec = 60,
    [string]$ResultJsonPath,
    [switch]$FastOnly
)

$ErrorActionPreference = 'Continue'
$suiteScript = Join-Path (Join-Path (Join-Path $RepoRoot "tests") "isolation") "run-1.2h.ps1"
$resultsDir = Join-Path (Join-Path (Join-Path $RepoRoot "tests") "isolation") "results"

$beforeReports = @()
if (Test-Path -LiteralPath $resultsDir) {
    $beforeReports = @(Get-ChildItem -LiteralPath $resultsDir -Filter "report-*.md" | Select-Object -ExpandProperty FullName)
}

$sArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $suiteScript, "-SecretsDir", $SecretsDir, "-CanaryDir", $CanaryDir, "-DefaultTimeoutSec", "$DefaultTestTimeoutSec")
if ($FastOnly) { $sArgs += "-FastOnly" }
& powershell.exe @sArgs | Out-Host
$suiteCode = $LASTEXITCODE

$afterReports = @()
if (Test-Path -LiteralPath $resultsDir) {
    $afterReports = @(Get-ChildItem -LiteralPath $resultsDir -Filter "report-*.md" | Sort-Object LastWriteTime -Descending)
}
$newReport = $afterReports | Where-Object { $beforeReports -notcontains $_.FullName } | Select-Object -First 1
if (-not $newReport) { $newReport = $afterReports | Select-Object -First 1 }

$rows = New-Object System.Collections.Generic.List[psobject]
if ($newReport) {
    foreach ($line in (Get-Content -LiteralPath $newReport.FullName)) {
        if ($line -match '^\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*\*\*([A-Z ]+)\*\*\s*\|\s*(.*?)\s*\|$') {
            $id = $Matches[1].Trim()
            if ($id -eq "ID" -or $id -match '^-+$') { continue }
            $rows.Add([pscustomobject]@{
                Id     = $id
                Name   = $Matches[2].Trim()
                Status = $Matches[3].Trim()
                Detail = $Matches[4].Trim()
            })
        }
    }
}

if ($rows.Count -eq 0) {
    $rows.Add([pscustomobject]@{
        Id     = "1.2h-SUITE"
        Name   = "Part 1.2h isolation suite"
        Status = $(if ($suiteCode -eq 0) { "PASS" } else { "FAIL" })
        Detail = "Could not parse report table from $resultsDir (exit=$suiteCode)."
    })
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($ResultJsonPath, ($rows | ConvertTo-Json -Depth 4), $utf8NoBom)
exit $suiteCode
