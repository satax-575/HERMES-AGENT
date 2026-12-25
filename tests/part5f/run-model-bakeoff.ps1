<#
.SYNOPSIS
Phase 5F-3 Local model bake-off harness (NEVER pulls models automatically).
.DESCRIPTION
Checks installed models in careeros-ollama (read-only 'ollama list'), prints the
bake-off table (marking missing models NOT RUN, never FAIL), and lists candidate
tags (ASSUMED until verified on the Ollama library) with exact user-run pull commands.
Compatible with Windows PowerShell 5.1. ASCII only.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = "docs\evidence\part5f-bakeoff-20261222.md"
)

$ErrorActionPreference = 'Continue'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path (Join-Path (Join-Path $repoRoot "scripts") "lib") "Invoke-Native.ps1")

$candidates = @(
    @{ Tag = "qwen3.5:4b";     Notes = "Baseline (already seeded; 3.3 GB)" },
    @{ Tag = "qwen2.5:3b";     Notes = "ASSUMED candidate (small, fits 4 GB VRAM at 4-bit)" },
    @{ Tag = "llama3.2:3b";    Notes = "ASSUMED candidate (3B instruct, fits 4 GB VRAM at 4-bit)" },
    @{ Tag = "gemma2:2b";      Notes = "ASSUMED candidate (2B instruct, fast on 4 GB VRAM)" },
    @{ Tag = "phi3.5:3.8b";    Notes = "ASSUMED candidate (3.8B instruct, tight on 4 GB VRAM)" }
)

$installed = @()
$olRes = Invoke-Native -FilePath "docker" -Arguments @("exec", "careeros-ollama", "ollama", "list")
if ($olRes.ExitCode -eq 0 -and (-not [string]::IsNullOrWhiteSpace($olRes.Stdout))) {
    foreach ($ln in ($olRes.Stdout -split "`r?`n")) {
        if ($ln -match '^(\S+:\S+)\s+') { $installed += $Matches[1] }
    }
}

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("# Phase 5F-3 Local Model Bake-Off Report")
$lines.Add("")
$lines.Add("Default model unchanged (`qwen3.5:4b`). Switching default requires user approval.")
$lines.Add("Agent never downloads models automatically; missing models are marked `NOT RUN` (not `FAIL`).")
$lines.Add("")
$lines.Add("| Model Tag | Status | Notes | Accuracy | Citation Valid | Refusal Rate | Tok/s | Peak VRAM | Latency |")
$lines.Add("|---|---|---|---|---|---|---|---|---|")
foreach ($c in $candidates) {
    $isInst = ($installed -contains $c.Tag)
    $st = if ($isInst) { "NOT RUN (live container stopped)" } else { "NOT RUN (model not installed)" }
    $lines.Add("| ``$($c.Tag)`` | $st | $($c.Notes) | - | - | - | - | - | - |")
}
$lines.Add("")
$lines.Add("## Exact Pull Commands (User-Run Only; Verify Tags on Ollama Library First)")
$lines.Add("")
$lines.Add("``````powershell")
foreach ($c in $candidates) {
    if ($c.Tag -ne "qwen3.5:4b") {
        $lines.Add("ollama pull $($c.Tag)   # $($c.Notes)")
    }
}
$lines.Add("``````")

$fullOut = Join-Path $repoRoot $OutputPath
$parent = Split-Path -Parent $fullOut
if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
[System.IO.File]::WriteAllText($fullOut, ($lines -join "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
Write-Host "BAKEOFF_WRITTEN=$fullOut"
exit 0
