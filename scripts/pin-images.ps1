<#
.SYNOPSIS
Pins exact container image digests into deploy/inference/.env.

.DESCRIPTION
- Resolves the local tested ollama/ollama image (version 0.40.25) and records its digest.
- Pulls the current Caddy 2.x Alpine image (caddy:2-alpine) and records its digest.
- Pulls nousresearch/hermes-agent:stable, records its digest, and records its version.
- Writes deploy/inference/.env (gitignored).
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string]$OllamaExpectedVersion = "0.40.25",
    [string]$CaddyTag = "caddy:2-alpine",
    [string]$HermesTag = "nousresearch/hermes-agent:stable",
    [string]$SecretsDir = ""
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$repoRoot = Split-Path -Parent $PSScriptRoot
$inferenceDir = Join-Path (Join-Path $repoRoot "deploy") "inference"
$envPath = Join-Path $inferenceDir ".env"

function Get-RepoDigest {
    param(
        [Parameter(Mandatory = $true)][string]$ImageRef,
        [Parameter(Mandatory = $true)][string]$ExpectedRepoPrefix
    )

    $ir = Invoke-Native -FilePath "docker" -Arguments @("image", "inspect", $ImageRef)
    if ($ir.ExitCode -ne 0) {
        throw "docker image inspect failed for '$ImageRef': $($ir.Output)"
    }
    $parsed = $ir.Stdout | ConvertFrom-Json
    if (-not $parsed -or $parsed.Count -eq 0) {
        throw "No image metadata returned for '$ImageRef'."
    }
    $digests = $parsed[0].RepoDigests
    if (-not $digests) {
        throw "Image '$ImageRef' has no RepoDigests. Ensure it was pulled from a registry."
    }
    foreach ($d in $digests) {
        if ($d -like ($ExpectedRepoPrefix + "@sha256:*")) {
            return $d
        }
    }
    return $digests[0]
}

function Find-LocalOllamaImage {
    param([string]$TargetVersion)

    $candidates = New-Object System.Collections.Generic.List[string]
    $preferred = "ollama/ollama:" + $TargetVersion
    $prefRes = Invoke-Native -FilePath "docker" -Arguments @("image", "inspect", $preferred)
    if ($prefRes.ExitCode -eq 0) {
        $candidates.Add($preferred)
    }

    $lsRes = Invoke-Native -FilePath "docker" -Arguments @("image", "ls", "ollama/ollama", "--format", "{{.Repository}}:{{.Tag}}")
    if ($lsRes.ExitCode -eq 0 -and (-not [string]::IsNullOrWhiteSpace($lsRes.Stdout))) {
        foreach ($line in ($lsRes.Stdout -split "`r?`n")) {
            $ref = $line.Trim()
            if (-not [string]::IsNullOrWhiteSpace($ref) -and $ref -ne "ollama/ollama:<none>" -and (-not $candidates.Contains($ref))) {
                $candidates.Add($ref)
            }
        }
    }

    foreach ($candidate in $candidates) {
        $verRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--name", "careeros-test-ollama-ver", "--entrypoint", "ollama", $candidate, "--version")
        if ($verRes.ExitCode -eq 0) {
            $verText = $verRes.Output
            if ($verText -match [regex]::Escape($TargetVersion)) {
                return @{
                    Tag = $candidate
                    VersionText = $verText
                    Digest = (Get-RepoDigest -ImageRef $candidate -ExpectedRepoPrefix "ollama/ollama")
                }
            }
        }
    }

    throw "Could not find a local ollama/ollama image matching version '$TargetVersion'."
}

function Get-HermesVersion {
    param([string]$ImageRef)

    $inspectRes = Invoke-Native -FilePath "docker" -Arguments @("image", "inspect", $ImageRef)
    if ($inspectRes.ExitCode -eq 0 -and (-not [string]::IsNullOrWhiteSpace($inspectRes.Stdout))) {
        $parsed = $inspectRes.Stdout | ConvertFrom-Json
        if ($parsed -and $parsed.Count -gt 0 -and $parsed[0].Config -and $parsed[0].Config.Labels) {
            $labels = $parsed[0].Config.Labels
            foreach ($prop in $labels.PSObject.Properties) {
                if ($prop.Name -in @("org.opencontainers.image.version", "version", "org.label-schema.version")) {
                    if (-not [string]::IsNullOrWhiteSpace($prop.Value)) {
                        return $prop.Value.Trim()
                    }
                }
            }
        }
    }

    $cliRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--name", "careeros-test-hermes-ver", "--entrypoint", "hermes", $ImageRef, "--version")
    if ($cliRes.ExitCode -eq 0) {
        $lines = $cliRes.Output -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        if ($lines -and $lines.Count -gt 0) {
            $firstLine = ($lines[0].Trim() -replace '[^\x20-\x7E]', '-')
            return $firstLine
        }
    }

    return "unknown (check image labels or hermes --version)"
}

Write-Host "Resolving local Ollama image ($OllamaExpectedVersion)..."
$ollamaInfo = Find-LocalOllamaImage -TargetVersion $OllamaExpectedVersion
Write-Host "  Ollama: $($ollamaInfo.Digest) [$($ollamaInfo.VersionText)]"

Write-Host "Pulling $CaddyTag..."
$cpRes = Invoke-Native -FilePath "docker" -Arguments @("pull", $CaddyTag) -StreamStdout
if ($cpRes.ExitCode -ne 0) {
    throw "Failed to pull $CaddyTag`: $($cpRes.Stderr)"
}
$caddyDigest = Get-RepoDigest -ImageRef $CaddyTag -ExpectedRepoPrefix "caddy"
$caddyVerRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--name", "careeros-test-caddy-ver", $caddyDigest, "caddy", "version")
$caddyVersion = if ($caddyVerRes.ExitCode -eq 0) { $caddyVerRes.Stdout } else { "unknown" }
Write-Host "  Caddy:  $caddyDigest [$caddyVersion]"

Write-Host "Pulling $HermesTag..."
$hpRes = Invoke-Native -FilePath "docker" -Arguments @("pull", $HermesTag) -StreamStdout
if ($hpRes.ExitCode -ne 0) {
    throw "Failed to pull $HermesTag`: $($hpRes.Stderr)"
}
$hermesDigest = Get-RepoDigest -ImageRef $HermesTag -ExpectedRepoPrefix "nousresearch/hermes-agent"
$hermesVersion = Get-HermesVersion -ImageRef $hermesDigest
Write-Host "  Hermes: $hermesDigest [$hermesVersion]"

if ([string]::IsNullOrWhiteSpace($SecretsDir)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw "LOCALAPPDATA environment variable is not set."
    }
    $resolvedSecretsDir = Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "secrets"
} else {
    $resolvedSecretsDir = [System.IO.Path]::GetFullPath($SecretsDir)
}
$timestamp = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ssK")

$lines = @(
    "# Generated by scripts/pin-images.ps1 at $timestamp",
    "# Source tags: ollama=$($ollamaInfo.Tag), caddy=$CaddyTag ($caddyVersion), hermes=$HermesTag",
    "OLLAMA_IMAGE=$($ollamaInfo.Digest)",
    "CADDY_IMAGE=$($caddyDigest)",
    "HERMES_IMAGE=$($hermesDigest)",
    "HERMES_VERSION=$hermesVersion",
    "CAREEROS_SECRETS_DIR=$resolvedSecretsDir"
)

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($envPath, (($lines -join "`n") + "`n"), $utf8NoBom)

Write-Host "Wrote pinned digests to: $envPath"
