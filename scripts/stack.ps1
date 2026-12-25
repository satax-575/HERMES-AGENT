<#
.SYNOPSIS
Manages the CareerOS inference and Hermes Docker Compose stacks.

.DESCRIPTION
Ensures every Docker Compose invocation passes the correct --env-file from
deploy/inference/.env (with optional -SecretsDir override) so both
deploy/inference/compose.yaml and deploy/hermes/compose.hermes.yaml resolve
images and ${CAREEROS_SECRETS_DIR} consistently.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Up", "Down", "Status", "Test", "Config")]
    [string]$Action,

    [ValidateSet("all", "inference", "gmail", "control", "hermes")]
    [string]$Stack = "all",

    [switch]$MockGmail,

    [string]$SecretsDir = "",
    [string]$CanaryDir = "",
    [string]$GatewayTriggerCmd = ""
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$repoRoot = Split-Path -Parent $PSScriptRoot
$inferenceCompose = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "inference") "compose.yaml"
$gmailCompose = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "gmail") "compose.gmail.yaml"
$gmailMockCompose = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "gmail") "compose.gmail.mock.yaml"
$controlCompose = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "control") "compose.control.yaml"
$hermesCompose = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "hermes") "compose.hermes.yaml"
$baseEnvPath = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "inference") ".env"
$testScript = Join-Path (Join-Path (Join-Path $repoRoot "tests") "isolation") "run-1.2h.ps1"

if (-not (Test-Path -LiteralPath $baseEnvPath)) {
    throw "Missing '$baseEnvPath'. Run scripts/pin-images.ps1 first."
}

$activeEnvPath = $baseEnvPath
$tempEnvCreated = $false
$resolvedSecretsDir = ""

try {
    if (-not [string]::IsNullOrWhiteSpace($SecretsDir)) {
        $resolvedSecretsDir = [System.IO.Path]::GetFullPath($SecretsDir)
        $tmpDir = Join-Path $repoRoot ".tmp"
        if (-not (Test-Path -LiteralPath $tmpDir)) {
            New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
        }
        $tempEnvPath = Join-Path $tmpDir ("stack-" + ([guid]::NewGuid().ToString("N")) + ".env")
        $outLines = New-Object System.Collections.Generic.List[string]
        $replaced = $false
        foreach ($line in (Get-Content -LiteralPath $baseEnvPath)) {
            if ($line.Trim() -match '^CAREEROS_SECRETS_DIR=') {
                $outLines.Add("CAREEROS_SECRETS_DIR=" + $resolvedSecretsDir)
                $replaced = $true
            } else {
                $outLines.Add($line)
            }
        }
        if (-not $replaced) {
            $outLines.Add("CAREEROS_SECRETS_DIR=" + $resolvedSecretsDir)
        }
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($tempEnvPath, (($outLines -join "`n") + "`n"), $utf8NoBom)
        $activeEnvPath = $tempEnvPath
        $tempEnvCreated = $true
    }

    function Assert-SecretsPresent {
        param([string]$DirToCheck)
        $requiredSecrets = @(
            "hermes_proxy_token.txt",
            "worker_proxy_token.txt",
            "hermes_broker_token.txt",
            "console_broker_token.txt",
            "console_session_secret.txt",
            "console_passphrase.hash",
            "gmail_connector_broker_token.txt",
            "executor_hmac_key.txt",
            "memory_tombstone_key.txt",
            "chat_proxy_token.txt",
            "chat_broker_token.txt",
            "hermes.env"
        )
        if ([string]::IsNullOrWhiteSpace($DirToCheck) -or (-not (Test-Path -LiteralPath $DirToCheck))) {
            throw "Secrets directory not found: '$DirToCheck'. Run scripts/setup-secrets.ps1 and scripts/set-console-passphrase.ps1 first."
        }
        $missing = New-Object System.Collections.Generic.List[string]
        foreach ($name in $requiredSecrets) {
            $fp = Join-Path $DirToCheck $name
            if ((-not (Test-Path -LiteralPath $fp)) -or ((Get-Item -LiteralPath $fp).Length -eq 0)) {
                $missing.Add($name)
            }
        }
        if ($missing.Count -gt 0) {
            throw "Missing or empty secret file(s) in '$DirToCheck': $($missing -join ', '). Run scripts/setup-secrets.ps1 and/or scripts/set-console-passphrase.ps1 first."
        }
    }

    function Get-EnvSecretsDir {
        param([string]$EnvFilePath)
        foreach ($line in (Get-Content -LiteralPath $EnvFilePath)) {
            $t = $line.Trim()
            if ($t -match '^CAREEROS_SECRETS_DIR=(.*)$') {
                return $Matches[1].Trim()
            }
        }
        return ""
    }

    if ($Action -in @("Up", "Config", "Test")) {
        $checkDir = if (-not [string]::IsNullOrWhiteSpace($resolvedSecretsDir)) {
            $resolvedSecretsDir
        } else {
            Get-EnvSecretsDir -EnvFilePath $activeEnvPath
        }
        Assert-SecretsPresent -DirToCheck $checkDir
    }

    function Invoke-Compose {
        param(
            [string]$ComposeFile,
            [string[]]$ComposeArgs
        )
        $res = Invoke-Native -FilePath "docker" -Arguments (@("compose", "--env-file", $activeEnvPath, "-f", $ComposeFile) + $ComposeArgs) -StreamStdout
        if ($res.ExitCode -ne 0) {
            throw "docker compose failed ($ComposeFile $($ComposeArgs -join ' ')) with exit code $($res.ExitCode): $($res.Stderr)"
        }
    }

    switch ($Action) {
        "Config" {
            if ($Stack -in @("all", "inference")) {
                Write-Host "=== Config: inference ==="
                Invoke-Compose -ComposeFile $inferenceCompose -ComposeArgs @("config")
            }
            if ($Stack -in @("all", "gmail")) {
                Write-Host "=== Config: gmail ==="
                $gArgs = if ($MockGmail) { @("-f", $gmailMockCompose, "config") } else { @("config") }
                Invoke-Compose -ComposeFile $gmailCompose -ComposeArgs $gArgs
            }
            if ($Stack -in @("all", "control")) {
                Write-Host "=== Config: control ==="
                Invoke-Compose -ComposeFile $controlCompose -ComposeArgs @("config")
            }
            if ($Stack -in @("all", "hermes")) {
                Write-Host "=== Config: hermes ==="
                Invoke-Compose -ComposeFile $hermesCompose -ComposeArgs @("config")
            }
        }
        "Up" {
            if ($Stack -in @("all", "inference")) {
                Write-Host "Starting careeros-inference..."
                Invoke-Compose -ComposeFile $inferenceCompose -ComposeArgs @("up", "-d", "--wait")
            }
            if ($Stack -in @("all", "gmail")) {
                Write-Host "Starting careeros-gmail (mock=$MockGmail)..."
                $gArgs = if ($MockGmail) { @("-f", $gmailMockCompose, "up", "-d", "--build") } else { @("up", "-d", "--build") }
                Invoke-Compose -ComposeFile $gmailCompose -ComposeArgs $gArgs
            }
            if ($Stack -in @("all", "control")) {
                Write-Host "Starting careeros-control..."
                Invoke-Compose -ComposeFile $controlCompose -ComposeArgs @("up", "-d", "--build")
            }
            if ($Stack -in @("all", "hermes")) {
                Write-Host "Starting careeros-hermes..."
                Invoke-Compose -ComposeFile $hermesCompose -ComposeArgs @("up", "-d")
            }
        }
        "Down" {
            if ($Stack -in @("all", "hermes")) {
                Write-Host "Stopping careeros-hermes..."
                Invoke-Compose -ComposeFile $hermesCompose -ComposeArgs @("down")
            }
            if ($Stack -in @("all", "control")) {
                Write-Host "Stopping careeros-control..."
                Invoke-Compose -ComposeFile $controlCompose -ComposeArgs @("down")
            }
            if ($Stack -in @("all", "gmail")) {
                Write-Host "Stopping careeros-gmail..."
                $gArgs = if ($MockGmail) { @("-f", $gmailMockCompose, "down") } else { @("down") }
                Invoke-Compose -ComposeFile $gmailCompose -ComposeArgs $gArgs
            }
            if ($Stack -in @("all", "inference")) {
                Write-Host "Stopping careeros-inference..."
                Invoke-Compose -ComposeFile $inferenceCompose -ComposeArgs @("down")
            }
        }
        "Status" {
            if ($Stack -in @("all", "inference")) {
                Write-Host "=== Status: careeros-inference ==="
                Invoke-Compose -ComposeFile $inferenceCompose -ComposeArgs @("ps", "-a")
            }
            if ($Stack -in @("all", "gmail")) {
                Write-Host "=== Status: careeros-gmail ==="
                Invoke-Compose -ComposeFile $gmailCompose -ComposeArgs @("ps", "-a")
            }
            if ($Stack -in @("all", "control")) {
                Write-Host "=== Status: careeros-control ==="
                Invoke-Compose -ComposeFile $controlCompose -ComposeArgs @("ps", "-a")
            }
            if ($Stack -in @("all", "hermes")) {
                Write-Host "=== Status: careeros-hermes ==="
                Invoke-Compose -ComposeFile $hermesCompose -ComposeArgs @("ps", "-a")
            }
        }
        "Test" {
            $testParams = @{}
            if (-not [string]::IsNullOrWhiteSpace($resolvedSecretsDir)) {
                $testParams["SecretsDir"] = $resolvedSecretsDir
            }
            if (-not [string]::IsNullOrWhiteSpace($CanaryDir)) {
                $testParams["CanaryDir"] = [System.IO.Path]::GetFullPath($CanaryDir)
            }
            if (-not [string]::IsNullOrWhiteSpace($GatewayTriggerCmd)) {
                $testParams["GatewayTriggerCmd"] = $GatewayTriggerCmd
            }
            & $testScript @testParams
            if ($LASTEXITCODE -ne 0) {
                throw "Isolation suite failed with exit code $LASTEXITCODE."
            }
        }
    }
}
finally {
    if ($tempEnvCreated -and (Test-Path -LiteralPath $activeEnvPath)) {
        Remove-Item -LiteralPath $activeEnvPath -Force -ErrorAction SilentlyContinue
    }
}
