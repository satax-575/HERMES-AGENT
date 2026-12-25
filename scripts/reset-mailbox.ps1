<#
.SYNOPSIS
Backs up careeros_db, binds expected mailbox_email, resets Gmail cursor, and purges throwaway rows.

.DESCRIPTION
Operator-run script (Windows PowerShell 5.1, ASCII only, Invoke-Native for native calls).
1. Unless -DryRun is specified, runs scripts/backup-db.ps1 -Action Backup -VerifyAfter FIRST
   and aborts immediately if the backup fails or does not verify.
2. Calls cli.py reset-mailbox inside careeros-broker:
   - Prints counts only when -DryRun is passed (modifies nothing).
   - Refuses to delete any row matching -ExpectedMailbox.
   - Purges throwaway-derived email_messages, email_threads, email_entities, email_fts,
     related embeddings, mail_signals, linkedin_alerts, and alert-derived jobs.
   - Writes keyed HMAC tombstones, deletion_cascades (hermes_pending), audit_events,
     and runs wal_checkpoint(TRUNCATE) + VACUUM.
   - Binds mailbox_email and clears last_history_id so the 30-day / 100-msg first-sync cap runs.
3. If rows were purged and -PurgeHermesSessions is set, runs scripts/purge-hermes-sessions.ps1.
Never prints secrets or message contents.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ExpectedMailbox,

    [string]$PurgeRecipient = "",
    [string]$PurgeBefore = "",
    [string]$BackupDir = "",
    [string]$BrokerContainer = "careeros-broker",
    [switch]$DryRun,
    [switch]$PurgeHermesSessions
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

if ([string]::IsNullOrWhiteSpace($ExpectedMailbox) -or ($ExpectedMailbox -notmatch '@')) {
    throw "Valid -ExpectedMailbox address is required."
}
if ([string]::IsNullOrWhiteSpace($BackupDir)) {
    $BackupDir = Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "backups"
}

if (-not $DryRun) {
    Write-Host "[1/3] Taking verified online DB backup before reset/purge..."
    & (Join-Path $PSScriptRoot "backup-db.ps1") -Action Backup -BackupDir $BackupDir -BrokerContainer $BrokerContainer -VerifyAfter
    if ($LASTEXITCODE -ne 0) {
        throw "Backup verification failed; aborting reset-mailbox."
    }
} else {
    Write-Host "[1/3] DRY RUN: skipping backup and mutations."
}

$cliArgs = @("exec", $BrokerContainer, "python3", "/app/cli.py", "reset-mailbox", "--mailbox", $ExpectedMailbox.Trim().ToLowerInvariant())
if (-not [string]::IsNullOrWhiteSpace($PurgeRecipient)) {
    $cliArgs += @("--purge-recipient", $PurgeRecipient.Trim().ToLowerInvariant())
}
if (-not [string]::IsNullOrWhiteSpace($PurgeBefore)) {
    $cliArgs += @("--purge-before", $PurgeBefore.Trim())
}
if ($DryRun) {
    $cliArgs += "--dry-run"
}

Write-Host "[2/3] Running broker reset-mailbox (dry_run=$DryRun)..."
$res = Invoke-Native -FilePath "docker" -Arguments $cliArgs -StreamStdout
if ($res.ExitCode -ne 0) {
    throw "broker reset-mailbox failed (exit $($res.ExitCode)): $($res.Output)"
}

if ((-not $DryRun) -and $PurgeHermesSessions) {
    $jsonLine = ($res.Stdout -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
    $parsed = if ($jsonLine) { $jsonLine | ConvertFrom-Json } else { $null }
    if ($parsed -and $parsed.hermes_pending) {
        Write-Host "[3/3] Purging Hermes sessions for deletion cascade..."
        & (Join-Path $PSScriptRoot "purge-hermes-sessions.ps1") -BrokerContainer $BrokerContainer
    } else {
        Write-Host "[3/3] No Hermes session purge needed (hermes_pending=false)."
    }
} else {
    Write-Host "[3/3] Hermes session purge skipped (dry_run=$DryRun, -PurgeHermesSessions=$PurgeHermesSessions)."
}
