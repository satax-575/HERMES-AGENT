<#
.SYNOPSIS
Registers, inspects, or removes the daily automatic CareerOS SQLite online backup task.

.DESCRIPTION
Creates a Windows Task Scheduler job running scripts/backup-db.ps1 daily with
-VerifyAfter and -RetentionCount 14 into %LOCALAPPDATA%\CareerOS\backups (ACL
restricted to the current user). Does not read or print any secrets.
Compatible with Windows PowerShell 5.1. ASCII only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Register", "Unregister", "Status")]
    [string]$Action,

    [string]$TaskName = "CareerOS-Daily-DB-Backup",
    [string]$Time = "03:00",
    [int]$RetentionCount = 14,
    [string]$BackupDir = ""
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

if ([string]::IsNullOrWhiteSpace($BackupDir)) {
    $BackupDir = Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "backups"
}
$backupScript = Join-Path $PSScriptRoot "backup-db.ps1"

if ($Time -notmatch '^(?:[01]\d|2[0-3]):[0-5]\d$') {
    throw "Invalid -Time '$Time'. Expected 24-hour HH:mm format (e.g. 03:00)."
}
if ($RetentionCount -lt 1 -or $RetentionCount -gt 365) {
    throw "Invalid -RetentionCount $RetentionCount. Expected 1..365."
}

switch ($Action) {
    "Register" {
        if (-not (Test-Path -LiteralPath $BackupDir)) {
            New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
        }
        $resolvedDir = [System.IO.Path]::GetFullPath($BackupDir)
        $currentUser = "${env:USERDOMAIN}\${env:USERNAME}"
        $aclRes = Invoke-Native -FilePath "icacls" -Arguments @($resolvedDir, "/inheritance:r", "/grant:r", "${currentUser}:(OI)(CI)F")
        if ($aclRes.ExitCode -ne 0) {
            throw "Failed setting ACL on '$resolvedDir': $($aclRes.Output)"
        }

        $tr = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$backupScript`" -Action Backup -BackupDir `"$resolvedDir`" -RetentionCount $RetentionCount -VerifyAfter"
        $schRes = Invoke-Native -FilePath "schtasks.exe" -Arguments @("/Create", "/F", "/SC", "DAILY", "/TN", $TaskName, "/ST", $Time, "/TR", $tr) -StreamStdout
        if ($schRes.ExitCode -ne 0) {
            throw "schtasks /Create failed (exit $($schRes.ExitCode)): $($schRes.Output)"
        }
        Write-Host "Registered daily task '$TaskName' at $Time (retention=$RetentionCount, verify=true, backup_dir='$resolvedDir', acl='$currentUser')."
    }
    "Unregister" {
        $schRes = Invoke-Native -FilePath "schtasks.exe" -Arguments @("/Delete", "/F", "/TN", $TaskName) -StreamStdout
        if ($schRes.ExitCode -ne 0) {
            throw "schtasks /Delete failed (exit $($schRes.ExitCode)): $($schRes.Output)"
        }
        Write-Host "Removed scheduled task '$TaskName'."
    }
    "Status" {
        $schRes = Invoke-Native -FilePath "schtasks.exe" -Arguments @("/Query", "/TN", $TaskName, "/V", "/FO", "LIST") -StreamStdout
        if ($schRes.ExitCode -ne 0) {
            Write-Host "Scheduled task '$TaskName' is not registered."
            exit 1
        }
    }
}
