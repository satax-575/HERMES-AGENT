<#
.SYNOPSIS
Backs up, restores, or verifies the CareerOS SQLite database using the online backup API.

.DESCRIPTION
Backup runs sqlite3.Connection.backup() inside the running careeros-broker container
(so WAL mode stays consistent), copies the backup file to a host folder, optionally
verifies the copied file offline (-VerifyAfter), and prunes older careeros-db-*.sqlite
backups beyond -RetentionCount (only after the new backup succeeds and verifies).
Restore copies a backup archive into a target volume (careeros_db by default) and
runs PRAGMA integrity_check. Never prints secrets.
Compatible with Windows PowerShell 5.1. ASCII only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Backup", "Restore", "Verify")]
    [string]$Action,

    [string]$BackupDir = "",
    [string]$BackupFile = "",
    [string]$VolumeName = "careeros_db",
    [string]$BrokerContainer = "careeros-broker",
    [string]$BrokerImage = "careeros-broker:local",
    [int]$RetentionCount = 0,
    [switch]$VerifyAfter
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$repoRoot = Split-Path -Parent $PSScriptRoot

if ([string]::IsNullOrWhiteSpace($BackupDir)) {
    $BackupDir = Join-Path (Join-Path $repoRoot ".tmp") "db-backups"
}

switch ($Action) {
    "Backup" {
        if (-not (Test-Path -LiteralPath $BackupDir)) {
            New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
        }
        $resolvedDir = [System.IO.Path]::GetFullPath($BackupDir)
        $stamp = (Get-Date).ToString("yyyyMMdd-HHmmss")
        $fileName = if ([string]::IsNullOrWhiteSpace($BackupFile)) { "careeros-db-$stamp.sqlite" } else { [System.IO.Path]::GetFileName($BackupFile) }
        $inContainerPath = "/data/.backup-" + ([guid]::NewGuid().ToString("N")) + ".sqlite"
        $hostOutPath = Join-Path $resolvedDir $fileName

        try {
            $bRes = Invoke-Native -FilePath "docker" -Arguments @("exec", $BrokerContainer, "python3", "/app/cli.py", "backup", "--out", $inContainerPath) -StreamStdout
            if ($bRes.ExitCode -ne 0) { throw "In-container online backup failed (exit $($bRes.ExitCode)): $($bRes.Stderr)" }

            $cpRes = Invoke-Native -FilePath "docker" -Arguments @("cp", "${BrokerContainer}:${inContainerPath}", $hostOutPath)
            if ($cpRes.ExitCode -ne 0) { throw "docker cp failed (exit $($cpRes.ExitCode)): $($cpRes.Output)" }
        } finally {
            $null = Invoke-Native -FilePath "docker" -Arguments @("exec", $BrokerContainer, "rm", "-f", $inContainerPath)
        }

        if ((-not (Test-Path -LiteralPath $hostOutPath)) -or ((Get-Item -LiteralPath $hostOutPath).Length -eq 0)) {
            throw "Backup file missing or empty: $hostOutPath"
        }

        if ($VerifyAfter) {
            Write-Host "Verifying copied backup file offline (read-only, --network none)..."
            $verPy = "import json,sqlite3; c=sqlite3.connect('file:/backup/${fileName}?mode=ro&immutable=1',uri=True); ic=c.execute('PRAGMA integrity_check;').fetchone()[0]; fk=len(c.execute('PRAGMA foreign_key_check;').fetchall()); ver=c.execute('SELECT COALESCE(MAX(version),0) FROM schema_migrations').fetchone()[0]; c.close(); print(json.dumps({'integrity':ic,'fk_issues':fk,'version':int(ver)})); raise SystemExit(0 if (ic=='ok' and fk==0) else 1)"
            $verRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--name", ("careeros-test-bkp-ver-" + ([guid]::NewGuid().ToString("N").Substring(0, 8))), "--network", "none", "-v", "${resolvedDir}:/backup:ro", "--entrypoint", "python3", $BrokerImage, "-c", $verPy) -StreamStdout
            if ($verRes.ExitCode -ne 0) {
                throw "Copied backup verification FAILED (exit $($verRes.ExitCode)): $($verRes.Output)"
            }
            Write-Host "Backup verification PASS: $fileName"
        }

        Write-Host "Online SQLite backup saved to: $hostOutPath"

        if ($RetentionCount -gt 0) {
            $allBackups = @(Get-ChildItem -LiteralPath $resolvedDir -Filter "careeros-db-*.sqlite" -File | Sort-Object -Property LastWriteTime -Descending)
            if ($allBackups.Count -gt $RetentionCount) {
                $toDelete = $allBackups | Select-Object -Skip $RetentionCount
                foreach ($old in $toDelete) {
                    Remove-Item -LiteralPath $old.FullName -Force
                    Write-Host "Pruned old backup (retention=$RetentionCount): $($old.Name)"
                }
            }
            Write-Host "Retention applied: keeping up to $RetentionCount backup(s) (present: $([Math]::Min($allBackups.Count, $RetentionCount)))."
        }
    }
    "Restore" {
        if ([string]::IsNullOrWhiteSpace($BackupFile) -or (-not (Test-Path -LiteralPath $BackupFile))) {
            throw "Restore requires an existing -BackupFile."
        }
        $resolvedFile = [System.IO.Path]::GetFullPath($BackupFile)
        $fileDir = Split-Path -Parent $resolvedFile
        $fileName = Split-Path -Leaf $resolvedFile
        $null = Invoke-Native -FilePath "docker" -Arguments @("volume", "create", $VolumeName)
        $rRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--name", "careeros-test-db-restore", "--network", "none", "-v", "${VolumeName}:/data", "-v", "${fileDir}:/backup:ro", "--entrypoint", "python3", $BrokerImage, "/app/cli.py", "restore", "--src", "/backup/$fileName", "--dst", "/data/careeros.db") -StreamStdout
        if ($rRes.ExitCode -ne 0) { throw "Restore failed (exit $($rRes.ExitCode)): $($rRes.Stderr)" }
        Write-Host "Restored '$resolvedFile' into volume '$VolumeName'."
    }
    "Verify" {
        $vRes = Invoke-Native -FilePath "docker" -Arguments @("exec", $BrokerContainer, "python3", "/app/cli.py", "integrity") -StreamStdout
        if ($vRes.ExitCode -ne 0) { throw "Integrity check failed (exit $($vRes.ExitCode)): $($vRes.Stderr)" }
    }
}
