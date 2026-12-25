<#
.SYNOPSIS
Backs up or restores a Hermes Docker data volume using the pinned Hermes image.

.DESCRIPTION
Runs a temporary --network none container named careeros-test-hermes-backup
to archive /opt/data to a .tar.gz file (Backup) or restore a .tar.gz archive
into the target volume (Restore). Stops nothing automatically - stop Hermes
before backing up or restoring production data for consistency.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Backup", "Restore")]
    [string]$Action,

    [string]$VolumeName = "careeros_hermes_data",
    [string]$BackupDir = "",
    [string]$BackupFile = "",
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$repoRoot = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "inference") ".env"

if (-not (Test-Path -LiteralPath $envPath)) {
    throw "Missing '$envPath'. Run scripts/pin-images.ps1 first."
}

$hermesImage = $null
foreach ($line in (Get-Content -LiteralPath $envPath)) {
    if ($line.Trim() -match '^HERMES_IMAGE=(.+)$') {
        $hermesImage = $Matches[1].Trim()
        break
    }
}
if ([string]::IsNullOrWhiteSpace($hermesImage) -or ($hermesImage -match 'REPLACE_WITH') -or ($hermesImage -match ':latest$')) {
    throw "Invalid or unpinned HERMES_IMAGE in '$envPath'."
}

if ([string]::IsNullOrWhiteSpace($BackupDir)) {
    $BackupDir = Join-Path (Join-Path $repoRoot ".tmp") "hermes-backups"
}

if ($Action -eq "Backup") {
    if (-not (Test-Path -LiteralPath $BackupDir)) {
        New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
    }
    $resolvedBackupDir = [System.IO.Path]::GetFullPath($BackupDir)
    $stamp = (Get-Date).ToString("yyyyMMdd-HHmmss")
    $archiveName = if ([string]::IsNullOrWhiteSpace($BackupFile)) {
        "$VolumeName-$stamp.tar.gz"
    } else {
        [System.IO.Path]::GetFileName($BackupFile)
    }

    $bRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--name", "careeros-test-hermes-backup", "--network", "none", "--entrypoint", "/bin/sh", "-v", "${VolumeName}:/src:ro", "-v", "${resolvedBackupDir}:/backup", $hermesImage, "-c", "set -eu; tar -czf /backup/${archiveName} -C /src .; tar -tzf /backup/${archiveName} | wc -l") -StreamStdout
    if ($bRes.ExitCode -ne 0) {
        throw "Backup failed with exit code $($bRes.ExitCode): $($bRes.Stderr)"
    }
    $outPath = Join-Path $resolvedBackupDir $archiveName
    Write-Host "Backup written and verified: $outPath"
}
else {
    if ([string]::IsNullOrWhiteSpace($BackupFile) -or (-not (Test-Path -LiteralPath $BackupFile))) {
        throw "Restore requires an existing -BackupFile path."
    }
    $resolvedFile = [System.IO.Path]::GetFullPath($BackupFile)
    $fileDir = Split-Path -Parent $resolvedFile
    $fileName = Split-Path -Leaf $resolvedFile

    $vcRes = Invoke-Native -FilePath "docker" -Arguments @("volume", "create", $VolumeName)
    if ($vcRes.ExitCode -ne 0) {
        throw "Failed to create or verify volume '$VolumeName': $($vcRes.Output)"
    }

    $forceFlag = if ($Force) { "1" } else { "0" }
    $restoreScript = @'
set -eu
if [ -n "$(ls -A /dst 2>/dev/null || true)" ]; then
  if [ "${FORCE_OVERWRITE}" != "1" ]; then
    echo "ERROR: destination volume is not empty. Re-run with -Force to overwrite." >&2
    exit 1
  fi
  find /dst -mindepth 1 -maxdepth 1 -exec rm -rf {} +
fi
tar -xzf "/backup/${ARCHIVE_NAME}" -C /dst
echo "Restored entry count: $(find /dst -mindepth 1 | wc -l)"
'@
    $restoreScriptUnix = $restoreScript.Replace("`r`n", "`n")
    $rRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "-i", "--name", "careeros-test-hermes-restore", "--network", "none", "--entrypoint", "/bin/sh", "-e", "FORCE_OVERWRITE=$forceFlag", "-e", "ARCHIVE_NAME=$fileName", "-v", "${VolumeName}:/dst", "-v", "${fileDir}:/backup:ro", $hermesImage, "-s") -StdInText $restoreScriptUnix -StreamStdout
    if ($rRes.ExitCode -ne 0) {
        throw "Restore failed with exit code $($rRes.ExitCode): $($rRes.Stderr)"
    }
    Write-Host "Restored '$resolvedFile' into volume '$VolumeName'."
}
