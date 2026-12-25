<#
.SYNOPSIS
Wipes Hermes session transcripts and state.db history from the Hermes data volume
and marks any pending deletion cascades as complete in careeros-broker.

.DESCRIPTION
Host-side script run by the user after deleting sensitive facts or knowledge.
1. Stops careeros-hermes (if running).
2. Runs a throwaway --network none container against -HermesVolume to securely
   remove /opt/data/sessions/* and state.db (+ -wal/-shm) and zero-fill temp files.
3. Marks broker deletion_cascades rows from 'hermes_pending' -> 'complete'.
4. Restarts careeros-hermes.
Use -HermesVolume careeros_test_hermes_data when testing on a throwaway volume.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string]$HermesVolume = "careeros_hermes_data",
    [string]$HermesContainer = "careeros-hermes",
    [string]$BrokerContainer = "careeros-broker",
    [switch]$SkipBrokerComplete,
    [switch]$SkipRestart
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$wasRunning = $false
$stRes = Invoke-Native -FilePath "docker" -Arguments @("inspect", "--format", "{{.State.Running}}", $HermesContainer)
if ($stRes.ExitCode -eq 0 -and $stRes.Stdout -eq "true") {
    $wasRunning = $true
    Write-Host "Stopping $HermesContainer..."
    $stopRes = Invoke-Native -FilePath "docker" -Arguments @("stop", $HermesContainer)
    if ($stopRes.ExitCode -ne 0) { throw "Failed stopping $HermesContainer`: $($stopRes.Output)" }
}

try {
    Write-Host "Purging sessions and state.db from volume '$HermesVolume'..."
    $pyPurge = @'
import glob, os, shutil
root = "/opt/data"
removed = []
for rel in ("state.db", "state.db-wal", "state.db-shm", "memories/MEMORY.md", "memories/USER.md"):
    p = os.path.join(root, rel)
    if os.path.lexists(p):
        sz = os.path.getsize(p) if os.path.isfile(p) else 0
        if sz > 0 and sz < 64 * 1024 * 1024:
            with open(p, "r+b") as f:
                f.write(b"\x00" * sz)
                f.flush()
        os.unlink(p)
        removed.append(rel)
sess_dir = os.path.join(root, "sessions")
if os.path.isdir(sess_dir):
    for name in os.listdir(sess_dir):
        fp = os.path.join(sess_dir, name)
        if os.path.isfile(fp) or os.path.islink(fp):
            try:
                sz = os.path.getsize(fp)
                if 0 < sz < 64 * 1024 * 1024:
                    with open(fp, "r+b") as f: f.write(b"\x00" * sz)
            except Exception: pass
            os.unlink(fp)
            removed.append("sessions/" + name)
        elif os.path.isdir(fp):
            shutil.rmtree(fp, ignore_errors=True)
            removed.append("sessions/" + name)
print("PURGED_COUNT=" + str(len(removed)))
'@
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pyPurge.Replace("`r`n", "`n")))
    $img = "python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"
    $purgeRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--name", "careeros-test-purge-hermes", "--network", "none", "-v", "${HermesVolume}:/opt/data", "--entrypoint", "python3", $img, "-c", "import base64,sys;exec(base64.b64decode(sys.argv[1]))", $b64)
    if ($purgeRes.ExitCode -ne 0) {
        throw "Purge container failed: $($purgeRes.Output)"
    }
    Write-Host "Purge result: $($purgeRes.Stdout)"

    if (-not $SkipBrokerComplete) {
        $bcRes = Invoke-Native -FilePath "docker" -Arguments @("exec", $BrokerContainer, "python3", "/app/cli.py", "complete-purge")
        if ($bcRes.ExitCode -eq 0) {
            Write-Host "Broker cascade marked complete: $($bcRes.Stdout)"
        } else {
            Write-Warning "Could not notify broker ($BrokerContainer): $($bcRes.Output)"
        }
    }
    $integrityScript = Join-Path $PSScriptRoot "check-hermes-data-integrity.ps1"
    if (Test-Path -LiteralPath $integrityScript) {
        $iPrev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $iOut = (& $integrityScript -HermesVolume $HermesVolume 2>&1 | Out-String).Trim()
        $iEc = $LASTEXITCODE
        $ErrorActionPreference = $iPrev
        if ($iEc -ne 0) {
            Write-Warning "Hermes integrity tripwire reported drift/unexpected files after purge: $iOut"
        } else {
            Write-Host "Hermes integrity tripwire OK: $iOut"
        }
    }
} finally {
    if ($wasRunning -and (-not $SkipRestart)) {
        Write-Host "Restarting $HermesContainer..."
        $null = Invoke-Native -FilePath "docker" -Arguments @("start", $HermesContainer)
    }
}
