<#
.SYNOPSIS
Backfills job alerts by transiently re-fetching bodies for already-ingested alert messages.

.DESCRIPTION
Operator-run script (Windows PowerShell 5.1, ASCII only, Invoke-Native for native calls).
Runs connector.py --backfill-job-alerts inside careeros-gmail-connector:
- Verifies mailbox identity before fetching any message.
- Fetches bodies ONLY for already-ingested allowlisted job-alert messages inside -Days (default 30).
- Parses transiently in RAM, never stores raw bodies, never creates contacts.
- Prints ONLY counts JSON (no subjects, bodies, links, or tokens).
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 90)]
    [int]$Days = 30,

    [string]$ConnectorContainer = "careeros-gmail-connector"
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

Write-Host "Running transient job-alert backfill (days=$Days) in $ConnectorContainer..."
$res = Invoke-Native -FilePath "docker" -Arguments @(
    "exec", $ConnectorContainer,
    "python3", "/app/connector.py",
    "--backfill-job-alerts",
    "--days", [string]$Days
) -StreamStdout

if ($res.ExitCode -ne 0) {
    throw "Job-alert backfill failed (exit $($res.ExitCode))."
}
exit 0
