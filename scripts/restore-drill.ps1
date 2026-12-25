<#
.SYNOPSIS
Restores the latest CareerOS SQLite backup into a throwaway volume and verifies integrity + audit chain.

.DESCRIPTION
NEVER touches careeros_db or careeros_audit_anchor for writing.
1. Locates the newest careeros-db-*.sqlite file in -BackupDir (or uses -BackupFile).
2. Restores it into a disposable volume (careeros_test_drill_<id>) via --network none.
3. Checks PRAGMA integrity_check, PRAGMA foreign_key_check, schema_migrations head,
   and audit hash chain + daily anchors (mounting -AnchorVolume read-only if present).
4. Prints table names, row counts, and PASS/FAIL only (never row content).
5. Always removes the throwaway volume in finally.
Compatible with Windows PowerShell 5.1. ASCII only.
#>
[CmdletBinding()]
param(
    [string]$BackupDir = "",
    [string]$BackupFile = "",
    [string]$BrokerImage = "careeros-broker:local",
    [string]$AnchorVolume = "careeros_audit_anchor",
    [int]$ExpectedHead = 14
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

if ([string]::IsNullOrWhiteSpace($BackupDir)) {
    $BackupDir = Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "backups"
}

$targetFile = ""
if (-not [string]::IsNullOrWhiteSpace($BackupFile)) {
    if (-not (Test-Path -LiteralPath $BackupFile)) {
        throw "Specified -BackupFile not found: $BackupFile"
    }
    $targetFile = [System.IO.Path]::GetFullPath($BackupFile)
} else {
    if (-not (Test-Path -LiteralPath $BackupDir)) {
        throw "Backup directory not found: $BackupDir"
    }
    $latest = Get-ChildItem -LiteralPath $BackupDir -Filter "careeros-db-*.sqlite" -File | Sort-Object -Property LastWriteTime -Descending | Select-Object -First 1
    if (-not $latest) {
        throw "No careeros-db-*.sqlite backups found in '$BackupDir'."
    }
    $targetFile = $latest.FullName
}

$runId = [guid]::NewGuid().ToString("N").Substring(0, 8)
$drillVol = "careeros_test_drill_$runId"
$fileDir = Split-Path -Parent $targetFile
$fileName = Split-Path -Leaf $targetFile
$ok = $false

Write-Host "Restore drill source: $fileName (throwaway volume: $drillVol)"

try {
    Write-Host "[1/3] Creating throwaway volume and restoring backup..."
    $cvRes = Invoke-Native -FilePath "docker" -Arguments @("volume", "create", $drillVol)
    if ($cvRes.ExitCode -ne 0) {
        throw "Failed creating volume '$drillVol': $($cvRes.Output)"
    }
    $rstRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--name", "careeros-test-drill-rst-$runId", "--network", "none", "-v", "${drillVol}:/data", "-v", "${fileDir}:/backup:ro", "--entrypoint", "python3", $BrokerImage, "/app/cli.py", "restore", "--src", "/backup/$fileName", "--dst", "/data/careeros.db")
    if ($rstRes.ExitCode -ne 0) {
        throw "Restore into throwaway volume failed: $($rstRes.Output)"
    }

    Write-Host "[2/3] Checking integrity, foreign keys, schema version, and audit chain..."
    $drillPy = @'
import json, sqlite3, sys
sys.path.insert(0, "/app")
import schema
import audit

db = "/data/careeros.db"
conn = sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True)
conn.row_factory = sqlite3.Row
integ = conn.execute("PRAGMA integrity_check;").fetchone()[0]
fk_issues = len(conn.execute("PRAGMA foreign_key_check;").fetchall())
ver = int(conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()[0])
tables = sorted(r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '%_fts_%'").fetchall())
counts = {}
for t in tables:
    try:
        counts[t] = int(conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0])
    except Exception:
        counts[t] = -1
aud = audit.verify_chain_and_anchors(conn, "/audit-anchor")
conn.close()

print(json.dumps({
    "version": ver,
    "integrity": integ,
    "fk_issues": fk_issues,
    "audit_valid": bool(aud.get("valid")),
    "audit_count": int(aud.get("count", 0)),
    "anchors_checked": int(aud.get("anchors_checked", 0)),
    "table_count": len(tables),
    "counts": counts,
}))
'@
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($drillPy.Replace("`r`n", "`n")))
    $cArgs = @("run", "--rm", "--name", "careeros-test-drill-chk-$runId", "--network", "none", "-v", "${drillVol}:/data:ro")
    $avRes = Invoke-Native -FilePath "docker" -Arguments @("volume", "inspect", $AnchorVolume)
    if ($avRes.ExitCode -eq 0) {
        $cArgs += @("-v", "${AnchorVolume}:/audit-anchor:ro")
    }
    $cArgs += @("--entrypoint", "python3", $BrokerImage, "-c", "import base64; exec(base64.b64decode('$b64').decode())")
    $chkRes = Invoke-Native -FilePath "docker" -Arguments $cArgs
    if ($chkRes.ExitCode -ne 0) {
        throw "Drill verification failed: $($chkRes.Output)"
    }

    $jsonLine = ($chkRes.Stdout -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
    $rj = $jsonLine | ConvertFrom-Json

    Write-Host ("  Schema version: v{0} (expected v{1})" -f $rj.version, $ExpectedHead)
    Write-Host ("  Integrity:      {0}" -f $rj.integrity)
    Write-Host ("  FK issues:      {0}" -f $rj.fk_issues)
    Write-Host ("  Audit valid:    {0} (events={1}, anchors={2})" -f $rj.audit_valid, $rj.audit_count, $rj.anchors_checked)
    Write-Host ("  Tables ({0}):" -f $rj.table_count)
    foreach ($p in $rj.counts.PSObject.Properties) {
        Write-Host ("    {0,-32} {1,8}" -f $p.Name, $p.Value)
    }

    $ok = ($rj.integrity -eq "ok" -and $rj.fk_issues -eq 0 -and $rj.audit_valid -and $rj.version -eq $ExpectedHead)
    if ($ok) {
        Write-Host "RESTORE DRILL: PASS (source backup and careeros_db untouched)."
    } else {
        Write-Host "RESTORE DRILL: FAIL."
    }
} finally {
    Write-Host "[3/3] Removing throwaway volume '$drillVol'..."
    $null = Invoke-Native -FilePath "docker" -Arguments @("volume", "rm", "-f", $drillVol)
}

if ($ok) { exit 0 } else { exit 1 }
