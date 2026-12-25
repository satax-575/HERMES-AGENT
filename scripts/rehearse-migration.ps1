<#
.SYNOPSIS
Rehearses upgrading the CareerOS SQLite DB to migration head (v14) against a disposable COPY.

.DESCRIPTION
1. Backs up -SourceVolume (default careeros_db) via scripts/backup-db.ps1 (if broker container running)
   or an offline read-only container copy (when broker container is stopped).
2. Restores the backup into a throwaway volume (careeros_test_rehearse_<id>).
3. Runs migrations to head (v14) with the broker image against the COPY ONLY.
4. Runs PRAGMA integrity_check, PRAGMA foreign_key_check, and audit-chain verification.
5. Compares per-table row counts for every table that existed BEFORE migration.
6. Prints ONLY table names, counts, and PASS/FAIL (never row content).
7. Deletes the throwaway volume and temp backup file. NEVER modifies -SourceVolume.
Compatible with Windows PowerShell 5.1. ASCII only.
#>
[CmdletBinding()]
param(
    [string]$SourceVolume = "careeros_db",
    [string]$BrokerContainer = "careeros-broker",
    [string]$BrokerImage = "careeros-broker:local",
    [int]$ExpectedHead = 14,
    [string]$AnchorVolume = "careeros_audit_anchor"
)

$ErrorActionPreference = 'Stop'
. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$repoRoot = Split-Path -Parent $PSScriptRoot
$runId = [guid]::NewGuid().ToString("N").Substring(0, 8)
$tmpDir = Join-Path (Join-Path $repoRoot ".tmp") "rehearse-$runId"
$copyVol = "careeros_test_rehearse_$runId"
$bkpFile = Join-Path $tmpDir "source-copy.sqlite"
$ok = $false

New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

try {
    # 1. Confirm source volume exists (read-only check)
    $svRes = Invoke-Native -FilePath "docker" -Arguments @("volume", "inspect", $SourceVolume)
    if ($svRes.ExitCode -ne 0) {
        throw "Source volume '$SourceVolume' not found."
    }

    # 2. Take a read-only backup of SourceVolume (never modifies SourceVolume)
    $bcRes = Invoke-Native -FilePath "docker" -Arguments @("inspect", "-f", "{{.State.Running}}", $BrokerContainer)
    if ($bcRes.ExitCode -eq 0 -and $bcRes.Stdout -eq "true" -and $SourceVolume -eq "careeros_db") {
        Write-Host "[1/5] Backing up '$SourceVolume' online via backup-db.ps1..."
        & (Join-Path $PSScriptRoot "backup-db.ps1") -Action Backup -BackupDir $tmpDir -BackupFile "source-copy.sqlite" -BrokerContainer $BrokerContainer -BrokerImage $BrokerImage
    } else {
        Write-Host "[1/5] Broker not running (or non-default source); taking read-only offline copy of '$SourceVolume'..."
        $cpPy = "import os,shutil,sqlite3; src='/src/careeros.db'; assert os.path.isfile(src), 'careeros.db missing'; s=sqlite3.connect(f'file:{src}?mode=ro&immutable=1',uri=True); d=sqlite3.connect('/out/source-copy.sqlite'); s.backup(d); d.close(); s.close(); print('OFFLINE_COPY=OK')"
        $cpRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--name", "careeros-test-reh-cp-$runId", "--network", "none", "-v", "${SourceVolume}:/src:ro", "-v", "${tmpDir}:/out", "--entrypoint", "python3", $BrokerImage, "-c", $cpPy)
        if ($cpRes.ExitCode -ne 0) { throw "Offline read-only backup failed: $($cpRes.Output)" }
    }

    # 3. Restore backup into throwaway volume
    Write-Host "[2/5] Restoring copy into throwaway volume '$copyVol'..."
    $cvRes = Invoke-Native -FilePath "docker" -Arguments @("volume", "create", $copyVol)
    if ($cvRes.ExitCode -ne 0) { throw "Failed creating throwaway volume '$copyVol': $($cvRes.Output)" }
    $rstRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--name", "careeros-test-reh-rst-$runId", "--network", "none", "-v", "${copyVol}:/data", "-v", "${tmpDir}:/backup:ro", "--entrypoint", "python3", $BrokerImage, "/app/cli.py", "restore", "--src", "/backup/source-copy.sqlite", "--dst", "/data/careeros.db")
    if ($rstRes.ExitCode -ne 0) { throw "Restore into copy failed: $($rstRes.Output)" }

    # 4. Run pre-counts, migrate to head, post-counts, integrity, FK check, audit verify (NO row content printed!)
    Write-Host "[3/5] Running migration rehearsal to head v$ExpectedHead on COPY ONLY..."
    $rehPy = @'
import json, sqlite3, sys
sys.path.insert(0, "/app")
import schema
import audit

db = "/data/careeros.db"
c_pre = schema.connect_db(db)
pre_ver = c_pre.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] or 0
pre_tables = sorted(r[0] for r in c_pre.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '%_fts_%'").fetchall())
pre_counts = {}
for t in pre_tables:
    try:
        pre_counts[t] = int(c_pre.execute(f"SELECT COUNT(*) FROM \"{t}\"").fetchone()[0])
    except Exception:
        pre_counts[t] = -1
c_pre.close()

mig_res = schema.migrate(db)
post_ver = mig_res["current_version"]

c_post = schema.connect_db(db)
integ = c_post.execute("PRAGMA integrity_check;").fetchone()[0]
fk_issues = len(c_post.execute("PRAGMA foreign_key_check;").fetchall())
post_counts = {}
for t in pre_tables:
    try:
        post_counts[t] = int(c_post.execute(f"SELECT COUNT(*) FROM \"{t}\"").fetchone()[0])
    except Exception:
        post_counts[t] = -1
aud = audit.verify_chain_and_anchors(c_post, "/audit-anchor")
c_post.close()

mismatches = {}
for t in pre_tables:
    if t == "schema_migrations":
        continue
    if pre_counts[t] != post_counts[t]:
        mismatches[t] = {"pre": pre_counts[t], "post": post_counts[t]}

print(json.dumps({
    "pre_version": int(pre_ver),
    "post_version": int(post_ver),
    "applied": mig_res["applied"],
    "integrity": integ,
    "fk_issues": fk_issues,
    "audit_valid": bool(aud.get("valid")),
    "audit_count": int(aud.get("count", 0)),
    "pre_tables": pre_tables,
    "pre_counts": pre_counts,
    "post_counts": post_counts,
    "mismatches": mismatches,
}))
'@
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($rehPy.Replace("`r`n", "`n")))
    $mArgs = @("run", "--rm", "--name", "careeros-test-reh-mig-$runId", "--network", "none", "-v", "${copyVol}:/data")
    $avRes = Invoke-Native -FilePath "docker" -Arguments @("volume", "inspect", $AnchorVolume)
    if ($avRes.ExitCode -eq 0) {
        $mArgs += @("-v", "${AnchorVolume}:/audit-anchor:ro")
    }
    $mArgs += @("--entrypoint", "python3", $BrokerImage, "-c", "import base64; exec(base64.b64decode('$b64').decode())")
    $rehRes = Invoke-Native -FilePath "docker" -Arguments $mArgs
    if ($rehRes.ExitCode -ne 0) { throw "Rehearsal migration failed: $($rehRes.Output)" }

    $jsonLine = ($rehRes.Stdout -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
    $rj = $jsonLine | ConvertFrom-Json

    Write-Host "[4/5] Results (table names and counts only; zero row content):"
    Write-Host ("  Pre-version:  v{0}" -f $rj.pre_version)
    Write-Host ("  Post-version: v{0} (expected v{1})" -f $rj.post_version, $ExpectedHead)
    Write-Host ("  Applied:      [{0}]" -f (@($rj.applied) -join ", "))
    Write-Host ("  Integrity:    {0}" -f $rj.integrity)
    Write-Host ("  FK issues:    {0}" -f $rj.fk_issues)
    Write-Host ("  Audit valid:  {0} (events={1})" -f $rj.audit_valid, $rj.audit_count)
    Write-Host ""
    Write-Host ("  {0,-32} {1,8} {2,8} {3}" -f "Table", "Pre", "Post", "Status")
    Write-Host ("  {0,-32} {1,8} {2,8} {3}" -f "-----", "---", "----", "------")
    foreach ($t in @($rj.pre_tables)) {
        $preC = $rj.pre_counts.$t
        $postC = $rj.post_counts.$t
        $st = if ($t -eq "schema_migrations") {
            if ($postC -ge $preC) { "PASS" } else { "FAIL" }
        } else {
            if ($preC -eq $postC) { "PASS" } else { "FAIL" }
        }
        Write-Host ("  {0,-32} {1,8} {2,8} {3}" -f $t, $preC, $postC, $st)
    }

    $mmCount = @($rj.mismatches.PSObject.Properties).Count
    $ok = ($rj.post_version -eq $ExpectedHead -and $rj.integrity -eq "ok" -and $rj.fk_issues -eq 0 -and $rj.audit_valid -and $mmCount -eq 0)
    Write-Host ""
    if ($ok) {
        Write-Host "REHEARSAL: PASS (source volume '$SourceVolume' untouched)."
    } else {
        Write-Host "REHEARSAL: FAIL (mismatches=$mmCount)."
    }
} finally {
    Write-Host "[5/5] Cleaning up throwaway volume '$copyVol' and temp directory..."
    $null = Invoke-Native -FilePath "docker" -Arguments @("volume", "rm", "-f", $copyVol)
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($ok) { exit 0 } else { exit 1 }
