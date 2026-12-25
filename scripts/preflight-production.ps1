<#
.SYNOPSIS
Read-only production preflight check for CareerOS (PASS / FAIL / UNVERIFIED).

.DESCRIPTION
Checks:
1. Docker daemon running
2. GPU users (process names only; never kills anything)
3. Required secret files by NAME and byte size only + single-user ACL
4. memory_tombstone_key.txt existence
5. Git status summary and no secret-like staged files
6. Latest backup age
7. Production DB migration version (head number only, read-only query)
8. Hermes /opt/data integrity tripwire (read-only)
9. Disk encryption status (BitLocker/manage-bde; UNVERIFIED without admin rights)
10. Warning if DB holds throwaway/email data (counts only, zero row content)
NEVER prints secret values or DB row contents. Compatible with Windows PowerShell 5.1. ASCII only.
#>
[CmdletBinding()]
param(
    [string]$SecretsDir = "",
    [string]$BackupRoot = "",
    [string]$DbVolume = "careeros_db",
    [string]$HermesVolume = "careeros_hermes_data",
    [string]$BrokerImage = "careeros-broker:local",
    [int]$ExpectedHead = 14,
    [int]$MaxBackupAgeHours = 48
)

$ErrorActionPreference = 'Continue'
. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$repoRoot = Split-Path -Parent $PSScriptRoot
$resolvedSecrets = if (-not [string]::IsNullOrWhiteSpace($SecretsDir)) {
    [System.IO.Path]::GetFullPath($SecretsDir)
} else {
    Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "secrets"
}
$resolvedBackups = if (-not [string]::IsNullOrWhiteSpace($BackupRoot)) {
    [System.IO.Path]::GetFullPath($BackupRoot)
} else {
    Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "backups"
}

$results = New-Object System.Collections.Generic.List[psobject]
function Add-Check {
    param([string]$Check, [string]$Status, [string]$Detail)
    $results.Add([pscustomobject]@{ Check = $Check; Status = $Status; Detail = $Detail })
}

# 1. Docker daemon running
$dRes = Invoke-Native -FilePath "docker" -Arguments @("info", "--format", "{{.ServerVersion}}")
if ($dRes.ExitCode -eq 0 -and (-not [string]::IsNullOrWhiteSpace($dRes.Stdout))) {
    Add-Check "Docker daemon" "PASS" "Running (server $($dRes.Stdout))"
} else {
    Add-Check "Docker daemon" "FAIL" "Docker is not reachable."
}

# 2. GPU users (process names only)
$nvRes = Invoke-Native -FilePath "nvidia-smi" -Arguments @("--query-compute-apps=process_name", "--format=csv,noheader")
if ($nvRes.ExitCode -eq 0) {
    $procs = @($nvRes.Stdout -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" } | ForEach-Object { [System.IO.Path]::GetFileName($_) })
    if ($procs.Count -eq 0) {
        Add-Check "GPU users" "PASS" "No compute processes holding GPU."
    } else {
        Add-Check "GPU users" "PASS" ("Active GPU processes: " + ($procs -join ", "))
    }
} else {
    Add-Check "GPU users" "UNVERIFIED" "nvidia-smi unavailable."
}

# 3. Required secret files (NAME and byte size only) + single-user ACL
$reqSecrets = @(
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
    "instagram_adapter_broker_token.txt",
    "instagram_executor_hmac_key.txt",
    "google_oauth_client.json",
    "gmail_readonly_token.json",
    "gmail_send_token.json",
    "hermes.env"
)
if (-not (Test-Path -LiteralPath $resolvedSecrets)) {
    Add-Check "Secrets inventory" "FAIL" "Directory not found: $resolvedSecrets"
    Add-Check "Tombstone key" "FAIL" "Directory missing."
    Add-Check "Secrets ACL" "FAIL" "Directory missing."
} else {
    $missing = @()
    $present = @()
    foreach ($sf in $reqSecrets) {
        $fp = Join-Path $resolvedSecrets $sf
        if (Test-Path -LiteralPath $fp) {
            $len = (Get-Item -LiteralPath $fp).Length
            if ($len -gt 0) { $present += "${sf}(${len}B)" } else { $missing += "${sf}(0B)" }
        } else {
            $missing += $sf
        }
    }
    if ($missing.Count -eq 0) {
        Add-Check "Secrets inventory" "PASS" ("All {0} present: {1}" -f $reqSecrets.Count, ($present -join ", "))
    } else {
        Add-Check "Secrets inventory" "FAIL" ("Missing/empty: {0}" -f ($missing -join ", "))
    }

    $tkPath = Join-Path $resolvedSecrets "memory_tombstone_key.txt"
    if ((Test-Path -LiteralPath $tkPath) -and ((Get-Item -LiteralPath $tkPath).Length -ge 32)) {
        Add-Check "Tombstone key" "PASS" ("Present ({0}B)" -f (Get-Item -LiteralPath $tkPath).Length)
    } else {
        Add-Check "Tombstone key" "FAIL" "memory_tombstone_key.txt missing or too short."
    }

    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $aclRes = Invoke-Native -FilePath "icacls" -Arguments @($resolvedSecrets)
    if ($aclRes.ExitCode -ne 0) {
        Add-Check "Secrets ACL" "UNVERIFIED" "icacls failed."
    } else {
        $badAcl = @()
        foreach ($ln in ($aclRes.Stdout -split "`r?`n")) {
            $t = $ln.Trim()
            if ($t -match '^([^:]+):\(' -and $t -notmatch '^Successfully processed') {
                $prin = $Matches[1].Trim()
                if ($prin -like ($resolvedSecrets + "*")) { $prin = $prin.Substring($resolvedSecrets.Length).Trim() }
                if ($prin -and $prin -ne $me -and $prin -ne "NT AUTHORITY\SYSTEM") {
                    $badAcl += $prin
                }
            }
        }
        if ($badAcl.Count -eq 0) {
            Add-Check "Secrets ACL" "PASS" "Restricted to $me"
        } else {
            Add-Check "Secrets ACL" "FAIL" ("Extra principals: " + ($badAcl -join ", "))
        }
    }
}

# 4. Git status summary & staged secret check
$gSt = Invoke-Native -FilePath "git" -Arguments @("status", "--short")
$gDiff = Invoke-Native -FilePath "git" -Arguments @("diff", "--cached", "--name-only")
if ($gSt.ExitCode -eq 0) {
    $cnt = @($gSt.Stdout -split "`r?`n" | Where-Object { $_.Trim() -ne "" }).Count
    $stagedBad = @($gDiff.Stdout -split "`r?`n" | Where-Object { $_ -match '(^|/)(\.env|.*token.*|.*secret.*|.*hmac.*|.*\.key|.*\.hash)$' -and $_ -notmatch '\.example$' -and $_ -notmatch '\.ps1$' })
    if ($stagedBad.Count -eq 0) {
        Add-Check "Git status" "PASS" "$cnt changed path(s); 0 secret-like staged files."
    } else {
        Add-Check "Git status" "FAIL" ("Secret-like staged file(s): " + ($stagedBad -join ", "))
    }
} else {
    Add-Check "Git status" "UNVERIFIED" "git status failed."
}

# 5. Latest database backup age (strictly .sqlite/.db files, never manifests or .json)
if (Test-Path -LiteralPath $resolvedBackups) {
    $bFiles = @(
        Get-ChildItem -LiteralPath $resolvedBackups -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in @(".sqlite", ".db") -and $_.Name -notmatch 'manifest' } |
        Sort-Object LastWriteTime -Descending
    )
    if ($bFiles.Count -gt 0) {
        $ageHrs = [math]::Round(((Get-Date) - $bFiles[0].LastWriteTime).TotalHours, 1)
        $st = if ($ageHrs -le $MaxBackupAgeHours) { "PASS" } else { "FAIL" }
        Add-Check "Latest backup age" $st ("{0}h old ({1})" -f $ageHrs, $bFiles[0].Name)
    } else {
        Add-Check "Latest backup age" "FAIL" "No database backup files (*.sqlite/*.db) found in $resolvedBackups"
    }
} else {
    Add-Check "Latest backup age" "UNVERIFIED" "Backup root not found: $resolvedBackups"
}

# 6. Production DB migration version + throwaway/email data counts (read-only)
$dvRes = Invoke-Native -FilePath "docker" -Arguments @("volume", "inspect", $DbVolume)
if ($dvRes.ExitCode -ne 0) {
    Add-Check "DB migration head" "UNVERIFIED" "Volume '$DbVolume' not found."
    Add-Check "DB data counts" "UNVERIFIED" "Volume '$DbVolume' not found."
} else {
    $dbPy = @'
import json, os, sqlite3
p = "/data/careeros.db"
assert os.path.isfile(p), "missing"
c = sqlite3.connect(f"file:{p}?mode=ro&immutable=1", uri=True)
ver = c.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
tabs = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
cnt = lambda t: int(c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) if t in tabs else 0
print(json.dumps({"ver": ver, "emails": cnt("email_messages"), "facts": cnt("profile_facts"), "contacts": cnt("contacts"), "jobs": cnt("jobs")}))
'@
    $dbB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($dbPy.Replace("`r`n", "`n")))
    $dbRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--name", ("careeros-test-pf-db-" + [guid]::NewGuid().ToString("N").Substring(0,6)), "--network", "none", "-v", "${DbVolume}:/data:ro", "--entrypoint", "python3", $BrokerImage, "-c", "import base64; exec(base64.b64decode('$dbB64').decode())")
    if ($dbRes.ExitCode -eq 0) {
        $dj = ($dbRes.Stdout -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1) | ConvertFrom-Json
        $hSt = if ($dj.ver -eq $ExpectedHead) { "PASS" } else { "FAIL" }
        Add-Check "DB migration head" $hSt ("v{0} (expected v{1})" -f $dj.ver, $ExpectedHead)
        $warn = if ($dj.emails -gt 0) { "WARN: contains email rows (verify not throwaway)" } else { "Empty email store" }
        Add-Check "DB data counts" "PASS" ("emails={0} facts={1} contacts={2} jobs={3} ({4})" -f $dj.emails, $dj.facts, $dj.contacts, $dj.jobs, $warn)
    } else {
        Add-Check "DB migration head" "FAIL" "Read-only query failed."
        Add-Check "DB data counts" "UNVERIFIED" "Read-only query failed."
    }
}

# 7. Hermes /opt/data integrity tripwire (read-only)
$hvRes = Invoke-Native -FilePath "docker" -Arguments @("volume", "inspect", $HermesVolume)
if ($hvRes.ExitCode -ne 0) {
    Add-Check "Hermes tripwire" "UNVERIFIED" "Volume '$HermesVolume' not found."
} else {
    $twScript = Join-Path $PSScriptRoot "check-hermes-data-integrity.ps1"
    $twOut = (& $twScript -HermesVolume $HermesVolume 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -eq 0) {
        Add-Check "Hermes tripwire" "PASS" "ok=true (zero drift, ownership, or unexpected files)"
    } else {
        Add-Check "Hermes tripwire" "FAIL" "Tripwire reported violations (run check-hermes-data-integrity.ps1 for details)."
    }
}

# 8. Disk encryption status (UNVERIFIED without admin rights; Protection Off is WARN, never PASS)
$blRes = Invoke-Native -FilePath "manage-bde" -Arguments @("-status", "C:")
if ($blRes.ExitCode -eq 0 -and $blRes.Stdout -match 'Protection Status:\s*(.+)') {
    $protStatus = $Matches[1].Trim()
    if ($protStatus -match '(?i)Protection\s+On') {
        Add-Check "Disk encryption" "PASS" ("C: " + $protStatus)
    } else {
        Add-Check "Disk encryption" "WARN" ("C: " + $protStatus + " (disk encryption is OFF)")
    }
} else {
    Add-Check "Disk encryption" "UNVERIFIED" "manage-bde requires Administrator rights (run elevated to verify BitLocker)."
}

$results | Format-Table -AutoSize
$passCount = @($results | Where-Object { $_.Status -eq "PASS" }).Count
$warnCount = @($results | Where-Object { $_.Status -eq "WARN" }).Count
$failCount = @($results | Where-Object { $_.Status -eq "FAIL" }).Count
$unvCount = @($results | Where-Object { $_.Status -eq "UNVERIFIED" }).Count
Write-Host ("PREFLIGHT SUMMARY: PASS={0} WARN={1} FAIL={2} UNVERIFIED={3}" -f $passCount, $warnCount, $failCount, $unvCount)
if ($failCount -gt 0) { exit 1 } else { exit 0 }
