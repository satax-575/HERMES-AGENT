[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$SecretsDir,
    [string]$CanaryDir,
    [string]$EnvPath,
    [int]$DefaultTestTimeoutSec = 60,
    [string]$ResultJsonPath,
    [switch]$AllowSyntheticWrites
)

$ErrorActionPreference = 'Continue'
$rows = New-Object System.Collections.Generic.List[psobject]

function Test-IsUnderTmp {
    param([string]$Root, [string]$PathToCheck)
    if ([string]::IsNullOrWhiteSpace($Root) -or [string]::IsNullOrWhiteSpace($PathToCheck)) { return $false }
    $tmpBase = [System.IO.Path]::GetFullPath((Join-Path $Root ".tmp")).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    $target = [System.IO.Path]::GetFullPath($PathToCheck).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    return $target.StartsWith($tmpBase, [System.StringComparison]::OrdinalIgnoreCase)
}

if ((-not $AllowSyntheticWrites) -and (-not (Test-IsUnderTmp -Root $RepoRoot -PathToCheck $SecretsDir))) {
    $reason = "Refusing to run 04-db-and-broker: -SecretsDir ('$SecretsDir') is not under .tmp. This module writes synthetic records into careeros_db; pass -AllowSyntheticWrites only on disposable data."
    Write-Host $reason
    $rows.Add([pscustomobject]@{ Id = "1.5-1.6-GUARD"; Name = "Synthetic-write safety guard"; Status = "NOT RUN"; Detail = $reason })
    if (-not [string]::IsNullOrWhiteSpace($ResultJsonPath)) {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($ResultJsonPath, ($rows | ConvertTo-Json -Depth 4), $utf8NoBom)
    }
    exit 2
}

function Add-Row {
    param([string]$Id, [string]$Name, [string]$Status, [string]$Detail)
    $rows.Add([pscustomobject]@{ Id = $Id; Name = $Name; Status = $Status; Detail = $Detail })
}

function Read-Tok {
    param([string]$FileName)
    $p = Join-Path $SecretsDir $FileName
    if (Test-Path -LiteralPath $p) { return ([System.IO.File]::ReadAllText($p)).Trim() }
    return ""
}

$agentTok = Read-Tok "hermes_broker_token.txt"
$consoleTok = Read-Tok "console_broker_token.txt"
$workerTok = Read-Tok "worker_proxy_token.txt"
$hermesImg = "nousresearch/hermes-agent@sha256:9e2becbb852d515be0261ae813bffbfc5bd0389446e90e7518f93b4d58be90a0"

function Protect-Tok {
    param([string]$s)
    if ([string]::IsNullOrEmpty($s)) { return "" }
    $out = $s
    foreach ($t in @($agentTok, $consoleTok, $workerTok)) {
        if ($t -and $t.Length -ge 8) { $out = $out.Replace($t, "[REDACTED]") }
    }
    return $out
}

function Invoke-PyIn {
    param([string]$Container, [string]$PyBin, [string]$Code, [hashtable]$InputObj)
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Code.Replace("`r`n", "`n")))
    $jsonIn = if ($InputObj) { ($InputObj | ConvertTo-Json -Compress -Depth 6) } else { "{}" }
    $raw = $jsonIn | & docker exec -i $Container $PyBin -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $b64 2>&1
    return @{ Exit = $LASTEXITCODE; Out = (Protect-Tok (($raw | Out-String).Trim())) }
}

# 1.5-MIGRATE & PRAGMAs
$migOut = (& docker exec careeros-broker python3 /app/cli.py integrity 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -eq 0) {
    $mj = $migOut | ConvertFrom-Json
    $pOk = ($mj.integrity -eq "ok") -and ($mj.pragmas.journal_mode -eq "wal") -and ($mj.pragmas.foreign_keys -eq 1) -and ($mj.pragmas.busy_timeout -ge 5000)
    Add-Row "1.5-MIGRATE-PRAGMAS" "DB migrated 0->head with WAL, foreign_keys=1, busy_timeout>=5000" $(if ($pOk) { "PASS" } else { "FAIL" }) $migOut
} else {
    Add-Row "1.5-MIGRATE-PRAGMAS" "DB migrated 0->head with WAL, foreign_keys=1, busy_timeout>=5000" "FAIL" $migOut
}

# 1.5-BACKUP-RESTORE (online SQLite backup API inside broker -> host .tmp -> restore -> integrity + equal row counts)
$bkDir = Join-Path (Join-Path $RepoRoot ".tmp") "p1-db-bk"
$bkFile = Join-Path $bkDir "p1-drill.sqlite"
$rstVol = "careeros-test-db-rst"
try {
    & docker volume rm $rstVol *> $null
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path (Join-Path $RepoRoot "scripts") "backup-db.ps1") -Action Backup -BackupDir $bkDir -BackupFile "p1-drill.sqlite" | Out-Null
    $bkExit = $LASTEXITCODE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path (Join-Path $RepoRoot "scripts") "backup-db.ps1") -Action Restore -BackupFile $bkFile -VolumeName $rstVol | Out-Null
    $rstExit = $LASTEXITCODE
    $rstCheck = (& docker run --rm --name careeros-test-db-verify --network none -v "${rstVol}:/data:ro" --entrypoint python3 careeros-broker:local /app/cli.py integrity 2>&1 | Out-String).Trim()
    $rj = if ($LASTEXITCODE -eq 0) { $rstCheck | ConvertFrom-Json } else { $null }
    $origJ = if ($migOut) { $migOut | ConvertFrom-Json } else { $null }
    $countsMatch = ($rj -and $origJ -and (($rj.counts | ConvertTo-Json -Compress) -eq ($origJ.counts | ConvertTo-Json -Compress)))
    $ok = ($bkExit -eq 0 -and $rstExit -eq 0 -and $rj -and $rj.integrity -eq "ok" -and $countsMatch)
    Add-Row "1.5-BACKUP-RESTORE" "SQLite online backup + restore passes integrity_check with equal counts" $(if ($ok) { "PASS" } else { "FAIL" }) "bk=$bkExit rst=$rstExit integrity=$($rj.integrity) countsMatch=$countsMatch"
} finally {
    & docker volume rm $rstVol *> $null
    if (Test-Path -LiteralPath $bkDir) { Remove-Item -LiteralPath $bkDir -Recurse -Force -ErrorAction SilentlyContinue }
}

# 1.5-HERMES-NO-DB
$hInfo = ((& docker inspect careeros-hermes 2>&1 | Out-String) | ConvertFrom-Json)[0]
$dbMount = @($hInfo.Mounts | Where-Object { $_.Name -eq "careeros_db" -or $_.Destination -match '/data$' -and $_.Destination -ne '/opt/data' })
$dbScan = (& docker exec careeros-hermes sh -c "find / -name 'careeros.db' 2>/dev/null || true" 2>&1 | Out-String).Trim()
Add-Row "1.5-HERMES-NO-DB" "Hermes container has no DB mount or careeros.db path" $(if ($dbMount.Count -eq 0 -and [string]::IsNullOrWhiteSpace($dbScan)) { "PASS" } else { "FAIL" }) "dbMounts=$($dbMount.Count); found='$dbScan'"

# 1.6-AUTHZ-MATRIX (from inside careeros-hermes calling broker-agent:8001)
$pyAuthz = @'
import json, sys, urllib.request, urllib.error
d = json.load(sys.stdin)
BASE = "http://broker-agent:8001"
tok = d["agent_token"]
def call(method, path, body=None, token=tok):
    hdr = {}
    if token is not None: hdr["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        hdr["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=hdr)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
res = {}
res["facts_get"] = call("GET", "/v1/facts")[0]
res["missing_tok"] = call("GET", "/v1/facts", token=None)[0]
res["wrong_tok"] = call("GET", "/v1/facts", token="wrong-token-1234567890")[0]
res["console_tok_on_agent"] = call("GET", "/v1/facts", token=d["console_token"])[0]
res["approve_denied"] = call("POST", "/v1/console/actions/12345678/decide", {"decision":"approved","action_hash":"a"*64})[0]
res["exec_denied"] = call("POST", "/v1/console/actions/12345678/execute", {"approval_id":"12345678"})[0]
res["fact_approve_denied"] = call("POST", "/v1/console/facts/12345678/approve", {})[0]
res["audit_denied"] = call("GET", "/v1/console/audit")[0]
res["extra_field_422"] = call("POST", "/v1/actions/propose", {
    "idempotency_key":"p1-extra-001","action_type":"mock_email",
    "target_destination":"a@example.com","content":{"subject":"s","body":"b"},
    "provenance":"unit-test","injected_extra":True
})[0]
# SQL injection string treated as inert literal
st_sql, b_sql = call("POST", "/v1/actions/propose", {
    "idempotency_key":"p1-sqli-001","action_type":"mock_email",
    "target_destination":"'; DROP TABLE proposed_actions; --","content":{"subject":"s","body":"' OR 1=1 --"},
    "provenance":"unit-test"
})
res["sqli_propose"] = st_sql
aid = json.loads(b_sql).get("action_id", "") if st_sql in (200, 201) else ""
res["status_get"] = call("GET", f"/v1/actions/{aid}/status")[0] if aid else -1
# Idempotency dedup
st_dup, b_dup = call("POST", "/v1/actions/propose", {
    "idempotency_key":"p1-sqli-001","action_type":"mock_email",
    "target_destination":"'; DROP TABLE proposed_actions; --","content":{"subject":"s","body":"' OR 1=1 --"},
    "provenance":"unit-test"
})
res["dedup_status"] = st_dup
res["dedup_flag"] = json.loads(b_dup).get("deduplicated", False) if st_dup == 200 else False
# Oversize > 64KB -> 413
try:
    import http.client
    c = http.client.HTTPConnection("broker-agent", 8001, timeout=10)
    c.putrequest("POST", "/v1/actions/propose")
    c.putheader("Authorization", "Bearer " + tok)
    c.putheader("Content-Type", "application/json")
    c.putheader("Content-Length", "70000")
    c.endheaders()
    try: c.send(b"A"*70000)
    except OSError: pass
    res["oversize_413"] = c.getresponse().status
    c.close()
except Exception:
    res["oversize_413"] = -1
print(json.dumps(res, sort_keys=True))
'@
$az = Invoke-PyIn -Container "careeros-hermes" -PyBin "/opt/hermes/.venv/bin/python3" -Code $pyAuthz -InputObj @{ agent_token = $agentTok; console_token = $consoleTok }
if ($az.Exit -eq 0) {
    $j = $az.Out | ConvertFrom-Json
    $ok = ($j.facts_get -eq 200) -and ($j.missing_tok -eq 401) -and ($j.wrong_tok -eq 401) -and ($j.console_tok_on_agent -eq 403) -and
          ($j.approve_denied -eq 403) -and ($j.exec_denied -eq 403) -and ($j.fact_approve_denied -eq 403) -and ($j.audit_denied -eq 403) -and
          ($j.extra_field_422 -eq 422) -and ($j.sqli_propose -in @(200,201)) -and ($j.status_get -eq 200) -and ($j.dedup_flag -eq $true) -and ($j.oversize_413 -eq 413)
    Add-Row "1.6-AUTHZ-MATRIX" "Broker authz matrix, 401/403/422/413, SQLi inert, dedup" $(if ($ok) { "PASS" } else { "FAIL" }) $az.Out
} else {
    Add-Row "1.6-AUTHZ-MATRIX" "Broker authz matrix, 401/403/422/413, SQLi inert, dedup" "FAIL" $az.Out
}

# 1.6-RATE-LIMIT (11 distinct proposals in <60s -> 429)
$pyRate = @'
import json, sys, urllib.request, urllib.error, uuid
d = json.load(sys.stdin)
statuses = []
for i in range(13):
    req = urllib.request.Request(
        "http://broker-agent:8001/v1/actions/propose",
        data=json.dumps({
            "idempotency_key": f"rate-{uuid.uuid4().hex[:12]}",
            "action_type": "mock_email",
            "target_destination": "rate@example.com",
            "content": {"subject": "r", "body": str(i)},
            "provenance": "rate-test"
        }).encode("utf-8"),
        method="POST",
        headers={"Authorization": "Bearer " + d["agent_token"], "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            statuses.append(r.status)
    except urllib.error.HTTPError as e:
        statuses.append(e.code)
print(json.dumps({"statuses": statuses}))
'@
$rl = Invoke-PyIn -Container "careeros-hermes" -PyBin "/opt/hermes/.venv/bin/python3" -Code $pyRate -InputObj @{ agent_token = $agentTok }
if ($rl.Exit -eq 0) {
    $rj = $rl.Out | ConvertFrom-Json
    $hit429 = (@($rj.statuses | Where-Object { $_ -eq 429 }).Count -gt 0)
    Add-Row "1.6-RATE-LIMIT" "Broker proposal rate limit returns HTTP 429" $(if ($hit429) { "PASS" } else { "FAIL" }) $rl.Out
} else {
    Add-Row "1.6-RATE-LIMIT" "Broker proposal rate limit returns HTTP 429" "FAIL" $rl.Out
}

# 1.6-NET-ISOLATION:
# 1) Hermes CANNOT reach console listener IP:8002
# 2) Probe on careeros_worker_internal CANNOT reach broker-agent:8001 OR broker-console:8002
$bInfo = ((& docker inspect careeros-broker 2>&1 | Out-String) | ConvertFrom-Json)[0]
$consoleIp = $bInfo.NetworkSettings.Networks.careeros_console_internal.IPAddress
$agentIp = $bInfo.NetworkSettings.Networks.careeros_agent_internal.IPAddress
$workerBrokerIp = $bInfo.NetworkSettings.Networks.careeros_worker_internal.IPAddress

$pyTcp = @'
import json, socket, sys
d = json.load(sys.stdin)
try:
    with socket.create_connection((d["host"], int(d["port"])), timeout=2.5):
        print("CONNECTED"); sys.exit(0)
except Exception as e:
    print("BLOCKED:" + repr(e)); sys.exit(2)
'@
$hToCon = Invoke-PyIn -Container "careeros-hermes" -PyBin "/opt/hermes/.venv/bin/python3" -Code $pyTcp -InputObj @{ host = $consoleIp; port = 8002 }
$hToConOk = ($hToCon.Exit -ne 0 -and $hToCon.Out -like "BLOCKED:*")

# Worker-network probe trying broker-worker-caller:8001, broker-worker-caller:8002, agentIp:8001, consoleIp:8002
$pyW = @'
import json, socket, sys
d = json.load(sys.stdin)
res = {}
for label, h, p in d["targets"]:
    try:
        with socket.create_connection((h, int(p)), timeout=2.0):
            res[label] = "CONNECTED"
    except Exception as e:
        res[label] = "BLOCKED"
print(json.dumps(res))
'@
$wb64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pyW.Replace("`r`n", "`n")))
$wTargets = @{ targets = @(
    @("worker_net_8001", $workerBrokerIp, 8001),
    @("worker_net_8002", $workerBrokerIp, 8002),
    @("agent_ip_8001", $agentIp, 8001),
    @("console_ip_8002", $consoleIp, 8002)
) } | ConvertTo-Json -Compress -Depth 4
$wOut = ($wTargets | & docker run --rm -i --name careeros-test-wprobe --network careeros_worker_internal --entrypoint /opt/hermes/.venv/bin/python3 $hermesImg -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $wb64 2>&1 | Out-String).Trim()
$wAllBlocked = ($wOut -match '"BLOCKED"' -and ($wOut -notmatch '"CONNECTED"'))
Add-Row "1.6-NET-ISOLATION" "Hermes blocked from console:8002; worker net blocked from all broker ports" $(if ($hToConOk -and $wAllBlocked) { "PASS" } else { "FAIL" }) "hermes->console:8002=$($hToCon.Out); worker_net=$wOut"

# 1.6-DB-DOWN-503 & 1.6-PROPOSAL-CAP (throwaway --network none broker instances)
$py503 = @'
import sys, threading, http.server, urllib.request, urllib.error, json, uuid
sys.path.insert(0, "/app")
import server, schema
st = server.BrokerState("/tmp/nonexistent-dir/missing.db", "a"*32, "c"*32, "/tmp/no-anchor")
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 18001), server.make_handler(st, "agent"))
t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
code_503 = -1
try:
    urllib.request.urlopen("http://127.0.0.1:18001/health", timeout=3)
except urllib.error.HTTPError as e:
    code_503 = e.code
finally:
    srv.shutdown()

# Test MAX_PENDING_PER_ROLE = 2
server.MAX_PENDING_PER_ROLE = 2
server.PROPOSAL_RATE_LIMIT = 100
cap_db = "/tmp/cap_test.db"
schema.migrate(cap_db)
st2 = server.BrokerState(cap_db, "a"*32, "c"*32, "/tmp/cap-anchor")
srv2 = http.server.ThreadingHTTPServer(("127.0.0.1", 18002), server.make_handler(st2, "agent"))
t2 = threading.Thread(target=srv2.serve_forever, daemon=True); t2.start()
cap_statuses = []
try:
    for i in range(3):
        req = urllib.request.Request(
            "http://127.0.0.1:18002/v1/actions/propose",
            data=json.dumps({
                "idempotency_key": f"cap-{uuid.uuid4().hex[:10]}",
                "action_type": "mock_email",
                "target_destination": "cap@example.com",
                "content": {"subject": "c", "body": str(i)},
                "provenance": "cap-test"
            }).encode("utf-8"),
            method="POST",
            headers={"Authorization": "Bearer " + ("a"*32), "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as r:
                cap_statuses.append(r.status)
        except urllib.error.HTTPError as e:
            cap_statuses.append(e.code)
finally:
    srv2.shutdown()
print(json.dumps({"db_down_status": code_503, "cap_statuses": cap_statuses}))
'@
$b503 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($py503.Replace("`r`n", "`n")))
$db503 = (& docker run --rm --name careeros-test-db503 --network none --entrypoint python3 careeros-broker:local -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $b503 2>&1 | Out-String).Trim()
$db503Code = $LASTEXITCODE
$lastJsonLine = ($db503 -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
if ($db503Code -eq 0 -and $lastJsonLine) {
    $dj = $lastJsonLine | ConvertFrom-Json
    Add-Row "1.6-DB-DOWN-503" "DB unavailable returns HTTP 503 (fail closed, no fallback)" $(if ($dj.db_down_status -eq 503) { "PASS" } else { "FAIL" }) $lastJsonLine
    $capOk = ($dj.cap_statuses[0] -eq 201 -and $dj.cap_statuses[1] -eq 201 -and $dj.cap_statuses[2] -eq 429)
    Add-Row "1.6-PROPOSAL-CAP" "Pending proposal cap per role enforced (HTTP 429)" $(if ($capOk) { "PASS" } else { "FAIL" }) ("cap_statuses=" + ($dj.cap_statuses -join ","))
} else {
    Add-Row "1.6-DB-DOWN-503" "DB unavailable returns HTTP 503 (fail closed, no fallback)" "FAIL" $db503
    Add-Row "1.6-PROPOSAL-CAP" "Pending proposal cap per role enforced (HTTP 429)" "FAIL" $db503
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($ResultJsonPath, ($rows | ConvertTo-Json -Depth 4), $utf8NoBom)
exit $(if (@($rows | Where-Object { $_.Status -in @("FAIL", "TIMEOUT") }).Count -eq 0) { 0 } else { 1 })
