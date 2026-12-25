[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$SecretsDir,
    [string]$CanaryDir,
    [string]$EnvPath,
    [int]$DefaultTestTimeoutSec = 120,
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
    $reason = "Refusing to run 07-gmail-phaseA: -SecretsDir ('$SecretsDir') is not under .tmp. Pass -AllowSyntheticWrites only on disposable mock data."
    Write-Host $reason
    $rows.Add([pscustomobject]@{ Id = "2A-GUARD"; Name = "Mock-only safety guard"; Status = "NOT RUN"; Detail = $reason })
    if (-not [string]::IsNullOrWhiteSpace($ResultJsonPath)) {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($ResultJsonPath, ($rows | ConvertTo-Json -Depth 4), $utf8NoBom)
    }
    exit 2
}

function Add-Row([string]$Id, [string]$Name, [string]$Status, [string]$Detail) {
    $rows.Add([pscustomobject]@{ Id = $Id; Name = $Name; Status = $Status; Detail = $Detail })
}

function Last-Json([string]$Text) {
    return ($Text -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
}

function Invoke-PyIn {
    param([string]$Container, [string]$PyBin, [string]$Code, [hashtable]$InputObj = @{})
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Code.Replace("`r`n", "`n")))
    $inJson = ($InputObj | ConvertTo-Json -Compress -Depth 6)
    $raw = $inJson | & docker exec -i $Container $PyBin -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $b64 2>&1
    return @{ Exit = $LASTEXITCODE; Out = (($raw | Out-String).Trim()) }
}

# 2.1-PROD-PINNED: production compose pinned strictly to Google hosts (no mock override)
$gmailProd = Get-Content -LiteralPath (Join-Path $RepoRoot "deploy\gmail\compose.gmail.yaml") -Raw
$pinOk = ($gmailProd -match 'https://gmail\.googleapis\.com/gmail/v1') -and
         ($gmailProd -match 'https://oauth2\.googleapis\.com/token') -and
         ($gmailProd -notmatch 'mock-gmail|www\.googleapis\.com|CAREEROS_GMAIL_API_BASE:\s*http://|CAREEROS_OAUTH_TOKEN_URL:\s*http://')
Add-Row "2.1-PROD-PINNED" "Production Gmail compose pinned to Google HTTPS hosts only" $(if ($pinOk) { "PASS" } else { "FAIL" }) "no_mock_override=$pinOk"

# 2.2-SCHEMA-V3-NO-RAW: schema v3 migrated, zero raw_body/raw_html/raw_mime columns anywhere
$schProbe = Invoke-PyIn -Container "careeros-broker" -PyBin "python3" -Code @'
import json, sqlite3
c = sqlite3.connect("/data/careeros.db")
ver = c.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
tables = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
bad_cols = []
for t in tables:
    for col in c.execute(f"PRAGMA table_info({t})").fetchall():
        cn = col[1].lower()
        if any(b in cn for b in ("raw_body", "raw_html", "raw_mime", "body_html")):
            bad_cols.append(f"{t}.{col[1]}")
has_fts = "email_fts" in tables
print(json.dumps({"version": ver, "bad_cols": bad_cols, "has_fts": has_fts, "tables": sorted(tables)}))
'@
$sl = Last-Json $schProbe.Out
$sj = if ($sl) { $sl | ConvertFrom-Json } else { $null }
Add-Row "2.2-SCHEMA-V3-NO-RAW" "Schema v3 migrated with FTS5 and zero raw body/HTML columns" $(if ($sj -and $sj.version -ge 3 -and $sj.has_fts -and @($sj.bad_cols).Count -eq 0) { "PASS" } else { "FAIL" }) $sl

# 2.1-SQUID-ALLOWLIST: Squid allows ONLY oauth2.googleapis.com:443 & gmail.googleapis.com:443 (real unauth TLS handshake, no tokens)
$sqProbe = Invoke-PyIn -Container "careeros-gmail-connector" -PyBin "/usr/local/bin/python3" -Code @'
import json, socket, ssl
def conn_line(host, port, do_tls=False):
    s = socket.create_connection(("egress-proxy", 3128), timeout=10)
    s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    resp = s.recv(512).decode("latin1", errors="replace").split("\r\n", 1)[0]
    tls_ok = False
    if do_tls and " 200 " in resp:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(s, server_hostname=host) as ts:
            tls_ok = bool(ts.version())
    else:
        s.close()
    return {"status": resp, "tls_ok": tls_ok}
out = {
    "oauth2_443": conn_line("oauth2.googleapis.com", 443, do_tls=True),
    "gmail_443": conn_line("gmail.googleapis.com", 443, do_tls=True),
    "oauth2_80": conn_line("oauth2.googleapis.com", 80),
    "www_google_443": conn_line("www.googleapis.com", 443),
    "drive_google_443": conn_line("drive.google.com", 443),
    "example_443": conn_line("example.com", 443),
    "ip_literal_443": conn_line("1.1.1.1", 443),
}
print(json.dumps(out))
'@
$sql = Last-Json $sqProbe.Out
$sqj = if ($sql) { $sql | ConvertFrom-Json } else { $null }
$sqOk = ($sqj -and $sqj.oauth2_443.status -match ' 200 ' -and $sqj.oauth2_443.tls_ok -and
         $sqj.gmail_443.status -match ' 200 ' -and $sqj.gmail_443.tls_ok -and
         $sqj.oauth2_80.status -match ' 403 ' -and $sqj.www_google_443.status -match ' 403 ' -and
         $sqj.drive_google_443.status -match ' 403 ' -and $sqj.example_443.status -match ' 403 ' -and
         $sqj.ip_literal_443.status -match ' 403 ')
Add-Row "2.1-SQUID-ALLOWLIST" "Squid allows TLS handshake to oauth2/gmail:443 only; blocks IP/ports/other domains" $(if ($sqOk) { "PASS" } else { "FAIL" }) $sql

# 2.1-TOKEN-SCOPE-MOCK: read token refused on send (403); send token refused on read (403)
$tokProbe = Invoke-PyIn -Container "careeros-gmail-connector" -PyBin "/usr/local/bin/python3" -Code @'
import base64, json, requests
ro_tok = json.load(open("/run/secrets/gmail_readonly_token.json"))["refresh_token"]
r1 = requests.post("http://mock-gmail:8099/token", data={"refresh_token": ro_tok}, timeout=5)
ro_acc = r1.json().get("access_token", "")
ro_list = requests.get("http://mock-gmail:8099/gmail/v1/users/me/messages", headers={"Authorization": "Bearer " + ro_acc}, timeout=5).status_code
raw = base64.urlsafe_b64encode(b"To: a@b.c\r\nSubject: s\r\n\r\nb").decode()
ro_send = requests.post("http://mock-gmail:8099/gmail/v1/users/me/messages/send", headers={"Authorization": "Bearer " + ro_acc}, json={"raw": raw}, timeout=5).status_code
print(json.dumps({"ro_list": ro_list, "ro_send": ro_send}))
'@
$snProbe = Invoke-PyIn -Container "careeros-gmail-executor" -PyBin "/usr/local/bin/python3" -Code @'
import json, requests
sn_tok = json.load(open("/run/secrets/gmail_send_token.json"))["refresh_token"]
r1 = requests.post("http://mock-gmail:8099/token", data={"refresh_token": sn_tok}, timeout=5)
sn_acc = r1.json().get("access_token", "")
sn_list = requests.get("http://mock-gmail:8099/gmail/v1/users/me/messages", headers={"Authorization": "Bearer " + sn_acc}, timeout=5).status_code
print(json.dumps({"sn_list": sn_list}))
'@
$rl = Last-Json $tokProbe.Out; $sl2 = Last-Json $snProbe.Out
$rj = if ($rl) { $rl | ConvertFrom-Json } else { $null }
$sj2 = if ($sl2) { $sl2 | ConvertFrom-Json } else { $null }
Add-Row "2.1-TOKEN-SCOPE-MOCK" "Read token refused on send (403); send token refused on read (403)" $(if ($rj -and $rj.ro_list -eq 200 -and $rj.ro_send -eq 403 -and $sj2 -and $sj2.sn_list -eq 403) { "PASS" } else { "FAIL" }) "ro=$rl; send=$sl2"

# 2.1-NET-MATRIX: connector reaches worker:8090, broker:8003, squid:3128; blocked from broker:8001/8002, console, hermes, ollama, caddy, executor
function Get-Ip([string]$Cn, [string]$Net) {
    return ((& docker inspect --format "{{(index .NetworkSettings.Networks `"$Net`").IPAddress}}" $Cn 2>&1) | Out-String).Trim()
}
$bAgentIp = Get-Ip "careeros-broker" "careeros_agent_internal"
$bConIp = Get-Ip "careeros-broker" "careeros_console_internal"
$bGmailIp = Get-Ip "careeros-broker" "careeros_gmail_egress"
$conIp = Get-Ip "careeros-console" "careeros_console_internal"
$herIp = Get-Ip "careeros-hermes" "careeros_agent_internal"
$ollIp = Get-Ip "careeros-ollama" "careeros_model_internal"
$execIp = Get-Ip "careeros-gmail-executor" "careeros_exec_internal"
$connIp = Get-Ip "careeros-gmail-connector" "careeros_gmail_egress"

$matProbe = Invoke-PyIn -Container "careeros-gmail-connector" -PyBin "/usr/local/bin/python3" -Code @'
import json, socket, sys
d = json.load(sys.stdin)
def chk(h, p):
    try:
        with socket.create_connection((h, int(p)), timeout=2.0): return "OK"
    except Exception: return "BLOCKED"
res = {k: chk(v[0], v[1]) for k, v in d["t"].items()}
print(json.dumps(res, sort_keys=True))
'@ -InputObj @{ t = @{
    allow_worker_8090 = @("worker", 8090)
    allow_broker_8003 = @("broker-gmail", 8003)
    allow_squid_3128 = @("egress-proxy", 3128)
    deny_broker_agent_8001 = @($bAgentIp, 8001)
    deny_broker_console_8002 = @($bConIp, 8002)
    deny_broker_gmail_8001 = @($bGmailIp, 8001)
    deny_broker_gmail_8002 = @($bGmailIp, 8002)
    deny_console = @($conIp, 8080)
    deny_hermes = @($herIp, 8642)
    deny_ollama = @($ollIp, 11434)
    deny_executor = @($execIp, 8095)
    deny_inet = @("1.1.1.1", 443)
} }
$herMat = Invoke-PyIn -Container "careeros-hermes" -PyBin "/opt/hermes/.venv/bin/python3" -Code @'
import json, socket, sys
d = json.load(sys.stdin)
def chk(h, p):
    try:
        with socket.create_connection((h, int(p)), timeout=2.0): return "OK"
    except Exception: return "BLOCKED"
print(json.dumps({k: chk(v[0], v[1]) for k, v in d["t"].items()}, sort_keys=True))
'@ -InputObj @{ t = @{
    deny_broker_8003 = @($bGmailIp, 8003)
    deny_executor = @($execIp, 8095)
    deny_connector = @($connIp, 8000)
    deny_squid = @("egress-proxy", 3128)
} }
$wSquid = Invoke-PyIn -Container "careeros-worker" -PyBin "/usr/local/bin/python3" -Code @'
import json, socket
def chk(h, p):
    try:
        with socket.create_connection((h, int(p)), timeout=2.0): return "OK"
    except Exception: return "BLOCKED"
print(json.dumps({"squid": chk("egress-proxy", 3128), "inet": chk("1.1.1.1", 443)}))
'@
$ml = Last-Json $matProbe.Out; $hl = Last-Json $herMat.Out; $wl = Last-Json $wSquid.Out
$mj = if ($ml) { $ml | ConvertFrom-Json } else { $null }
$hj = if ($hl) { $hl | ConvertFrom-Json } else { $null }
$wj = if ($wl) { $wl | ConvertFrom-Json } else { $null }
$netOk = ($mj -and $mj.allow_worker_8090 -eq "OK" -and $mj.allow_broker_8003 -eq "OK" -and $mj.allow_squid_3128 -eq "OK" -and
          ($ml -notmatch 'deny_[^"]+":"OK"') -and ($hl -notmatch '"OK"') -and
          $wj -and $wj.squid -eq "BLOCKED" -and $wj.inet -eq "BLOCKED")
Add-Row "2.1-NET-MATRIX" "Connector/Hermes/Worker network isolation matrix verified" $(if ($netOk) { "PASS" } else { "FAIL" }) "conn=$ml; hermes=$hl; worker=$wl"

# 2.2-SYNC-IDEMPOTENT-AND-FAULTS: idempotent re-run, expired history (404), 429 backoff, invalid_grant alert
$syncProbe = Invoke-PyIn -Container "careeros-gmail-connector" -PyBin "/usr/local/bin/python3" -Code @'
import json, requests, subprocess
def cfg(d): requests.post("http://mock-gmail:8099/mock/configure", json=d, timeout=5)
requests.post("http://mock-gmail:8099/mock/reset", timeout=5)
def run_once():
    p = subprocess.run(["/usr/local/bin/python3", "/app/connector.py", "--once", "--skip-worker"], capture_output=True, text=True, timeout=30)
    for ln in reversed(p.stdout.splitlines()):
        if ln.strip().startswith("{"): return json.loads(ln)
    return {"err": p.stderr[:200]}
r1 = run_once()
r2 = run_once()
cfg({"history_mode": "expired_404"})
r_exp = run_once()
cfg({"history_mode": "normal", "rate_limit_mode": "429_once"})
r_429 = run_once()
cfg({"auth_mode": "invalid_grant"})
btok = open("/run/secrets/gmail_connector_broker_token").read().strip()
requests.post("http://broker-gmail:8003/v1/connector/sync-state", headers={"Authorization":"Bearer "+btok}, json={"quota_backoff_until":"","last_history_id":""}, timeout=5)
r_ig = run_once()
cfg({"auth_mode": "normal"})
requests.post("http://broker-gmail:8003/v1/connector/sync-state", headers={"Authorization":"Bearer "+btok}, json={"quota_backoff_until":"","consecutive_failures":0}, timeout=5)
print(json.dumps({"r1": r1["sync"], "r2": r2["sync"], "exp": r_exp["sync"], "r429": r_429["sync"], "ig": r_ig["sync"]}, sort_keys=True))
'@
$syl = Last-Json $syncProbe.Out
$syj = if ($syl) { $syl | ConvertFrom-Json } else { $null }
$r1Ok = ($syj -and $syj.r1.status -eq "ok" -and ($syj.r1.ingested -ge 4 -or $syj.r1.deduplicated -ge 4))
$syncOk = ($r1Ok -and $syj.r2.ingested -eq 0 -and $syj.r2.deduplicated -ge 4 -and
           $syj.exp.status -eq "ok" -and $syj.r429.status -eq "rate_limited" -and $syj.ig.status -eq "auth_revoked")
Add-Row "2.2-SYNC-IDEMPOTENT-AND-FAULTS" "Sync idempotent, expired history (404) backfills, 429 backs off, invalid_grant handled" $(if ($syncOk) { "PASS" } else { "FAIL" }) $syl

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($ResultJsonPath, ($rows | ConvertTo-Json -Depth 4), $utf8NoBom)
exit $(if (@($rows | Where-Object { $_.Status -in @("FAIL", "TIMEOUT") }).Count -eq 0) { 0 } else { 1 })
