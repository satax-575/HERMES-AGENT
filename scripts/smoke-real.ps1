<#
.SYNOPSIS
Non-destructive smoke test for a running CareerOS stack (safe for real secrets).

.DESCRIPTION
Verifies container health, synthetic chat & embedding via Caddy using the Hermes
token, console /login HTTP 200 without logging in, broker health endpoints,
Hermes blocked from the broker console listener, loopback-only edge proxy
binding, and unchanged careeros_db table counts before and after.
Uses hard per-check timeouts and never prints secrets.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string]$SecretsDir = "",
    [int]$ConsolePort = 8787,
    [int]$CheckTimeoutSec = 15,
    [int]$InferenceTimeoutSec = 240
)

$ErrorActionPreference = 'Continue'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$resolvedSecretsDir = if (-not [string]::IsNullOrWhiteSpace($SecretsDir)) {
    [System.IO.Path]::GetFullPath($SecretsDir)
} else {
    Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "secrets"
}

$hermesTokPath = Join-Path $resolvedSecretsDir "hermes_proxy_token.txt"
$sensitive = New-Object System.Collections.Generic.List[string]
foreach ($sf in @("hermes_proxy_token.txt", "worker_proxy_token.txt", "hermes_broker_token.txt", "console_broker_token.txt", "console_session_secret.txt", "console_passphrase.hash")) {
    $fp = Join-Path $resolvedSecretsDir $sf
    if (Test-Path -LiteralPath $fp) {
        $v = ([System.IO.File]::ReadAllText($fp)).Trim()
        if ($v.Length -ge 8) { $sensitive.Add($v) }
    }
}

function Protect-Text {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    $out = $Text
    foreach ($s in $sensitive) { $out = $out.Replace($s, "[REDACTED]") }
    return $out
}

function Invoke-TimedProcess {
    param(
        [string]$FileName,
        [string]$Arguments,
        [string]$StdInText = "",
        [int]$TimeoutSec = 15
    )
    $r = Invoke-NativeTimed -FilePath $FileName -Arguments $Arguments -StdInText $StdInText -TimeoutSec $TimeoutSec
    return @{ TimedOut = $r.TimedOut; Exit = $r.ExitCode; Out = (Protect-Text $r.Output) }
}

function Invoke-PyTimed {
    param(
        [string]$Container,
        [string]$PyBin,
        [string]$Code,
        [hashtable]$InputObj = @{},
        [int]$TimeoutSec = 15
    )
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Code.Replace("`r`n", "`n")))
    $jsonIn = ($InputObj | ConvertTo-Json -Compress -Depth 6)
    return Invoke-TimedProcess -FileName "docker" -Arguments "exec -i $Container $PyBin -c `"import base64,sys;exec(base64.b64decode(sys.argv[1]))`" $b64" -StdInText $jsonIn -TimeoutSec $TimeoutSec
}

function Get-DbCountsJson {
    $r = Invoke-TimedProcess -FileName "docker" -Arguments "exec careeros-broker python3 /app/cli.py integrity" -TimeoutSec $CheckTimeoutSec
    if ($r.TimedOut -or $r.Exit -ne 0) { return $null }
    try {
        $line = ($r.Out -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
        if (-not $line) { return $null }
        $j = $line | ConvertFrom-Json
        if ($j.integrity -ne "ok") { return $null }
        return ($j.counts | ConvertTo-Json -Compress)
    } catch {
        return $null
    }
}

$results = New-Object System.Collections.Generic.List[psobject]
function Add-Check {
    param([string]$Id, [string]$Name, [string]$Status, [string]$Detail)
    $results.Add([pscustomobject]@{ Id = $Id; Name = $Name; Status = $Status; Detail = (Protect-Text $Detail) })
}

# Snapshot DB counts BEFORE any checks
$countsBefore = Get-DbCountsJson

# 1. All 10 containers running (and healthy if healthcheck defined)
$expected = @(
    "careeros-ollama",
    "careeros-caddy",
    "careeros-egress-proxy",
    "careeros-gmail-connector",
    "careeros-gmail-executor",
    "careeros-hermes",
    "careeros-broker",
    "careeros-worker",
    "careeros-console",
    "careeros-edge-proxy"
)
$cIssues = New-Object System.Collections.Generic.List[string]
foreach ($cn in $expected) {
    $r = Invoke-TimedProcess -FileName "docker" -Arguments "inspect --format `"{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}`" $cn" -TimeoutSec $CheckTimeoutSec
    if ($r.TimedOut -or $r.Exit -ne 0) {
        $cIssues.Add("${cn}=missing_or_timeout")
        continue
    }
    $parts = $r.Out.Trim() -split '\|'
    $st = $parts[0]
    $hl = if ($parts.Count -gt 1) { $parts[1] } else { "none" }
    if ($st -ne "running" -or ($hl -notin @("none", "healthy"))) {
        $cIssues.Add("${cn}=${st}/${hl}")
    }
}
Add-Check "SMOKE-CONTAINERS" "All $($expected.Count) containers running and healthy" $(if ($cIssues.Count -eq 0) { "PASS" } else { "FAIL" }) $(if ($cIssues.Count -eq 0) { "$($expected.Count)/$($expected.Count) running/healthy" } else { ($cIssues -join "; ") })

# Read Hermes proxy token (never printed)
$hermesTok = if (Test-Path -LiteralPath $hermesTokPath) { ([System.IO.File]::ReadAllText($hermesTokPath)).Trim() } else { "" }

# 2. Short synthetic chat completion via Caddy using real Hermes token
if (-not $hermesTok) {
    Add-Check "SMOKE-CHAT" "Synthetic chat completion via Caddy" "FAIL" "Missing hermes_proxy_token.txt in SecretsDir."
    Add-Check "SMOKE-EMBED" "Synthetic embedding via Caddy" "FAIL" "Missing hermes_proxy_token.txt in SecretsDir."
} else {
    $pyChat = @'
import json, sys, urllib.request
d = json.load(sys.stdin)
req = urllib.request.Request(
    "http://inference:8080/v1/chat/completions",
    data=json.dumps({
        "model": "qwen3.5:4b",
        "messages": [{"role": "user", "content": "Reply with OK"}],
        "reasoning_effort": "none",
        "max_tokens": 16,
        "stream": False
    }).encode("utf-8"),
    method="POST",
    headers={"Authorization": "Bearer " + d["tok"], "Content-Type": "application/json"},
)
with urllib.request.urlopen(req, timeout=220) as r:
    j = json.loads(r.read().decode("utf-8"))
    msg = (j.get("choices") or [{}])[0].get("message", {}).get("content", "")
    print(json.dumps({"status": r.status, "has_content": bool(msg.strip())}))
'@
    $rc = Invoke-PyTimed -Container "careeros-hermes" -PyBin "/opt/hermes/.venv/bin/python3" -Code $pyChat -InputObj @{ tok = $hermesTok } -TimeoutSec $InferenceTimeoutSec
    $cl = ($rc.Out -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
    $cj = if ($cl) { try { $cl | ConvertFrom-Json } catch { $null } } else { $null }
    $cOk = ((-not $rc.TimedOut) -and $rc.Exit -eq 0 -and $cj -and $cj.status -eq 200 -and $cj.has_content)
    Add-Check "SMOKE-CHAT" "Synthetic chat completion via Caddy" $(if ($cOk) { "PASS" } else { "FAIL" }) $(if ($cl) { $cl } else { $rc.Out })

    # 3. Short synthetic embedding via Caddy using real Hermes token
    $pyEmbed = @'
import json, sys, urllib.request
d = json.load(sys.stdin)
req = urllib.request.Request(
    "http://inference:8080/v1/embeddings",
    data=json.dumps({"model": "qwen3-embedding:0.6b", "input": "smoke test"}).encode("utf-8"),
    method="POST",
    headers={"Authorization": "Bearer " + d["tok"], "Content-Type": "application/json"},
)
with urllib.request.urlopen(req, timeout=220) as r:
    j = json.loads(r.read().decode("utf-8"))
    dim = len((j.get("data") or [{}])[0].get("embedding") or [])
    print(json.dumps({"status": r.status, "dim": dim}))
'@
    $re = Invoke-PyTimed -Container "careeros-hermes" -PyBin "/opt/hermes/.venv/bin/python3" -Code $pyEmbed -InputObj @{ tok = $hermesTok } -TimeoutSec $InferenceTimeoutSec
    $el = ($re.Out -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
    $ej = if ($el) { try { $el | ConvertFrom-Json } catch { $null } } else { $null }
    $eOk = ((-not $re.TimedOut) -and $re.Exit -eq 0 -and $ej -and $ej.status -eq 200 -and $ej.dim -gt 0)
    Add-Check "SMOKE-EMBED" "Synthetic embedding via Caddy" $(if ($eOk) { "PASS" } else { "FAIL" }) $(if ($el) { $el } else { $re.Out })
}

# 4. Console login page returns 200 on 127.0.0.1:<port>/login without logging in
$pyLogin = 'import json,sys,urllib.request; d=json.load(sys.stdin); r=urllib.request.urlopen(d["url"],timeout=10); print(json.dumps({"status":r.status}))'
$bLogin = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pyLogin))
$rl = Invoke-TimedProcess -FileName "python" -Arguments "-c `"import base64,sys;exec(base64.b64decode(sys.argv[1]))`" $bLogin" -StdInText (@{ url = "http://127.0.0.1:$ConsolePort/login" } | ConvertTo-Json -Compress) -TimeoutSec $CheckTimeoutSec
$ll = ($rl.Out -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
$lj = if ($ll) { try { $ll | ConvertFrom-Json } catch { $null } } else { $null }
$lOk = ((-not $rl.TimedOut) -and $rl.Exit -eq 0 -and $lj -and $lj.status -eq 200)
Add-Check "SMOKE-CONSOLE-LOGIN-PAGE" "Console /login returns 200 on 127.0.0.1:$ConsolePort (no login)" $(if ($lOk) { "PASS" } else { "FAIL" }) $(if ($ll) { $ll } else { $rl.Out })

# 5. Broker health endpoints (agent listener + console listener)
$pyH = 'import json,sys,urllib.request; d=json.load(sys.stdin); r=urllib.request.urlopen(d["url"],timeout=8); print(json.dumps({"status":r.status}))'
$ra = Invoke-PyTimed -Container "careeros-hermes" -PyBin "/opt/hermes/.venv/bin/python3" -Code $pyH -InputObj @{ url = "http://broker-agent:8001/health" } -TimeoutSec $CheckTimeoutSec
$rcH = Invoke-PyTimed -Container "careeros-console" -PyBin "/usr/local/bin/python3" -Code $pyH -InputObj @{ url = "http://broker-console:8002/health" } -TimeoutSec $CheckTimeoutSec
$al = ($ra.Out -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
$clH = ($rcH.Out -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
$aj = if ($al) { try { $al | ConvertFrom-Json } catch { $null } } else { $null }
$cjH = if ($clH) { try { $clH | ConvertFrom-Json } catch { $null } } else { $null }
$bhOk = ((-not $ra.TimedOut) -and (-not $rcH.TimedOut) -and $aj -and $aj.status -eq 200 -and $cjH -and $cjH.status -eq 200)
Add-Check "SMOKE-BROKER-HEALTH" "Broker agent & console /health return 200" $(if ($bhOk) { "PASS" } else { "FAIL" }) "agent=$al; console=$clH"

# 6. Hermes cannot reach console listener IP:8002
$bip = Invoke-TimedProcess -FileName "docker" -Arguments "inspect --format `"{{(index .NetworkSettings.Networks \`"careeros_console_internal\`").IPAddress}}`" careeros-broker" -TimeoutSec $CheckTimeoutSec
$consoleIp = $bip.Out.Trim()
$pyBlock = @'
import json, socket, sys
d = json.load(sys.stdin)
try:
    with socket.create_connection((d["host"], 8002), timeout=2.5):
        print("CONNECTED")
except Exception as e:
    print("BLOCKED:" + type(e).__name__)
'@
$rb = if ($consoleIp) {
    Invoke-PyTimed -Container "careeros-hermes" -PyBin "/opt/hermes/.venv/bin/python3" -Code $pyBlock -InputObj @{ host = $consoleIp } -TimeoutSec $CheckTimeoutSec
} else {
    @{ TimedOut = $false; Exit = 1; Out = "Missing broker console IP" }
}
$bOk = ((-not $rb.TimedOut) -and $rb.Out -like "*BLOCKED:*")
Add-Check "SMOKE-HERMES-NO-CONSOLE" "Hermes blocked from broker console listener :8002" $(if ($bOk) { "PASS" } else { "FAIL" }) $rb.Out

# 7. docker port shows 127.0.0.1 only
$rp = Invoke-TimedProcess -FileName "docker" -Arguments "port careeros-edge-proxy" -TimeoutSec $CheckTimeoutSec
$pOk = ((-not $rp.TimedOut) -and $rp.Exit -eq 0 -and $rp.Out -match "127\.0\.0\.1:$ConsolePort" -and $rp.Out -notmatch '0\.0\.0\.0|\[::\]')
Add-Check "SMOKE-EDGE-LOOPBACK" "docker port shows 127.0.0.1 only" $(if ($pOk) { "PASS" } else { "FAIL" }) ($rp.Out -replace "`r?`n", "; ")

# 8. DB row counts unchanged (no rows created)
$countsAfter = Get-DbCountsJson
$dbOk = ($null -ne $countsBefore -and $null -ne $countsAfter -and $countsBefore -eq $countsAfter)
Add-Check "SMOKE-DB-UNCHANGED" "No rows created in careeros_db" $(if ($dbOk) { "PASS" } else { "FAIL" }) "before=$countsBefore; after=$countsAfter"

Write-Host ""
$results | Format-Table Id, Status, Name, Detail -AutoSize
$failCount = @($results | Where-Object { $_.Status -ne "PASS" }).Count
$passCount = @($results | Where-Object { $_.Status -eq "PASS" }).Count
Write-Host "Smoke summary: PASS=$passCount FAIL=$failCount"
exit $(if ($failCount -eq 0) { 0 } else { 1 })
