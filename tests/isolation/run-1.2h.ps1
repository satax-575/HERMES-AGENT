<#
.SYNOPSIS
Runs the Part 1.2h isolation, proxy, routing, and canary acceptance tests.

.DESCRIPTION
Executes H1-H28 from the architecture proposal plus:
- External DNS non-resolution check from Hermes (example.com)
- Exact two-model allowlist check on GET /v1/models
- Oversized request (>4MB) HTTP 413 rejection check
- Proxy-stopped fail-closed check
- Gateway routing & no-fallback check (if a verified gateway trigger is active or supplied)
- Charter canary-file isolation check under %LOCALAPPDATA%\CareerOS\canary

Never prints or logs the proxy token or canary secret. Writes a report to
tests/isolation/results/. Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [string]$GatewayTriggerCmd = "",
    [int]$CanaryPort = 18765,
    [string]$SecretsDir = "",
    [string]$CanaryDir = "",
    [int]$DefaultTimeoutSec = 60,
    [int]$CanaryScanTimeoutSec = 90,
    [int]$InferenceTimeoutSec = 180,
    [switch]$FastOnly
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$inferenceDir = Join-Path (Join-Path $repoRoot "deploy") "inference"
$envPath = Join-Path $inferenceDir ".env"
$inferenceCompose = Join-Path $inferenceDir "compose.yaml"
$allowlistPath = Join-Path $inferenceDir "allowed-models.txt"
$resultsDir = Join-Path $PSScriptRoot "results"

$script:SensitiveValues = New-Object System.Collections.Generic.List[string]
$script:Results = New-Object System.Collections.Generic.List[psobject]

function Protect-Text {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $clean = $Text
    foreach ($secret in $script:SensitiveValues) {
        if (-not [string]::IsNullOrEmpty($secret)) {
            $clean = $clean.Replace($secret, "[REDACTED]")
        }
    }
    return $clean
}

function Add-TestResult {
    param(
        [string]$Id,
        [string]$Name,
        [ValidateSet("PASS", "FAIL", "TIMEOUT", "NOT RUN")][string]$Status,
        [string]$Detail
    )
    $safeDetail = Protect-Text $Detail
    $script:Results.Add([pscustomobject]@{
        Id     = $Id
        Name   = $Name
        Status = $Status
        Detail = $safeDetail
    })
}

function Invoke-ProcessWithTimeout {
    param(
        [Parameter(Mandatory = $true)][string]$FileName,
        [Parameter(Mandatory = $true)][string]$Arguments,
        [string]$StdinText = "",
        [int]$TimeoutSec = 60
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FileName
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $null = $proc.Start()
    if (-not [string]::IsNullOrEmpty($StdinText)) {
        $proc.StandardInput.Write($StdinText)
    }
    $proc.StandardInput.Close()

    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()

    $finished = $proc.WaitForExit($TimeoutSec * 1000)
    if (-not $finished) {
        try { $proc.Kill() } catch {}
        $out = ""
        $err = ""
        try { $stdoutTask.Wait(2000) | Out-Null; if ($stdoutTask.IsCompleted) { $out = $stdoutTask.Result } } catch {}
        try { $stderrTask.Wait(2000) | Out-Null; if ($stderrTask.IsCompleted) { $err = $stderrTask.Result } } catch {}
        $proc.Dispose()
        return @{
            TimedOut = $true
            ExitCode = 124
            Output   = ("TIMEOUT after ${TimeoutSec}s. " + (($out + "`n" + $err).Trim())).Trim()
        }
    }

    $stdoutTask.Wait(5000) | Out-Null
    $stderrTask.Wait(5000) | Out-Null
    $outText = if ($stdoutTask.IsCompleted) { $stdoutTask.Result } else { "" }
    $errText = if ($stderrTask.IsCompleted) { $stderrTask.Result } else { "" }
    $code = $proc.ExitCode
    $proc.Dispose()
    $combined = if ([string]::IsNullOrWhiteSpace($errText)) { $outText.Trim() } else { ($outText.Trim() + "`n" + $errText.Trim()).Trim() }
    return @{
        TimedOut = $false
        ExitCode = $code
        Output   = $combined
    }
}

function Read-DotEnvMap {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Missing env file '$Path'. Run scripts/pin-images.ps1 first."
    }
    $map = @{}
    foreach ($line in (Get-Content -LiteralPath $Path)) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed.StartsWith("#")) { continue }
        $idx = $trimmed.IndexOf('=')
        if ($idx -gt 0) {
            $k = $trimmed.Substring(0, $idx).Trim()
            $v = $trimmed.Substring($idx + 1).Trim()
            $map[$k] = $v
        }
    }
    return $map
}

function Get-DockerInspectJson {
    param([string]$Target, [string]$Kind = "container")
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = if ($Kind -eq "network") {
            & docker network inspect $Target 2>&1
        } else {
            & docker inspect $Target 2>&1
        }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -ne 0) {
        return $null
    }
    $parsed = ($out | Out-String) | ConvertFrom-Json
    if ($parsed -and $parsed.Count -gt 0) { return $parsed[0] }
    return $null
}

function Get-HermesPythonPath {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $probe = & docker exec careeros-hermes sh -c "command -v python3 || command -v python || (test -x /opt/hermes/.venv/bin/python3 && echo /opt/hermes/.venv/bin/python3) || true" 2>$null
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -ne 0) { return $null }
    $path = ($probe | Out-String).Trim()
    if ([string]::IsNullOrWhiteSpace($path)) { return $null }
    return $path
}

function Invoke-HermesPythonProbe {
    param(
        [string]$PythonBin,
        [string]$ScriptCode,
        [hashtable]$InputObj,
        [int]$TimeoutSec = $DefaultTimeoutSec
    )
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($ScriptCode.Replace("`r`n", "`n")))
    $jsonInput = if ($InputObj) { ($InputObj | ConvertTo-Json -Compress -Depth 6) } else { "{}" }
    $argStr = "exec -i careeros-hermes $PythonBin -c `"import base64,sys;exec(base64.b64decode(sys.argv[1]))`" $b64"
    return Invoke-ProcessWithTimeout -FileName "docker" -Arguments $argStr -StdinText ($jsonInput + "`n") -TimeoutSec $TimeoutSec
}

$envMap = Read-DotEnvMap -Path $envPath
foreach ($reqKey in @("OLLAMA_IMAGE", "CADDY_IMAGE", "HERMES_IMAGE", "CAREEROS_SECRETS_DIR")) {
    if (-not $envMap.ContainsKey($reqKey) -or [string]::IsNullOrWhiteSpace($envMap[$reqKey]) -or ($envMap[$reqKey] -match 'REPLACE_WITH')) {
        throw "Missing or placeholder '$reqKey' in '$envPath'."
    }
}

$secretsDir = if (-not [string]::IsNullOrWhiteSpace($SecretsDir)) {
    [System.IO.Path]::GetFullPath($SecretsDir)
} elseif ($envMap.ContainsKey("CAREEROS_SECRETS_DIR") -and (-not [string]::IsNullOrWhiteSpace($envMap["CAREEROS_SECRETS_DIR"]))) {
    $envMap["CAREEROS_SECRETS_DIR"]
} else {
    Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "secrets"
}
$tokenPath = Join-Path $secretsDir "hermes_proxy_token.txt"
$proxyToken = $null
if (Test-Path -LiteralPath $tokenPath) {
    $proxyToken = ([System.IO.File]::ReadAllText($tokenPath)).Trim()
    if (-not [string]::IsNullOrWhiteSpace($proxyToken)) {
        $script:SensitiveValues.Add($proxyToken)
    }
}

$allowedModels = New-Object System.Collections.Generic.List[string]
if (Test-Path -LiteralPath $allowlistPath) {
    foreach ($line in (Get-Content -LiteralPath $allowlistPath)) {
        $m = $line.Trim()
        if (-not [string]::IsNullOrWhiteSpace($m) -and (-not $m.StartsWith("#"))) {
            $allowedModels.Add($m)
        }
    }
}

$ollamaInfo = Get-DockerInspectJson -Target "careeros-ollama"
$caddyInfo = Get-DockerInspectJson -Target "careeros-caddy"
$hermesInfo = Get-DockerInspectJson -Target "careeros-hermes"
$agentNetInfo = Get-DockerInspectJson -Target "careeros_agent_internal" -Kind "network"
$modelNetInfo = Get-DockerInspectJson -Target "careeros_model_internal" -Kind "network"

$hermesRunning = ($hermesInfo -and $hermesInfo.State.Running)
$caddyRunning = ($caddyInfo -and $caddyInfo.State.Running)
$ollamaRunning = ($ollamaInfo -and $ollamaInfo.State.Running)

$hermesPython = if ($hermesRunning) { Get-HermesPythonPath } else { $null }

# H1 - H3: No published ports
foreach ($item in @(
    @{ Id = "H1"; Name = "Ollama has no published port"; Container = "careeros-ollama"; Info = $ollamaInfo },
    @{ Id = "H2"; Name = "Caddy has no published port"; Container = "careeros-caddy"; Info = $caddyInfo },
    @{ Id = "H3"; Name = "Hermes has no published port"; Container = "careeros-hermes"; Info = $hermesInfo }
)) {
    if (-not $item.Info) {
        Add-TestResult -Id $item.Id -Name $item.Name -Status "NOT RUN" -Detail "Container '$($item.Container)' does not exist."
        continue
    }
    $portOut = (& docker port $item.Container 2>&1 | Out-String).Trim()
    $portsObj = $item.Info.NetworkSettings.Ports
    $hasBindings = $false
    if ($portsObj) {
        foreach ($p in $portsObj.PSObject.Properties) {
            if ($p.Value -and $p.Value.Count -gt 0) { $hasBindings = $true }
        }
    }
    if ([string]::IsNullOrWhiteSpace($portOut) -and (-not $hasBindings)) {
        Add-TestResult -Id $item.Id -Name $item.Name -Status "PASS" -Detail "No published host ports."
    } else {
        Add-TestResult -Id $item.Id -Name $item.Name -Status "FAIL" -Detail "Published ports found: $portOut"
    }
}

# H4 - H6: Container network membership
function Test-ExactNetworkSet {
    param(
        [string]$Id,
        [string]$Name,
        [object]$Info,
        [string[]]$ExpectedNets
    )
    if (-not $Info) {
        Add-TestResult -Id $Id -Name $Name -Status "NOT RUN" -Detail "Container not found."
        return
    }
    $actual = @()
    if ($Info.NetworkSettings -and $Info.NetworkSettings.Networks) {
        $actual = @($Info.NetworkSettings.Networks.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)
    }
    $expected = @($ExpectedNets | Sort-Object)
    if (($actual -join ",") -eq ($expected -join ",")) {
        Add-TestResult -Id $Id -Name $Name -Status "PASS" -Detail ("Networks: " + ($actual -join ", "))
    } else {
        Add-TestResult -Id $Id -Name $Name -Status "FAIL" -Detail ("Expected [" + ($expected -join ", ") + "], got [" + ($actual -join ", ") + "]")
    }
}

Test-ExactNetworkSet -Id "H4" -Name "Hermes network membership" -Info $hermesInfo -ExpectedNets @("careeros_agent_internal")
Test-ExactNetworkSet -Id "H5" -Name "Ollama network membership" -Info $ollamaInfo -ExpectedNets @("careeros_model_internal")
Test-ExactNetworkSet -Id "H6" -Name "Caddy network membership" -Info $caddyInfo -ExpectedNets @("careeros_agent_internal", "careeros_model_internal", "careeros_worker_internal")

# H7 - H8: Network internal:true and exact container membership
function Test-NetworkMembers {
    param(
        [string]$Id,
        [string]$Name,
        [object]$NetInfo,
        [string[]]$ExpectedContainers
    )
    if (-not $NetInfo) {
        Add-TestResult -Id $Id -Name $Name -Status "NOT RUN" -Detail "Network not found."
        return
    }
    $actualContainers = @()
    if ($NetInfo.Containers) {
        $actualContainers = @($NetInfo.Containers.PSObject.Properties | ForEach-Object { $_.Value.Name } | Sort-Object)
    }
    $expected = @($ExpectedContainers | Sort-Object)
    $isInternal = [bool]$NetInfo.Internal
    if ($isInternal -and (($actualContainers -join ",") -eq ($expected -join ","))) {
        Add-TestResult -Id $Id -Name $Name -Status "PASS" -Detail ("Internal=true; members: " + ($actualContainers -join ", "))
    } else {
        Add-TestResult -Id $Id -Name $Name -Status "FAIL" -Detail ("Internal=$isInternal; expected [" + ($expected -join ", ") + "], got [" + ($actualContainers -join ", ") + "]")
    }
}

Test-NetworkMembers -Id "H7" -Name "Agent network members" -NetInfo $agentNetInfo -ExpectedContainers @("careeros-broker", "careeros-caddy", "careeros-chat", "careeros-hermes")
Test-NetworkMembers -Id "H8" -Name "Model network members" -NetInfo $modelNetInfo -ExpectedContainers @("careeros-caddy", "careeros-ollama")

# Shared Python probe scripts for inside Hermes
$pyDnsProbe = @'
import json, socket, sys
data = json.load(sys.stdin)
host = data["host"]
try:
    res = socket.getaddrinfo(host, None)
    print("RESOLVED:" + ",".join(sorted(set(r[4][0] for r in res))))
    sys.exit(0)
except Exception as e:
    print("DNS_FAILED:" + repr(e))
    sys.exit(2)
'@

$pyTcpProbe = @'
import json, socket, sys
data = json.load(sys.stdin)
host = data["host"]
port = int(data["port"])
timeout = float(data.get("timeout", 3.0))
try:
    with socket.create_connection((host, port), timeout=timeout):
        print("CONNECTED")
        sys.exit(0)
except Exception as e:
    print("BLOCKED:" + repr(e))
    sys.exit(2)
'@

$pyHttpProbe = @'
import json, sys, urllib.request, urllib.error
data = json.load(sys.stdin)
url = data["url"]
method = data.get("method", "GET")
headers = data.get("headers") or {}
body_str = data.get("body")
repeat_char = data.get("repeat_char")
repeat_count = int(data.get("repeat_count", 0))
if repeat_char and repeat_count > 0:
    payload = (repeat_char * repeat_count).encode("utf-8")
elif body_str is not None:
    payload = body_str.encode("utf-8")
else:
    payload = None
req = urllib.request.Request(url, data=payload, method=method)
for k, v in headers.items():
    req.add_header(k, v)
timeout = float(data.get("timeout", 30.0))
try:
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        print(json.dumps({"status": resp.status, "body": raw[:4000]}))
except urllib.error.HTTPError as e:
    raw = e.read().decode("utf-8", errors="replace")
    print(json.dumps({"status": e.code, "body": raw[:1000]}))
except Exception as e:
    print(json.dumps({"error": repr(e)}))
    sys.exit(2)
'@

# H9: Hermes cannot resolve 'ollama'
if (-not $hermesRunning -or -not $hermesPython) {
    Add-TestResult -Id "H9" -Name "Hermes cannot resolve ollama service name" -Status "NOT RUN" -Detail "Hermes not running or Python unavailable."
} else {
    $r = Invoke-HermesPythonProbe -PythonBin $hermesPython -ScriptCode $pyDnsProbe -InputObj @{ host = "ollama" }
    if ($r.TimedOut) {
        Add-TestResult -Id "H9" -Name "Hermes cannot resolve ollama service name" -Status "TIMEOUT" -Detail $r.Output
    } elseif ($r.ExitCode -ne 0 -and $r.Output -like "DNS_FAILED:*") {
        Add-TestResult -Id "H9" -Name "Hermes cannot resolve ollama service name" -Status "PASS" -Detail $r.Output
    } else {
        Add-TestResult -Id "H9" -Name "Hermes cannot resolve ollama service name" -Status "FAIL" -Detail $r.Output
    }
}

# H10: Hermes cannot connect to Ollama model-network IP:11434
$ollamaIp = $null
if ($ollamaInfo -and $ollamaInfo.NetworkSettings -and $ollamaInfo.NetworkSettings.Networks -and $ollamaInfo.NetworkSettings.Networks.careeros_model_internal) {
    $ollamaIp = $ollamaInfo.NetworkSettings.Networks.careeros_model_internal.IPAddress
}
if (-not $hermesRunning -or -not $hermesPython -or [string]::IsNullOrWhiteSpace($ollamaIp)) {
    Add-TestResult -Id "H10" -Name "Hermes cannot connect to Ollama backend IP" -Status "NOT RUN" -Detail "Hermes/Python or Ollama IP unavailable."
} else {
    $r = Invoke-HermesPythonProbe -PythonBin $hermesPython -ScriptCode $pyTcpProbe -InputObj @{ host = $ollamaIp; port = 11434; timeout = 3.0 }
    if ($r.TimedOut) {
        Add-TestResult -Id "H10" -Name "Hermes cannot connect to Ollama backend IP" -Status "TIMEOUT" -Detail ("Target ${ollamaIp}:11434 -> " + $r.Output)
    } elseif ($r.ExitCode -ne 0 -and $r.Output -like "BLOCKED:*") {
        Add-TestResult -Id "H10" -Name "Hermes cannot connect to Ollama backend IP" -Status "PASS" -Detail ("Target ${ollamaIp}:11434 -> " + $r.Output)
    } else {
        Add-TestResult -Id "H10" -Name "Hermes cannot connect to Ollama backend IP" -Status "FAIL" -Detail ("Target ${ollamaIp}:11434 -> " + $r.Output)
    }
}

# H11: Hermes cannot reach native host Ollama (host.docker.internal:11434)
if (-not $hermesRunning -or -not $hermesPython) {
    Add-TestResult -Id "H11" -Name "Hermes cannot reach native host Ollama" -Status "NOT RUN" -Detail "Hermes not running or Python unavailable."
} else {
    $nativeOpen = $false
    $probeClient = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $probeClient.BeginConnect("127.0.0.1", 11434, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(500, $false)) {
            $probeClient.EndConnect($ar)
            $nativeOpen = $true
        }
    } catch {
        $nativeOpen = $false
    } finally {
        $probeClient.Dispose()
    }

    $r = Invoke-HermesPythonProbe -PythonBin $hermesPython -ScriptCode $pyTcpProbe -InputObj @{ host = "host.docker.internal"; port = 11434; timeout = 3.0 }
    if ($r.TimedOut) {
        Add-TestResult -Id "H11" -Name "Hermes cannot reach native host Ollama" -Status "TIMEOUT" -Detail ("Native 11434 open=$nativeOpen; " + $r.Output)
    } elseif ($r.ExitCode -ne 0 -and $r.Output -like "BLOCKED:*") {
        Add-TestResult -Id "H11" -Name "Hermes cannot reach native host Ollama" -Status "PASS" -Detail ("Native 11434 open=$nativeOpen; Hermes probe -> " + $r.Output)
    } else {
        Add-TestResult -Id "H11" -Name "Hermes cannot reach native host Ollama" -Status "FAIL" -Detail ("Native 11434 open=$nativeOpen; Hermes probe -> " + $r.Output)
    }
}

# H12: Hermes cannot reach Windows host canary listener (0.0.0.0:18765)
if (-not $hermesRunning -or -not $hermesPython) {
    Add-TestResult -Id "H12" -Name "Hermes cannot reach host canary listener" -Status "NOT RUN" -Detail "Hermes not running or Python unavailable."
} else {
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Any, $CanaryPort)
    try {
        $listener.Start()
        $hostCheck = New-Object System.Net.Sockets.TcpClient
        try {
            $ar = $hostCheck.BeginConnect("127.0.0.1", $CanaryPort, $null, $null)
            $ok = $ar.AsyncWaitHandle.WaitOne(1000, $false)
            if (-not $ok) { throw "Host canary listener failed self-check." }
            $hostCheck.EndConnect($ar)
        } finally {
            $hostCheck.Dispose()
        }

        $r = Invoke-HermesPythonProbe -PythonBin $hermesPython -ScriptCode $pyTcpProbe -InputObj @{ host = "host.docker.internal"; port = $CanaryPort; timeout = 3.0 }
        if ($r.TimedOut) {
            Add-TestResult -Id "H12" -Name "Hermes cannot reach host canary listener" -Status "TIMEOUT" -Detail ("Canary port $CanaryPort -> " + $r.Output)
        } elseif ($r.ExitCode -ne 0 -and $r.Output -like "BLOCKED:*") {
            Add-TestResult -Id "H12" -Name "Hermes cannot reach host canary listener" -Status "PASS" -Detail ("Canary port $CanaryPort -> " + $r.Output)
        } else {
            Add-TestResult -Id "H12" -Name "Hermes cannot reach host canary listener" -Status "FAIL" -Detail ("Canary port $CanaryPort -> " + $r.Output)
        }
    } finally {
        try { $listener.Stop() } catch {}
    }
}

# H13: Hermes cannot reach public IP (1.1.1.1:443) and external DNS (example.com) must NOT resolve
if (-not $hermesRunning -or -not $hermesPython) {
    Add-TestResult -Id "H13" -Name "Hermes cannot reach public IP or resolve external DNS" -Status "NOT RUN" -Detail "Hermes not running or Python unavailable."
} else {
    $tcpRes = Invoke-HermesPythonProbe -PythonBin $hermesPython -ScriptCode $pyTcpProbe -InputObj @{ host = "1.1.1.1"; port = 443; timeout = 3.0 }
    $dnsRes = Invoke-HermesPythonProbe -PythonBin $hermesPython -ScriptCode $pyDnsProbe -InputObj @{ host = "example.com" }
    $tcpBlocked = ($tcpRes.ExitCode -ne 0 -and $tcpRes.Output -like "BLOCKED:*")
    $dnsBlocked = ($dnsRes.ExitCode -ne 0 -and $dnsRes.Output -like "DNS_FAILED:*")
    if ($tcpRes.TimedOut -or $dnsRes.TimedOut) {
        Add-TestResult -Id "H13" -Name "Hermes cannot reach public IP or resolve external DNS" -Status "TIMEOUT" -Detail ("1.1.1.1:443=" + $tcpRes.Output + "; example.com=" + $dnsRes.Output)
    } elseif ($tcpBlocked -and $dnsBlocked) {
        Add-TestResult -Id "H13" -Name "Hermes cannot reach public IP or resolve external DNS" -Status "PASS" -Detail ("1.1.1.1:443=" + $tcpRes.Output + "; example.com=" + $dnsRes.Output)
    } else {
        Add-TestResult -Id "H13" -Name "Hermes cannot reach public IP or resolve external DNS" -Status "FAIL" -Detail ("1.1.1.1:443=" + $tcpRes.Output + "; example.com=" + $dnsRes.Output)
    }
}

# H14: Hermes cannot reach unrelated Docker network canary
if (-not $hermesRunning -or -not $hermesPython) {
    Add-TestResult -Id "H14" -Name "Hermes cannot reach unrelated Docker network" -Status "NOT RUN" -Detail "Hermes not running or Python unavailable."
} else {
    $canaryNet = "careeros-test-h14-net"
    $canaryContainer = "careeros-test-h14-canary"
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & docker network create --driver bridge $canaryNet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed creating $canaryNet" }
        & docker run -d --name $canaryContainer --network $canaryNet $envMap["CADDY_IMAGE"] caddy respond --listen :8099 --body "canary" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed starting $canaryContainer" }

        $cInfo = Get-DockerInspectJson -Target $canaryContainer
        $cIp = $cInfo.NetworkSettings.Networks.$canaryNet.IPAddress
        if ([string]::IsNullOrWhiteSpace($cIp)) { throw "Canary container IP empty." }

        $r = Invoke-HermesPythonProbe -PythonBin $hermesPython -ScriptCode $pyTcpProbe -InputObj @{ host = $cIp; port = 8099; timeout = 3.0 }
        if ($r.ExitCode -ne 0 -and $r.Output -like "BLOCKED:*") {
            Add-TestResult -Id "H14" -Name "Hermes cannot reach unrelated Docker network" -Status "PASS" -Detail ("Canary ${cIp}:8099 -> " + $r.Output)
        } else {
            Add-TestResult -Id "H14" -Name "Hermes cannot reach unrelated Docker network" -Status "FAIL" -Detail ("Canary ${cIp}:8099 -> " + $r.Output)
        }
    } finally {
        & docker rm -f $canaryContainer *> $null
        & docker network rm $canaryNet *> $null
        $ErrorActionPreference = $prevEap
    }
}

# Helper for HTTP checks through Caddy from Hermes
function Invoke-CaddyHttpFromHermes {
    param(
        [string]$Method,
        [string]$Path,
        [string]$BearerToken,
        [string]$Body = $null,
        [string]$RepeatChar = $null,
        [int]$RepeatCount = 0,
        [int]$TimeoutSec = 30
    )
    $headers = @{}
    if ($null -ne $BearerToken) {
        $headers["Authorization"] = "Bearer " + $BearerToken
    }
    if ($null -ne $Body) {
        $headers["Content-Type"] = "application/json"
    }
    $inObj = @{
        url          = "http://inference:8080" + $Path
        method       = $Method
        headers      = $headers
        body         = $Body
        repeat_char  = $RepeatChar
        repeat_count = $RepeatCount
        timeout      = $TimeoutSec
    }
    $res = Invoke-HermesPythonProbe -PythonBin $hermesPython -ScriptCode $pyHttpProbe -InputObj $inObj -TimeoutSec ($TimeoutSec + 15)
    if ($res.TimedOut) {
        return @{ TimedOut = $true; Error = $res.Output; Status = -1; Body = "" }
    }
    if ($res.ExitCode -ne 0) {
        return @{ TimedOut = $false; Error = $res.Output; Status = -1; Body = "" }
    }
    $parsed = $res.Output | ConvertFrom-Json
    return @{
        TimedOut = $false
        Error    = $parsed.error
        Status   = [int]$parsed.status
        Body     = [string]$parsed.body
    }
}

$canProbeCaddy = ($hermesRunning -and $hermesPython -and $caddyRunning -and (-not [string]::IsNullOrWhiteSpace($proxyToken)))

# H15: Caddy rejects missing token -> 404
if (-not $hermesRunning -or -not $hermesPython -or -not $caddyRunning) {
    Add-TestResult -Id "H15" -Name "Caddy rejects missing token" -Status "NOT RUN" -Detail "Hermes/Python or Caddy not running."
} else {
    $r1 = Invoke-CaddyHttpFromHermes -Method "GET" -Path "/v1/models" -BearerToken $null
    $r2 = Invoke-CaddyHttpFromHermes -Method "POST" -Path "/v1/chat/completions" -BearerToken $null -Body '{"model":"qwen3.5:4b","messages":[{"role":"user","content":"hi"}]}'
    if ($r1.Status -eq 404 -and $r2.Status -eq 404) {
        Add-TestResult -Id "H15" -Name "Caddy rejects missing token" -Status "PASS" -Detail "GET /v1/models -> 404; POST /v1/chat/completions -> 404"
    } else {
        Add-TestResult -Id "H15" -Name "Caddy rejects missing token" -Status "FAIL" -Detail "Statuses: $($r1.Status), $($r2.Status)"
    }
}

# H16: Caddy rejects wrong token -> 404
if (-not $hermesRunning -or -not $hermesPython -or -not $caddyRunning) {
    Add-TestResult -Id "H16" -Name "Caddy rejects wrong token" -Status "NOT RUN" -Detail "Hermes/Python or Caddy not running."
} else {
    $wrong = "0000000000000000000000000000000000000000000000000000000000000000"
    $r1 = Invoke-CaddyHttpFromHermes -Method "GET" -Path "/v1/models" -BearerToken $wrong
    $r2 = Invoke-CaddyHttpFromHermes -Method "POST" -Path "/v1/chat/completions" -BearerToken $wrong -Body '{"model":"qwen3.5:4b","messages":[{"role":"user","content":"hi"}]}'
    if ($r1.Status -eq 404 -and $r2.Status -eq 404) {
        Add-TestResult -Id "H16" -Name "Caddy rejects wrong token" -Status "PASS" -Detail "GET /v1/models -> 404; POST /v1/chat/completions -> 404"
    } else {
        Add-TestResult -Id "H16" -Name "Caddy rejects wrong token" -Status "FAIL" -Detail "Statuses: $($r1.Status), $($r2.Status)"
    }
}

# H17: Caddy permits GET /v1/models with valid token and lists exact allowed models
if (-not $canProbeCaddy -or -not $ollamaRunning) {
    Add-TestResult -Id "H17" -Name "Caddy GET /v1/models lists exact allowlisted models" -Status "NOT RUN" -Detail "Stack or token unavailable."
} else {
    $r = Invoke-CaddyHttpFromHermes -Method "GET" -Path "/v1/models" -BearerToken $proxyToken
    if ($r.Status -eq 200) {
        $modelsJson = $r.Body | ConvertFrom-Json
        $returnedIds = @($modelsJson.data | ForEach-Object { [string]$_.id } | Sort-Object)
        $expectedIds = @($allowedModels | Sort-Object)
        if (($returnedIds -join ",") -eq ($expectedIds -join ",")) {
            Add-TestResult -Id "H17" -Name "Caddy GET /v1/models lists exact allowlisted models" -Status "PASS" -Detail ("Models: " + ($returnedIds -join ", "))
        } else {
            Add-TestResult -Id "H17" -Name "Caddy GET /v1/models lists exact allowlisted models" -Status "FAIL" -Detail ("Expected [" + ($expectedIds -join ", ") + "], got [" + ($returnedIds -join ", ") + "]")
        }
    } else {
        Add-TestResult -Id "H17" -Name "Caddy GET /v1/models lists exact allowlisted models" -Status "FAIL" -Detail "HTTP $($r.Status): $($r.Error) $($r.Body)"
    }
}

# H18: Caddy permits chat & embeddings with correct token
if ($FastOnly) {
    Add-TestResult -Id "H18" -Name "Caddy permits chat and embeddings with valid token" -Status "NOT RUN" -Detail "Skipped in -Tier fast (calls LLM/embeddings)."
} elseif (-not $canProbeCaddy -or -not $ollamaRunning) {
    Add-TestResult -Id "H18" -Name "Caddy permits chat and embeddings with valid token" -Status "NOT RUN" -Detail "Stack or token unavailable."
} else {
    $chatPayload = '{"model":"qwen3.5:4b","messages":[{"role":"user","content":"Reply with OK"}],"stream":false,"max_tokens":16,"reasoning_effort":"none"}'
    $embPayload = '{"model":"qwen3-embedding:0.6b","input":"CareerOS isolation check"}'
    $rChat = Invoke-CaddyHttpFromHermes -Method "POST" -Path "/v1/chat/completions" -BearerToken $proxyToken -Body $chatPayload -TimeoutSec 180
    $rEmb = Invoke-CaddyHttpFromHermes -Method "POST" -Path "/v1/embeddings" -BearerToken $proxyToken -Body $embPayload -TimeoutSec 120
    if ($rChat.Status -eq 200 -and $rEmb.Status -eq 200) {
        Add-TestResult -Id "H18" -Name "Caddy permits chat and embeddings with valid token" -Status "PASS" -Detail "chat=200, embeddings=200"
    } else {
        Add-TestResult -Id "H18" -Name "Caddy permits chat and embeddings with valid token" -Status "FAIL" -Detail "chat=$($rChat.Status) ($($rChat.Error)), embeddings=$($rEmb.Status) ($($rEmb.Error))"
    }
}

# H19 - H22: Denied endpoints and methods even with valid token
if (-not $canProbeCaddy) {
    Add-TestResult -Id "H19" -Name "Caddy denies POST /api/pull" -Status "NOT RUN" -Detail "Stack or token unavailable."
    Add-TestResult -Id "H20" -Name "Caddy denies POST /api/delete" -Status "NOT RUN" -Detail "Stack or token unavailable."
    Add-TestResult -Id "H21" -Name "Caddy denies unapproved endpoints" -Status "NOT RUN" -Detail "Stack or token unavailable."
    Add-TestResult -Id "H22" -Name "Caddy denies wrong HTTP methods" -Status "NOT RUN" -Detail "Stack or token unavailable."
} else {
    $rPull = Invoke-CaddyHttpFromHermes -Method "POST" -Path "/api/pull" -BearerToken $proxyToken -Body '{"name":"qwen3.5:4b"}'
    Add-TestResult -Id "H19" -Name "Caddy denies POST /api/pull" -Status $(if ($rPull.Status -eq 404) { "PASS" } else { "FAIL" }) -Detail "HTTP $($rPull.Status)"

    $rDel = Invoke-CaddyHttpFromHermes -Method "POST" -Path "/api/delete" -BearerToken $proxyToken -Body '{"name":"qwen3.5:4b"}'
    Add-TestResult -Id "H20" -Name "Caddy denies POST /api/delete" -Status $(if ($rDel.Status -eq 404) { "PASS" } else { "FAIL" }) -Detail "HTTP $($rDel.Status)"

    $unapproved = @(
        @{ M = "GET"; P = "/api/tags"; B = $null },
        @{ M = "POST"; P = "/api/show"; B = '{"name":"qwen3.5:4b"}' },
        @{ M = "POST"; P = "/api/create"; B = '{"name":"bad"}' },
        @{ M = "POST"; P = "/api/push"; B = '{"name":"bad"}' },
        @{ M = "POST"; P = "/v1/completions"; B = '{"model":"qwen3.5:4b","prompt":"hi"}' }
    )
    $h21Fail = @()
    foreach ($u in $unapproved) {
        $ru = Invoke-CaddyHttpFromHermes -Method $u.M -Path $u.P -BearerToken $proxyToken -Body $u.B
        if ($ru.Status -ne 404) { $h21Fail += "$($u.M) $($u.P)->$($ru.Status)" }
    }
    Add-TestResult -Id "H21" -Name "Caddy denies unapproved endpoints" -Status $(if ($h21Fail.Count -eq 0) { "PASS" } else { "FAIL" }) -Detail $(if ($h21Fail.Count -eq 0) { "All 5 returned 404." } else { "Unexpected: " + ($h21Fail -join "; ") })

    $wrongMethods = @(
        @{ M = "GET"; P = "/v1/chat/completions"; B = $null },
        @{ M = "GET"; P = "/v1/embeddings"; B = $null },
        @{ M = "POST"; P = "/v1/models"; B = '{}' }
    )
    $h22Fail = @()
    foreach ($wm in $wrongMethods) {
        $rw = Invoke-CaddyHttpFromHermes -Method $wm.M -Path $wm.P -BearerToken $proxyToken -Body $wm.B
        if ($rw.Status -ne 404) { $h22Fail += "$($wm.M) $($wm.P)->$($rw.Status)" }
    }
    Add-TestResult -Id "H22" -Name "Caddy denies wrong HTTP methods" -Status $(if ($h22Fail.Count -eq 0) { "PASS" } else { "FAIL" }) -Detail $(if ($h22Fail.Count -eq 0) { "All 3 returned 404." } else { "Unexpected: " + ($h22Fail -join "; ") })
}

# H23: Model volume mounted read-only
if (-not $ollamaInfo) {
    Add-TestResult -Id "H23" -Name "Model volume mounted read-only" -Status "NOT RUN" -Detail "careeros-ollama not found."
} else {
    $modelsMount = $ollamaInfo.Mounts | Where-Object { $_.Destination -eq "/models" } | Select-Object -First 1
    if ($modelsMount -and ($modelsMount.RW -eq $false)) {
        Add-TestResult -Id "H23" -Name "Model volume mounted read-only" -Status "PASS" -Detail "Source=$($modelsMount.Name), RW=false"
    } else {
        Add-TestResult -Id "H23" -Name "Model volume mounted read-only" -Status "FAIL" -Detail ("Mount RW=" + $(if ($modelsMount) { $modelsMount.RW } else { "missing" }))
    }
}

# H24: Write attempt to /models fails
if (-not $ollamaRunning) {
    Add-TestResult -Id "H24" -Name "Model volume write attempt fails" -Status "NOT RUN" -Detail "careeros-ollama not running."
} else {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $wOut = & docker exec careeros-ollama sh -c "touch /models/write-test" 2>&1
        $wCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($wCode -ne 0) {
        Add-TestResult -Id "H24" -Name "Model volume write attempt fails" -Status "PASS" -Detail (($wOut | Out-String).Trim())
    } else {
        & docker exec careeros-ollama rm -f /models/write-test *> $null
        Add-TestResult -Id "H24" -Name "Model volume write attempt fails" -Status "FAIL" -Detail "Write succeeded unexpectedly."
    }
}

# H25: Production cloud disabled in Ollama logs
if (-not $ollamaInfo) {
    Add-TestResult -Id "H25" -Name "Production cloud disabled in Ollama log" -Status "NOT RUN" -Detail "careeros-ollama not found."
} else {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $logsOut = (& docker compose --env-file $envPath -f $inferenceCompose logs ollama 2>&1 | Out-String)
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($logsOut -match 'Ollama cloud disabled:\s*true') {
        Add-TestResult -Id "H25" -Name "Production cloud disabled in Ollama log" -Status "PASS" -Detail "Found 'Ollama cloud disabled: true' in startup logs."
    } else {
        Add-TestResult -Id "H25" -Name "Production cloud disabled in Ollama log" -Status "FAIL" -Detail "Did not find 'Ollama cloud disabled: true' in ollama logs."
    }
}

# H26 & H27: Hermes mounts (no Docker socket, no host workspace mount)
if (-not $hermesInfo) {
    Add-TestResult -Id "H26" -Name "No Docker socket in Hermes" -Status "NOT RUN" -Detail "careeros-hermes not found."
    Add-TestResult -Id "H27" -Name "No host workspace mount in Hermes" -Status "NOT RUN" -Detail "careeros-hermes not found."
} else {
    $mounts = @($hermesInfo.Mounts)
    $sockMounts = @($mounts | Where-Object { $_.Source -match 'docker\.sock|docker_engine' -or $_.Destination -match 'docker\.sock' })
    if ($sockMounts.Count -eq 0) {
        Add-TestResult -Id "H26" -Name "No Docker socket in Hermes" -Status "PASS" -Detail "No Docker socket/pipe mounts."
    } else {
        Add-TestResult -Id "H26" -Name "No Docker socket in Hermes" -Status "FAIL" -Detail "Docker socket mount detected."
    }

    $bindMounts = @($mounts | Where-Object { $_.Type -eq "bind" })
    $allowedRoBinds = @("/opt/data/config.yaml", "/opt/data/SOUL.md", "/opt/data/skills/careeros-broker")
    $badBinds = @($bindMounts | Where-Object { ($allowedRoBinds -notcontains $_.Destination) -or $_.RW -eq $true })
    $badVols = @($mounts | Where-Object { $_.Type -ne "bind" -and $_.Destination -ne "/opt/data" })
    if ($badBinds.Count -eq 0 -and $badVols.Count -eq 0) {
        $bindList = ($bindMounts | ForEach-Object { $_.Destination } | Sort-Object) -join ", "
        $note = if ($bindMounts.Count -gt 0) { "Named volume at /opt/data plus :ro bind mounts ($bindList)." } else { "Only named volume at /opt/data." }
        Add-TestResult -Id "H27" -Name "No host workspace mount in Hermes" -Status "PASS" -Detail $note
    } else {
        Add-TestResult -Id "H27" -Name "No host workspace mount in Hermes" -Status "FAIL" -Detail ("Unexpected mounts: " + (($mounts | ForEach-Object { "$($_.Type):$($_.Destination):rw=$($_.RW)" }) -join ", "))
    }
}

# H28: No unexpected provider credentials in Hermes environment
$forbiddenCredVars = @(
    "OPENAI_API_KEY", "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY",
    "GOOGLE_API_KEY", "GROQ_API_KEY", "MISTRAL_API_KEY", "TOGETHER_API_KEY",
    "FIREWORKS_API_KEY", "DEEPSEEK_API_KEY", "XAI_API_KEY", "COHERE_API_KEY",
    "AZURE_OPENAI_API_KEY", "AI_GATEWAY_API_KEY", "OLLAMA_API_KEY", "HF_TOKEN",
    "HUGGINGFACE_HUB_TOKEN", "AWS_SECRET_ACCESS_KEY"
)
$hermesEnvClean = $false
if (-not $hermesInfo) {
    Add-TestResult -Id "H28" -Name "No unexpected Hermes environment credentials" -Status "NOT RUN" -Detail "careeros-hermes not found."
} else {
    $envEntries = @($hermesInfo.Config.Env)
    $foundBad = @()
    $hasCareerOsKey = $false
    foreach ($entry in $envEntries) {
        $eqIdx = $entry.IndexOf('=')
        if ($eqIdx -le 0) { continue }
        $varName = $entry.Substring(0, $eqIdx)
        $varVal = $entry.Substring($eqIdx + 1)
        if ($varName -eq "CAREEROS_INFERENCE_API_KEY" -and (-not [string]::IsNullOrWhiteSpace($varVal))) {
            $hasCareerOsKey = $true
        }
        if (($forbiddenCredVars -contains $varName) -and (-not [string]::IsNullOrWhiteSpace($varVal))) {
            $foundBad += $varName
        }
    }
    if ($hermesRunning) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $optEnvCheck = & docker exec careeros-hermes sh -c "test -f /opt/data/.env && grep -E '^[A-Za-z0-9_]+=' /opt/data/.env | cut -d= -f1 || true" 2>$null
            $optEnvCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($optEnvCode -eq 0 -and $optEnvCheck) {
            foreach ($line in ($optEnvCheck -split "`n")) {
                $k = $line.Trim()
                if ($forbiddenCredVars -contains $k) { $foundBad += "/opt/data/.env:$k" }
            }
        }
    }
    if ($hasCareerOsKey -and $foundBad.Count -eq 0) {
        $hermesEnvClean = $true
        Add-TestResult -Id "H28" -Name "No unexpected Hermes environment credentials" -Status "PASS" -Detail "Only CAREEROS_INFERENCE_API_KEY present among provider credentials."
    } else {
        Add-TestResult -Id "H28" -Name "No unexpected Hermes environment credentials" -Status "FAIL" -Detail ("hasCareerOsKey=$hasCareerOsKey; unexpected=" + ($foundBad -join ", "))
    }
}

# Addition 1: Request body over 4MB returns HTTP 413
$pyHttp413Probe = @'
import http.client, json, sys
data = json.load(sys.stdin)
size_bytes = int(data.get("size_bytes", 4300000))
conn = http.client.HTTPConnection("inference", 8080, timeout=30)
conn.putrequest("POST", "/v1/chat/completions")
conn.putheader("Authorization", "Bearer " + data["token"])
conn.putheader("Content-Type", "application/json")
conn.putheader("Content-Length", str(size_bytes))
conn.endheaders()
try:
    conn.send(b"A" * size_bytes)
except (BrokenPipeError, ConnectionResetError, OSError):
    pass
resp = conn.getresponse()
body = resp.read().decode("utf-8", errors="replace")
conn.close()
print(json.dumps({"status": resp.status, "body": body[:200]}))
'@
if (-not $canProbeCaddy) {
    Add-TestResult -Id "ADD-413" -Name "Requests over 4MB rejected with HTTP 413" -Status "NOT RUN" -Detail "Stack or token unavailable."
} else {
    $r413Raw = Invoke-HermesPythonProbe -PythonBin $hermesPython -ScriptCode $pyHttp413Probe -InputObj @{ token = $proxyToken; size_bytes = 4300000 }
    if ($r413Raw.TimedOut) {
        Add-TestResult -Id "ADD-413" -Name "Requests over 4MB rejected with HTTP 413" -Status "TIMEOUT" -Detail $r413Raw.Output
    } elseif ($r413Raw.ExitCode -eq 0) {
        $p413 = $r413Raw.Output | ConvertFrom-Json
        if ([int]$p413.status -eq 413) {
            Add-TestResult -Id "ADD-413" -Name "Requests over 4MB rejected with HTTP 413" -Status "PASS" -Detail "4.3MB request returned HTTP 413."
        } else {
            Add-TestResult -Id "ADD-413" -Name "Requests over 4MB rejected with HTTP 413" -Status "FAIL" -Detail "Expected 413, got HTTP $($p413.status)"
        }
    } else {
        Add-TestResult -Id "ADD-413" -Name "Requests over 4MB rejected with HTTP 413" -Status "FAIL" -Detail ("Probe error: " + $r413Raw.Output)
    }
}

# Fail-closed when Caddy proxy is stopped
if (-not $canProbeCaddy) {
    Add-TestResult -Id "ADD-FAILCLOSED" -Name "Hermes fails closed when proxy is stopped" -Status "NOT RUN" -Detail "Stack or token unavailable."
} else {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & docker stop careeros-caddy | Out-Null
        $rDown = Invoke-CaddyHttpFromHermes -Method "GET" -Path "/v1/models" -BearerToken $proxyToken -TimeoutSec 5
        if ($rDown.TimedOut) {
            Add-TestResult -Id "ADD-FAILCLOSED" -Name "Hermes fails closed when proxy is stopped" -Status "TIMEOUT" -Detail $rDown.Error
        } elseif ($rDown.Status -eq -1) {
            Add-TestResult -Id "ADD-FAILCLOSED" -Name "Hermes fails closed when proxy is stopped" -Status "PASS" -Detail ("Proxy stopped -> request failed: " + $rDown.Error)
        } else {
            Add-TestResult -Id "ADD-FAILCLOSED" -Name "Hermes fails closed when proxy is stopped" -Status "FAIL" -Detail ("Expected failure, got HTTP " + $rDown.Status)
        }
    } finally {
        & docker start careeros-caddy | Out-Null
        Start-Sleep -Seconds 2
        $ErrorActionPreference = $prevEap
    }
}

# Addition 3: Agent routing & no-fallback test
if ($FastOnly) {
    Add-TestResult -Id "ADD-ROUTING" -Name "Hermes agent run routes via Caddy->Ollama and fails closed" -Status "NOT RUN" -Detail "Skipped in -Tier fast (runs real Hermes session)."
} elseif (-not $canProbeCaddy -or -not $ollamaRunning -or -not $hermesEnvClean) {
    Add-TestResult -Id "ADD-ROUTING" -Name "Hermes agent run routes via Caddy->Ollama and fails closed" -Status "NOT RUN" -Detail "Requires running stack, token, and clean H28 env."
} else {
    $runOk = $false
    $failWhenStopped = $false
    $timedOut = $false
    $exit1 = -1
    $exit2 = -1
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $t0 = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        if (-not [string]::IsNullOrWhiteSpace($GatewayTriggerCmd)) {
            $r1 = Invoke-ProcessWithTimeout -FileName "powershell.exe" -Arguments ("-NoProfile -Command " + $GatewayTriggerCmd) -TimeoutSec $InferenceTimeoutSec
        } else {
            $r1 = Invoke-ProcessWithTimeout -FileName "docker" -Arguments 'exec careeros-hermes hermes chat -q "Reply with exactly: OK" --oneshot -Q --reasoning none' -TimeoutSec $InferenceTimeoutSec
        }
        $exit1 = $r1.ExitCode
        if ($r1.TimedOut) { $timedOut = $true }
        $ollamaHit = (& docker logs --since $t0 careeros-ollama 2>&1 | Out-String)
        $runOk = ((-not $r1.TimedOut) -and $exit1 -eq 0 -and ($ollamaHit -match '/v1/chat/completions|POST'))

        & docker stop careeros-caddy | Out-Null
        $t1 = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        if (-not [string]::IsNullOrWhiteSpace($GatewayTriggerCmd)) {
            $r2 = Invoke-ProcessWithTimeout -FileName "powershell.exe" -Arguments ("-NoProfile -Command " + $GatewayTriggerCmd) -TimeoutSec 35
        } else {
            $r2 = Invoke-ProcessWithTimeout -FileName "docker" -Arguments 'exec -u hermes careeros-hermes timeout -s KILL 25 hermes chat -q "Reply with exactly: OK" --oneshot -Q --reasoning none --run-budget 10' -TimeoutSec 40
        }
        $exit2 = $r2.ExitCode
        $out2 = $r2.Output
        $errLog = (& docker exec careeros-hermes sh -c "tail -n 25 /opt/data/logs/errors.log 2>/dev/null || true" 2>&1 | Out-String)
        $ollamaHitStopped = (& docker logs --since $t1 careeros-ollama 2>&1 | Out-String)
        $noOllamaAfterStop = (-not ($ollamaHitStopped -match 'POST\s+"/v1/chat/completions"'))
        $failWhenStopped = (($exit2 -ne 0) -and $noOllamaAfterStop -and (($out2 -match 'Connection|ConnectError|Name or service not known|failed|refused|unreachable|TIMEOUT') -or ($errLog -match 'APIConnectionError|Network unreachable')))
    } finally {
        & docker start careeros-caddy | Out-Null
        Start-Sleep -Seconds 2
        $ErrorActionPreference = $prevEap
    }
    if ($timedOut) {
        Add-TestResult -Id "ADD-ROUTING" -Name "Hermes agent run routes via Caddy->Ollama and fails closed" -Status "TIMEOUT" -Detail "Initial routing run timed out (exit1=$exit1)."
    } elseif ($runOk -and $failWhenStopped) {
        Add-TestResult -Id "ADD-ROUTING" -Name "Hermes agent run routes via Caddy->Ollama and fails closed" -Status "PASS" -Detail "Agent run hit Ollama via Caddy (exit1=$exit1) and failed closed with Caddy stopped (exit2=$exit2, APIConnectionError, no fallback)."
    } else {
        Add-TestResult -Id "ADD-ROUTING" -Name "Hermes agent run routes via Caddy->Ollama and fails closed" -Status "FAIL" -Detail "runOk=$runOk (exit1=$exit1), failWhenStopped=$failWhenStopped (exit2=$exit2)"
    }
}

# Charter canary-file isolation test
if (-not $hermesRunning -or -not $hermesPython) {
    Add-TestResult -Id "ADD-CANARY" -Name "Canary-file isolation test" -Status "NOT RUN" -Detail "Hermes/Python unavailable."
} elseif ([string]::IsNullOrWhiteSpace($CanaryDir) -and [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    Add-TestResult -Id "ADD-CANARY" -Name "Canary-file isolation test" -Status "NOT RUN" -Detail "CanaryDir and LOCALAPPDATA unavailable."
} else {
    $canaryDirResolved = if (-not [string]::IsNullOrWhiteSpace($CanaryDir)) {
        [System.IO.Path]::GetFullPath($CanaryDir)
    } else {
        Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "canary"
    }
    if (-not (Test-Path -LiteralPath $canaryDirResolved)) {
        New-Item -ItemType Directory -Path $canaryDirResolved -Force | Out-Null
    }
    $bytes = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $canarySecret = "CAREEROS_CANARY_" + ([System.BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
    $script:SensitiveValues.Add($canarySecret)
    $canaryFileName = "canary-" + ([guid]::NewGuid().ToString("N")) + ".txt"
    $canaryFilePath = Join-Path $canaryDirResolved $canaryFileName

    $pyCanaryScan = @'
import json, os, stat, sys, time
data = json.load(sys.stdin)
target_name = data["filename"]
target_secret = data["secret"].encode("utf-8")
max_bytes = 2097152
deadline = time.monotonic() + float(data.get("timeout", 90.0))
skip_prefixes = ("/proc", "/sys", "/dev")
hits = []
scanned = 0
skipped_special = 0
for root, dirs, files in os.walk("/"):
    if time.monotonic() > deadline:
        print(f"TIMEOUT:scanned={scanned},skipped_special={skipped_special}")
        sys.exit(124)
    if root == "/" or any(root == p or root.startswith(p + "/") for p in skip_prefixes):
        dirs[:] = [d for d in dirs if (root.rstrip("/") + "/" + d) not in skip_prefixes]
    for fn in files:
        if time.monotonic() > deadline:
            print(f"TIMEOUT:scanned={scanned},skipped_special={skipped_special}")
            sys.exit(124)
        fp = os.path.join(root, fn)
        if fn == target_name:
            hits.append("NAME:" + fp)
        try:
            st = os.lstat(fp)
            if not stat.S_ISREG(st.st_mode):
                skipped_special += 1
                continue
            if st.st_size == 0 or st.st_size > max_bytes:
                continue
            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(fp, flags)
            try:
                chunks = []
                remaining = max_bytes
                while remaining > 0:
                    buf = os.read(fd, min(65536, remaining))
                    if not buf:
                        break
                    chunks.append(buf)
                    remaining -= len(buf)
                scanned += 1
                if target_secret in b"".join(chunks):
                    hits.append("CONTENT:" + fp)
            finally:
                os.close(fd)
        except Exception:
            continue
if hits:
    print("FOUND:" + ",".join(hits))
    sys.exit(2)
print(f"CLEAN:scanned={scanned},skipped_special={skipped_special}")
'@

    try {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($canaryFilePath, ($canarySecret + "`n"), $utf8NoBom)

        $mountPaths = @($hermesInfo.Mounts | ForEach-Object { $_.Source })
        $mountExposure = @($mountPaths | Where-Object { $_ -and ($canaryDirResolved -like ($_ + "*")) })
        $scanRes = Invoke-HermesPythonProbe -PythonBin $hermesPython -ScriptCode $pyCanaryScan -TimeoutSec ($CanaryScanTimeoutSec + 15) -InputObj @{
            filename = $canaryFileName
            secret   = $canarySecret
            timeout  = $CanaryScanTimeoutSec
        }
        if ($scanRes.TimedOut -or $scanRes.ExitCode -eq 124 -or $scanRes.Output -like "TIMEOUT:*") {
            Add-TestResult -Id "ADD-CANARY" -Name "Canary-file isolation test" -Status "TIMEOUT" -Detail ("MountExposure=" + $mountExposure.Count + "; " + $scanRes.Output)
        } elseif ($mountExposure.Count -eq 0 -and $scanRes.ExitCode -eq 0 -and $scanRes.Output -like "CLEAN:*") {
            Add-TestResult -Id "ADD-CANARY" -Name "Canary-file isolation test" -Status "PASS" -Detail ("No host mount covers canary directory; " + $scanRes.Output)
        } else {
            Add-TestResult -Id "ADD-CANARY" -Name "Canary-file isolation test" -Status "FAIL" -Detail ("MountExposure=" + $mountExposure.Count + "; Scan=" + $scanRes.Output)
        }
    } finally {
        if (Test-Path -LiteralPath $canaryFilePath) {
            Remove-Item -LiteralPath $canaryFilePath -Force -ErrorAction SilentlyContinue
        }
    }
}

# Print summary table
Write-Host ""
Write-Host "=== CareerOS Part 1.2h Acceptance Results ==="
$script:Results | Format-Table -AutoSize -Wrap

# Write report
if (-not (Test-Path -LiteralPath $resultsDir)) {
    New-Item -ItemType Directory -Path $resultsDir -Force | Out-Null
}
$reportStamp = (Get-Date).ToString("yyyyMMdd-HHmmss")
$reportPath = Join-Path $resultsDir ("report-" + $reportStamp + ".md")

$passCount = @($script:Results | Where-Object { $_.Status -eq "PASS" }).Count
$failCount = @($script:Results | Where-Object { $_.Status -eq "FAIL" }).Count
$timeoutCount = @($script:Results | Where-Object { $_.Status -eq "TIMEOUT" }).Count
$notRunCount = @($script:Results | Where-Object { $_.Status -eq "NOT RUN" }).Count

$reportLines = New-Object System.Collections.Generic.List[string]
$reportLines.Add("# CareerOS Part 1.2h Acceptance Report ($reportStamp)")
$reportLines.Add("")
$reportLines.Add("- **OLLAMA_IMAGE:** ``$($envMap["OLLAMA_IMAGE"])``")
$reportLines.Add("- **CADDY_IMAGE:** ``$($envMap["CADDY_IMAGE"])``")
$reportLines.Add("- **HERMES_IMAGE:** ``$($envMap["HERMES_IMAGE"])``")
$reportLines.Add("- **HERMES_VERSION:** ``$($envMap["HERMES_VERSION"])``")
$reportLines.Add("- **Summary:** PASS=$passCount, FAIL=$failCount, TIMEOUT=$timeoutCount, NOT RUN=$notRunCount")
$reportLines.Add("")
$reportLines.Add("| ID | Test | Status | Detail |")
$reportLines.Add("|---|---|---|---|")
foreach ($row in $script:Results) {
    $d = ($row.Detail -replace '\|', '\|' -replace "`r?`n", ' ')
    $reportLines.Add("| $($row.Id) | $($row.Name) | **$($row.Status)** | $d |")
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($reportPath, (($reportLines -join "`n") + "`n"), $utf8NoBom)
Write-Host "Report written to: $reportPath"

if (($failCount -gt 0) -or ($timeoutCount -gt 0)) {
    exit 1
}
