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
    $reason = "Refusing to run 09-gmail-phaseC: -SecretsDir ('$SecretsDir') is not under .tmp. Pass -AllowSyntheticWrites only on disposable mock data."
    Write-Host $reason
    $rows.Add([pscustomobject]@{ Id = "2C-GUARD"; Name = "Mock-only safety guard"; Status = "NOT RUN"; Detail = $reason })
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

$agentTok = ([System.IO.File]::ReadAllText((Join-Path $SecretsDir "hermes_broker_token.txt"))).Trim()
$consoleTok = ([System.IO.File]::ReadAllText((Join-Path $SecretsDir "console_broker_token.txt"))).Trim()
$hmacKey = ([System.IO.File]::ReadAllText((Join-Path $SecretsDir "executor_hmac_key.txt"))).Trim()
$dummyPass = ([System.IO.File]::ReadAllText((Join-Path $SecretsDir "dummy-console-passphrase.txt"))).Trim()

# 2.6-EXECUTOR-HMAC-AND-ISOLATION: tampered/unsigned orders refused; broker has no internet
$execProbe = Invoke-PyIn -Container "careeros-broker" -PyBin "python3" -Code @'
import hashlib, hmac, json, socket, sys, urllib.error, urllib.request
from datetime import datetime, timedelta, timezone
d = json.load(sys.stdin)
URL = "http://gmail-executor:8095/v1/execute/send"
def post(obj):
    req = urllib.request.Request(URL, data=json.dumps(obj).encode(), method="POST", headers={"Content-Type":"application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r: return r.status
    except urllib.error.HTTPError as e: return e.code
bsha = hashlib.sha256(b"B").hexdigest()
payload = {"from":"me@test.example","to":"me@test.example","cc":"","bcc":"","reply_to":"","subject":"T","body":"B","body_sha256":bsha,"in_reply_to":"","references":"","thread_id":""}
env = {"action_type":"send_email","attachments":[],"content":payload,"target_destination":"me@test.example"}
ah = hashlib.sha256(json.dumps(env, sort_keys=True, separators=(",",":")).encode()).hexdigest()
exp = (datetime.now(timezone.utc)+timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
order = {"action_hash":ah,"action_id":"act-h","execution_id":"ex-h1","expires_at":exp,"payload":payload,"target_destination":"me@test.example"}
sig = hmac.new(d["key"].encode(), json.dumps(order, sort_keys=True, separators=(",",":")).encode(), hashlib.sha256).hexdigest()
unsigned_403 = post({"order": order, "signature": "0"*64})
tamper_body = post({"order": {**order, "payload": {**payload, "body": "EVIL"}}, "signature": sig})
tamper_bcc = post({"order": {**order, "payload": {**payload, "bcc": "evil@bad"}}, "signature": sig})
inet = "OK"
try:
    with socket.create_connection(("1.1.1.1", 443), timeout=2): pass
except Exception: inet = "BLOCKED"
print(json.dumps({"unsigned": unsigned_403, "tamper_body": tamper_body, "tamper_bcc": tamper_bcc, "broker_inet": inet}))
'@ -InputObj @{ key = $hmacKey }
$el = Last-Json $execProbe.Out
$ej = if ($el) { $el | ConvertFrom-Json } else { $null }
Add-Row "2.6-EXECUTOR-HMAC-AND-ISOLATION" "Executor refuses unsigned/tampered HMAC orders; broker has no internet" $(if ($ej -and $ej.unsigned -eq 403 -and $ej.tamper_body -eq 403 -and $ej.tamper_bcc -eq 403 -and $ej.broker_inet -eq "BLOCKED") { "PASS" } else { "FAIL" }) $el

# 2.6-SEND-POLICY: missing approval rejected; outbound attachments rejected (v1 text-only)
$recProbe = Invoke-PyIn -Container "careeros-broker" -PyBin "python3" -Code @'
import json, sys, urllib.error, urllib.request, uuid
d = json.load(sys.stdin)
def call(base, tok, method, path, body=None):
    hdr = {"Authorization":"Bearer "+tok}
    data = json.dumps(body).encode() if body is not None else None
    if data: hdr["Content-Type"] = "application/json"
    req = urllib.request.Request(base+path, data=data, method=method, headers=hdr)
    try:
        with urllib.request.urlopen(req, timeout=15) as r: return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read().decode())
_, p = call("http://broker-agent:8001", d["agent"], "POST", "/v1/actions/propose", {
    "idempotency_key": f"unapp-{uuid.uuid4().hex[:8]}",
    "action_type": "send_email",
    "target_destination": "me@test.example",
    "content": {"from":"me@test.example","to":"me@test.example","subject":"Unapproved","body":"Hello","thread_id":"thr-001"},
    "provenance": "email:msg-interview-001"
})
no_appr_st, _ = call("http://broker-console:8002", d["console"], "POST", f"/v1/console/actions/{p['action_id']}/execute", {"approval_id":"missing-approval-id"})
att_st, _ = call("http://broker-agent:8001", d["agent"], "POST", "/v1/actions/propose", {
    "idempotency_key": f"att-{uuid.uuid4().hex[:8]}", "action_type":"send_email", "target_destination":"me@test.example",
    "content":{"from":"me@test.example","to":"me@test.example","subject":"A","body":"B"},
    "provenance":"email:1", "attachments":[{"name":"x.pdf","size_bytes":5,"sha256":"1"*64}]
})
print(json.dumps({"no_appr": no_appr_st, "att_rejected": att_st}))
'@ -InputObj @{ agent = $agentTok; console = $consoleTok }
$rcl = Last-Json $recProbe.Out
$rcj = if ($rcl) { $rcl | ConvertFrom-Json } else { $null }
Add-Row "2.6-SEND-POLICY" "send_email rejects missing approval (403) and outbound attachments (422)" $(if ($rcj -and ($rcj.no_appr -in @(403, 409)) -and ($rcj.att_rejected -eq 422)) { "PASS" } else { "FAIL" }) $rcl

# 2.7-DASHBOARD-ISOLATION
$pyDash = @'
import json, sys, urllib.error, urllib.parse, urllib.request
d = json.load(sys.stdin)
BASE = d["base"]
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None
op = urllib.request.build_opener(NoRedir)
try:
    r = op.open(urllib.request.Request(BASE+"/login", data=urllib.parse.urlencode({"passphrase":d["pass"]}).encode(), method="POST", headers={"Content-Type":"application/x-www-form-urlencoded"}), timeout=10)
    sc = r.headers.get("Set-Cookie","")
except urllib.error.HTTPError as e:
    sc = e.headers.get("Set-Cookie","")
ck = sc.split(";", 1)[0]
def getp(p):
    r = op.open(urllib.request.Request(BASE+p, headers={"Cookie":ck}), timeout=10)
    return r.status, r.headers.get("Content-Security-Policy",""), r.read().decode("utf-8","replace")
sa, cspa, ha = getp("/approvals")
si, cspi, hi = getp("/inbox")
ss, csps, hs = getp("/sync-health")
print(json.dumps({
    "approvals_200": sa, "inbox_200": si, "sync_200": ss,
    "approvals_script_none": ("script-src 'none'" in cspa and "default-src 'none'" in cspa),
    "inbox_no_approve_form": ("/decide" not in hi and "/execute" not in hi),
    "untrusted_warning_present": ("untrusted email" in ha.lower()),
    "no_raw_script": ("<script>" not in ha and "<script>" not in hi and "<script>" not in hs),
}, sort_keys=True))
'@
$bD = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pyDash))
$dRaw = (@{ base = "http://127.0.0.1:8787"; pass = $dummyPass } | ConvertTo-Json -Compress) | & python -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $bD 2>&1
$dl = Last-Json (($dRaw | Out-String).Trim())
$dj = if ($dl) { $dl | ConvertFrom-Json } else { $null }
$dOk = ($dj -and $dj.approvals_200 -eq 200 -and $dj.inbox_200 -eq 200 -and $dj.sync_200 -eq 200 -and
        $dj.approvals_script_none -and $dj.inbox_no_approve_form -and $dj.untrusted_warning_present -and $dj.no_raw_script)
Add-Row "2.7-DASHBOARD-ISOLATION" "Approvals keeps script-src 'none' + untrusted warning; /inbox read-only; no raw <script>" $(if ($dOk) { "PASS" } else { "FAIL" }) $dl

# 2.6-E2E-RECONCILE-AUDIT:
# 1) Header preserved + Message-ID rewritten -> header_and_content -> confirmed_sent (succeeded)
# 2) Header stripped + Message-ID rewritten -> content_hash_window -> confirmed_sent (succeeded)
# 3) Duplicate identical sends in window (header stripped) -> ambiguous_multiple -> uncertain (NEVER silent retry!)
$pySetCfg = 'import json,requests,sys; requests.post("http://mock-gmail:8099/mock/configure", json=json.load(sys.stdin), timeout=5); print("OK")'
$pyOne = @'
import json, sys, urllib.request, uuid
d = json.load(sys.stdin)
def call(base, tok, method, path, body=None):
    hdr = {"Authorization":"Bearer "+tok}
    data = json.dumps(body).encode() if body is not None else None
    if data: hdr["Content-Type"] = "application/json"
    with urllib.request.urlopen(urllib.request.Request(base+path, data=data, method=method, headers=hdr), timeout=20) as r:
        return r.status, json.loads(r.read().decode())
_, p = call("http://broker-agent:8001", d["agent"], "POST", "/v1/actions/propose", {
    "idempotency_key": f"e2e-{d['tag']}-{uuid.uuid4().hex[:8]}",
    "action_type": "send_email",
    "target_destination": "me@test.example",
    "content": {"from":"me@test.example","to":"me@test.example","subject":d["subj"],"body":d["body"],"thread_id":"thr-001"},
    "provenance": "email:msg-interview-001"
})
_, ap = call("http://broker-console:8002", d["console"], "POST", f"/v1/console/actions/{p['action_id']}/decide", {"decision":"approved","action_hash":p["action_hash"]})
_, ex = call("http://broker-console:8002", d["console"], "POST", f"/v1/console/actions/{p['action_id']}/execute", {"approval_id":ap["approval_id"],"mock_mode":"timeout_after_send"})
print(json.dumps({"action_id": p["action_id"], "initial_state": ex["state"]}))
'@
$tagN = [guid]::NewGuid().ToString("N").Substring(0,8)
$null = Invoke-PyIn -Container "careeros-gmail-connector" -PyBin "/usr/local/bin/python3" -Code $pySetCfg -InputObj @{ message_id_mode = "rewritten"; custom_header_mode = "preserved" }
$o1 = (Last-Json (Invoke-PyIn -Container "careeros-broker" -PyBin "python3" -Code $pyOne -InputObj @{ agent=$agentTok; console=$consoleTok; tag="hdr"; subj="HdrTest $tagN"; body="Unique body H $tagN" }).Out) | ConvertFrom-Json

$null = Invoke-PyIn -Container "careeros-gmail-connector" -PyBin "/usr/local/bin/python3" -Code $pySetCfg -InputObj @{ message_id_mode = "rewritten"; custom_header_mode = "stripped" }
$o2 = (Last-Json (Invoke-PyIn -Container "careeros-broker" -PyBin "python3" -Code $pyOne -InputObj @{ agent=$agentTok; console=$consoleTok; tag="hash"; subj="HashTest $tagN"; body="Unique body W $tagN" }).Out) | ConvertFrom-Json

# Duplicate identical sends in the same window -> ambiguous -> MUST stay uncertain!
$dupSubj = "DupTest $tagN"
$dupBody = "Identical body D $tagN"
$o3a = (Last-Json (Invoke-PyIn -Container "careeros-broker" -PyBin "python3" -Code $pyOne -InputObj @{ agent=$agentTok; console=$consoleTok; tag="dupA"; subj=$dupSubj; body=$dupBody }).Out) | ConvertFrom-Json
$o3b = (Last-Json (Invoke-PyIn -Container "careeros-broker" -PyBin "python3" -Code $pyOne -InputObj @{ agent=$agentTok; console=$consoleTok; tag="dupB"; subj=$dupSubj; body=$dupBody }).Out) | ConvertFrom-Json

$null = & docker exec careeros-gmail-connector /usr/local/bin/python3 /app/connector.py --once --skip-worker 2>&1
$null = Invoke-PyIn -Container "careeros-gmail-connector" -PyBin "/usr/local/bin/python3" -Code $pySetCfg -InputObj @{ message_id_mode = "rewritten"; custom_header_mode = "preserved" }

$verRaw = (& docker exec careeros-broker python3 /app/cli.py verify-audit 2>&1 | Out-String).Trim()
$verJ = $verRaw | ConvertFrom-Json
$recCheck = Invoke-PyIn -Container "careeros-broker" -PyBin "python3" -Code @'
import json, sqlite3, sys
d = json.load(sys.stdin)
c = sqlite3.connect("/data/careeros.db")
out = {}
for k, aid in d.items():
    st = c.execute("SELECT status FROM proposed_actions WHERE action_id=?", (aid,)).fetchone()[0]
    rs = c.execute("SELECT state, match_mode FROM sent_message_reconciliation WHERE action_id=?", (aid,)).fetchone()
    out[k] = {"status": st, "rec": list(rs) if rs else None}
print(json.dumps(out))
'@ -InputObj @{ hdr = $o1.action_id; hash = $o2.action_id; dupA = $o3a.action_id; dupB = $o3b.action_id }
$rcl2 = Last-Json $recCheck.Out
$rcj2 = if ($rcl2) { $rcl2 | ConvertFrom-Json } else { $null }
$e2eOk = ($verJ.valid -eq $true -and $rcj2 -and
          $rcj2.hdr.status -eq "succeeded" -and $rcj2.hdr.rec[1] -eq "header_and_content" -and
          $rcj2.hash.status -eq "succeeded" -and $rcj2.hash.rec[1] -eq "content_hash_window" -and
          $rcj2.dupA.status -eq "uncertain" -and $rcj2.dupA.rec[1] -eq "ambiguous_multiple" -and
          $rcj2.dupB.status -eq "uncertain" -and $rcj2.dupB.rec[1] -eq "ambiguous_multiple")
Add-Row "2.6-E2E-RECONCILE-AUDIT" "Header+hash, stripped-header hash fallback, duplicate->uncertain, audit valid" $(if ($e2eOk) { "PASS" } else { "FAIL" }) "rec=$rcl2; audit=$verRaw"

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($ResultJsonPath, ($rows | ConvertTo-Json -Depth 4), $utf8NoBom)
exit $(if (@($rows | Where-Object { $_.Status -in @("FAIL", "TIMEOUT") }).Count -eq 0) { 0 } else { 1 })
