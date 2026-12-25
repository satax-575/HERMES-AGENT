<#
.SYNOPSIS
Live verification script for Gmail API against a THROWAWAY test account (run by USER ONLY).

.DESCRIPTION
Refuses to run unless -TestAccountConfirmed is explicitly passed.
Checks:
  1. LIVE-SQUID: Squid reaches oauth2.googleapis.com:443 and gmail.googleapis.com:443 (blocks others).
  2. LIVE-RO-SCOPE: Read-only token lists (200) and cannot send (403).
  3. LIVE-SEND-SCOPE: Send-only token cannot list (403) and sends ONE test email to -TestAddress
     with custom header X-CareerOS-Action and a test Message-ID.
  4. LIVE-MSGID (informational): records whether Gmail preserved or rewrote Message-ID.
  5. LIVE-HEADER: checks whether Gmail preserved custom header X-CareerOS-Action verbatim.
  6. LIVE-FALLBACK: finds sent message via time window + recipient + subject + normalized-body SHA-256.
Writes a redacted, untruncated report to tests/part2/live/results/ (gitignored) and prints full details.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [switch]$TestAccountConfirmed,
    [string]$TestAddress = "",
    [string]$SecretsDir = ""
)

$ErrorActionPreference = 'Continue'

if (-not $TestAccountConfirmed) {
    Write-Host "REFUSED: pass -TestAccountConfirmed only when using a dedicated throwaway Gmail test account."
    exit 2
}
if ([string]::IsNullOrWhiteSpace($TestAddress) -or ($TestAddress -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$')) {
    Write-Host "REFUSED: supply a valid -TestAddress (the throwaway account's own email address)."
    exit 2
}

$repoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
$resultsDir = Join-Path $PSScriptRoot "results"
if (-not (Test-Path -LiteralPath $resultsDir)) {
    New-Item -ItemType Directory -Path $resultsDir -Force | Out-Null
}

$resolvedSecretsDir = if (-not [string]::IsNullOrWhiteSpace($SecretsDir)) {
    [System.IO.Path]::GetFullPath($SecretsDir)
} else {
    Join-Path (Join-Path $env:LOCALAPPDATA "CareerOS") "secrets"
}

$redactList = New-Object System.Collections.Generic.List[string]
foreach ($sf in @("gmail_readonly_token.json", "gmail_send_token.json", "google_oauth_client.json")) {
    $fp = Join-Path $resolvedSecretsDir $sf
    if (Test-Path -LiteralPath $fp) {
        try {
            $oj = Get-Content -LiteralPath $fp -Raw | ConvertFrom-Json
            foreach ($v in @($oj.refresh_token, $oj.installed.client_secret)) {
                if ($v -and ([string]$v).Length -ge 8) { $redactList.Add([string]$v) }
            }
        } catch {}
    }
}

function Protect-Text([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    $out = $Text
    foreach ($s in $redactList) { $out = $out.Replace($s, "[REDACTED]") }
    $out = $out -replace 'ya29\.[0-9A-Za-z\-_]{12,}', '[REDACTED_ACCESS_TOK]'
    $out = $out -replace '1//[0-9A-Za-z\-_]{12,}', '[REDACTED_REFRESH_TOK]'
    return $out
}

$rows = New-Object System.Collections.Generic.List[psobject]
function Add-Row([string]$Id, [string]$Name, [string]$Status, [string]$Detail) {
    $rows.Add([pscustomobject]@{ Id = $Id; Name = $Name; Status = $Status; Detail = (Protect-Text $Detail) })
}

function Invoke-PyIn {
    param([string]$Container, [string]$Code, [hashtable]$InputObj = @{})
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Code.Replace("`r`n", "`n")))
    $inJson = ($InputObj | ConvertTo-Json -Compress -Depth 6)
    $raw = $inJson | & docker exec -i $Container /usr/local/bin/python3 -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $b64 2>&1
    return @{ Exit = $LASTEXITCODE; Out = (Protect-Text (($raw | Out-String).Trim())) }
}

# 1. Squid allowlist check
$pySquid = @'
import json, os, socket
proxy = os.environ.get("HTTPS_PROXY", "http://egress-proxy:3128")
ph, pp = proxy.replace("http://", "").split(":")
def connect_status(host, port):
    s = socket.create_connection((ph, int(pp)), timeout=8)
    s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    resp = s.recv(512).decode("latin1", errors="replace").split("\r\n", 1)[0]
    s.close()
    return resp
print(json.dumps({
    "oauth2": connect_status("oauth2.googleapis.com", 443),
    "gmail": connect_status("gmail.googleapis.com", 443),
    "www_google": connect_status("www.googleapis.com", 443),
    "example": connect_status("example.com", 443),
}, sort_keys=True))
'@
$sq = Invoke-PyIn -Container "careeros-gmail-connector" -Code $pySquid
$sqLine = ($sq.Out -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
$sqj = if ($sqLine) { $sqLine | ConvertFrom-Json } else { $null }
$sqOk = ($sqj -and $sqj.oauth2 -match '200' -and $sqj.gmail -match '200' -and $sqj.www_google -match '403' -and $sqj.example -match '403')
Add-Row "LIVE-SQUID" "Squid allows oauth2/gmail:443 and blocks www.googleapis.com/example.com" $(if ($sqOk) { "PASS" } else { "FAIL" }) $sqLine

# 2. Read-only token scope check
$pyRo = @'
import base64, json, os, requests
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request
client = json.load(open("/run/secrets/google_oauth_client.json", encoding="utf-8"))["installed"]
tok = json.load(open("/run/secrets/gmail_readonly_token.json", encoding="utf-8"))
creds = Credentials(
    token=None, refresh_token=tok["refresh_token"], token_uri=tok.get("token_uri", "https://oauth2.googleapis.com/token"),
    client_id=client["client_id"], client_secret=client["client_secret"], scopes=[tok["scope"]]
)
sess = requests.Session()
sess.proxies = {"https": os.environ.get("HTTPS_PROXY", "http://egress-proxy:3128")}
creds.refresh(Request(session=sess))
hdr = {"Authorization": "Bearer " + creds.token}
r_list = sess.get("https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=1", headers=hdr, timeout=20)
raw = base64.urlsafe_b64encode(b"To: nobody@example.com\r\nSubject: scope-test\r\n\r\ntest").decode()
r_send = sess.post("https://gmail.googleapis.com/gmail/v1/users/me/messages/send", headers=hdr, json={"raw": raw}, timeout=20)
print(json.dumps({"list_status": r_list.status_code, "send_status": r_send.status_code}))
'@
$ro = Invoke-PyIn -Container "careeros-gmail-connector" -Code $pyRo
$roLine = ($ro.Out -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
$roj = if ($roLine) { $roLine | ConvertFrom-Json } else { $null }
Add-Row "LIVE-RO-SCOPE" "Read-only token lists (200) and cannot send (403)" $(if ($roj -and $roj.list_status -eq 200 -and $roj.send_status -eq 403) { "PASS" } else { "FAIL" }) $roLine

# 3. Send-only token scope check + single send with X-CareerOS-Action header
$nonce = [guid]::NewGuid().ToString("N")
$actionId = "live-action-$nonce"
$msgId = "<careeros-live-$nonce@local.careeros>"
$subject = "CareerOS Live Reconciliation Test $nonce"
$bodyText = "Synthetic live test email from CareerOS ($nonce). Safe to delete."
$startEpoch = [int][double]::Parse((Get-Date -Date (Get-Date).ToUniversalTime() -UFormat %s)) - 60

$pySend = @'
import base64, hashlib, json, os, sys, requests
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request
d = json.load(sys.stdin)
client = json.load(open("/run/secrets/google_oauth_client.json", encoding="utf-8"))["installed"]
tok = json.load(open("/run/secrets/gmail_send_token.json", encoding="utf-8"))
creds = Credentials(
    token=None, refresh_token=tok["refresh_token"], token_uri=tok.get("token_uri", "https://oauth2.googleapis.com/token"),
    client_id=client["client_id"], client_secret=client["client_secret"], scopes=[tok["scope"]]
)
sess = requests.Session()
sess.proxies = {"https": os.environ.get("HTTPS_PROXY", "http://egress-proxy:3128")}
creds.refresh(Request(session=sess))
hdr = {"Authorization": "Bearer " + creds.token}
r_list = sess.get("https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=1", headers=hdr, timeout=20)
mime = (
    f"From: {d['addr']}\r\n"
    f"To: {d['addr']}\r\n"
    f"Subject: {d['subject']}\r\n"
    f"Message-ID: {d['msgid']}\r\n"
    f"X-CareerOS-Action: {d['action_id']}\r\n"
    f"MIME-Version: 1.0\r\n"
    f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
    f"{d['body']}\r\n"
)
raw = base64.urlsafe_b64encode(mime.encode("utf-8")).decode("ascii")
r_send = sess.post("https://gmail.googleapis.com/gmail/v1/users/me/messages/send", headers=hdr, json={"raw": raw}, timeout=20)
sent_id = r_send.json().get("id") if r_send.status_code == 200 else None
print(json.dumps({"list_status": r_list.status_code, "send_status": r_send.status_code, "sent_id": sent_id}))
'@
$sn = Invoke-PyIn -Container "careeros-gmail-executor" -Code $pySend -InputObj @{ addr = $TestAddress; msgid = $msgId; action_id = $actionId; subject = $subject; body = $bodyText }
$snLine = ($sn.Out -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
$snj = if ($snLine) { $snLine | ConvertFrom-Json } else { $null }
Add-Row "LIVE-SEND-SCOPE" "Send-only token cannot list (403) and sends once to self (200)" $(if ($snj -and $snj.list_status -eq 403 -and $snj.send_status -eq 200) { "PASS" } else { "FAIL" }) $snLine

# 4. Read-only inspection: Message-ID (informational), X-CareerOS-Action header, and window+hash fallback
Start-Sleep -Seconds 5
$pyCheck = @'
import base64, hashlib, json, os, re, sys, requests
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request
d = json.load(sys.stdin)
def norm_sha(body):
    s = (body or "").replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256("\n".join(ln.rstrip() for ln in s.split("\n")).strip().encode("utf-8")).hexdigest()
def extract_plain(p):
    mime = (p.get("mimeType") or "").lower()
    data = (p.get("body") or {}).get("data") or ""
    if data and mime in ("text/plain", ""):
        pad = "=" * ((4 - len(data) % 4) % 4)
        return base64.urlsafe_b64decode(data + pad).decode("utf-8", errors="replace")
    for ch in p.get("parts") or []:
        t = extract_plain(ch)
        if t: return t
    return ""
client = json.load(open("/run/secrets/google_oauth_client.json", encoding="utf-8"))["installed"]
tok = json.load(open("/run/secrets/gmail_readonly_token.json", encoding="utf-8"))
creds = Credentials(
    token=None, refresh_token=tok["refresh_token"], token_uri=tok.get("token_uri", "https://oauth2.googleapis.com/token"),
    client_id=client["client_id"], client_secret=client["client_secret"], scopes=[tok["scope"]]
)
sess = requests.Session()
sess.proxies = {"https": os.environ.get("HTTPS_PROXY", "http://egress-proxy:3128")}
creds.refresh(Request(session=sess))
hdr = {"Authorization": "Bearer " + creds.token}

# Check sent message directly by id (for Message-ID + custom header check)
got_msgid = ""
got_action_hdr = ""
if d.get("sent_id"):
    g = sess.get(f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{d['sent_id']}", headers=hdr, params={"format": "full"}, timeout=20)
    if g.status_code == 200:
        for h in g.json().get("payload", {}).get("headers", []):
            hn = (h.get("name") or "").lower()
            if hn == "message-id": got_msgid = (h.get("value") or "").strip()
            if hn == "x-careeros-action": got_action_hdr = (h.get("value") or "").strip()

# Window + recipient + subject + normalized body SHA-256 search
expected_sha = norm_sha(d["body"])
r = sess.get("https://gmail.googleapis.com/gmail/v1/users/me/messages", headers=hdr, params={"q": f"in:sent to:{d['addr']} after:{d['after_epoch']}", "maxResults": 30}, timeout=20)
cands = r.json().get("messages", []) if r.status_code == 200 else []
matches = []
for cm in cands:
    gm = sess.get(f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{cm['id']}", headers=hdr, params={"format": "full"}, timeout=20)
    if gm.status_code != 200: continue
    pl = gm.json().get("payload", {})
    hs = {(h.get("name") or "").lower(): (h.get("value") or "") for h in pl.get("headers", [])}
    bsha = norm_sha(extract_plain(pl))
    if d["addr"].lower() in hs.get("to", "").lower() and hs.get("subject", "").strip() == d["subject"].strip() and bsha == expected_sha:
        matches.append(cm["id"])

print(json.dumps({
    "msgid_mode": "preserved" if (got_msgid == d["msgid"]) else "rewritten",
    "sent_msgid": d["msgid"],
    "got_msgid": got_msgid,
    "header_preserved": (got_action_hdr == d["action_id"]),
    "got_action_header": got_action_hdr,
    "search_status": r.status_code,
    "candidate_count": len(cands),
    "fallback_match_count": len(matches),
    "expected_body_sha256": expected_sha,
}, sort_keys=True))
'@
$ck = Invoke-PyIn -Container "careeros-gmail-connector" -Code $pyCheck -InputObj @{
    sent_id = $(if ($snj) { $snj.sent_id } else { "" })
    msgid = $msgId
    action_id = $actionId
    addr = $TestAddress
    subject = $subject
    body = $bodyText
    after_epoch = $startEpoch
}
$ckLine = ($ck.Out -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
$ckj = if ($ckLine) { $ckLine | ConvertFrom-Json } else { $null }

Add-Row "LIVE-MSGID" "Informational: Message-ID preserved or rewritten by Gmail" $(if ($ckj) { "INFO" } else { "FAIL" }) $(if ($ckj) { "mode=$($ckj.msgid_mode) sent=$($ckj.sent_msgid) got=$($ckj.got_msgid)" } else { $ck.Out })
Add-Row "LIVE-HEADER" "Custom header X-CareerOS-Action preserved verbatim" $(if ($ckj -and $ckj.header_preserved) { "PASS" } else { "FAIL" }) $(if ($ckj) { "preserved=$($ckj.header_preserved) got=$($ckj.got_action_header)" } else { $ck.Out })
Add-Row "LIVE-FALLBACK" "Window + recipient + subject + normalized-body SHA-256 finds sent message" $(if ($ckj -and $ckj.search_status -eq 200 -and $ckj.fallback_match_count -eq 1) { "PASS" } else { "FAIL" }) $ckLine

# Write redacted, untruncated report
$stamp = (Get-Date).ToString("yyyyMMdd-HHmmss")
$reportPath = Join-Path $resultsDir "live-$stamp.md"
$md = New-Object System.Collections.Generic.List[string]
$md.Add("# CareerOS Live Gmail Verification ($stamp)")
$md.Add("")
$md.Add("| ID | Status | Test | Detail |")
$md.Add("|---|---|---|---|")
foreach ($row in $rows) {
    $dClean = ($row.Detail -replace '\|', '\|' -replace "`r?`n", ' ')
    $md.Add("| $($row.Id) | **$($row.Status)** | $($row.Name) | $dClean |")
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($reportPath, (($md -join "`n") + "`n"), $utf8NoBom)

Write-Host ""
$rows | Format-List Id, Status, Name, Detail
Write-Host "Full redacted report written to: $reportPath"
$fails = @($rows | Where-Object { $_.Status -eq "FAIL" }).Count
exit $(if ($fails -eq 0) { 0 } else { 1 })
