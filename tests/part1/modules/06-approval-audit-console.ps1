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
    $reason = "Refusing to run 06-approval-audit-console: -SecretsDir ('$SecretsDir') is not under .tmp. This module writes synthetic proposals/approvals/audit rows into careeros_db and requires the dummy test passphrase file; pass -AllowSyntheticWrites only on disposable data."
    Write-Host $reason
    $rows.Add([pscustomobject]@{ Id = "1.8-1.10-GUARD"; Name = "Synthetic-write safety guard"; Status = "NOT RUN"; Detail = $reason })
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

$agentBrokerTok = Read-Tok "hermes_broker_token.txt"
$consoleBrokerTok = Read-Tok "console_broker_token.txt"
$hermesProxyTok = Read-Tok "hermes_proxy_token.txt"
$workerProxyTok = Read-Tok "worker_proxy_token.txt"
$consoleSessionSec = Read-Tok "console_session_secret.txt"
$consolePassHash = Read-Tok "console_passphrase.hash"
$dummyPass = Read-Tok "dummy-console-passphrase.txt"

function Protect-Tok {
    param([string]$s)
    if ([string]::IsNullOrEmpty($s)) { return "" }
    $out = $s
    foreach ($t in @($agentBrokerTok, $consoleBrokerTok, $hermesProxyTok, $workerProxyTok, $consoleSessionSec, $consolePassHash, $dummyPass)) {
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

function Last-Json {
    param([string]$Text)
    return ($Text -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") } | Select-Object -Last 1)
}

$consolePort = 8787
$consoleBase = "http://127.0.0.1:$consolePort"

# 1.8-LOOPBACK-BIND: docker port & netstat show 127.0.0.1 only, never 0.0.0.0 or [::]
$dp = (& docker port careeros-edge-proxy 2>&1 | Out-String).Trim()
$ns = (& netstat -an 2>&1 | Select-String -Pattern ":$consolePort\s" | Out-String).Trim()
$dpOk = ($dp -match '127\.0\.0\.1:8787') -and ($dp -notmatch '0\.0\.0\.0|\[::\]')
$nsOk = ($ns -match '127\.0\.0\.1:8787') -and ($ns -notmatch '0\.0\.0\.0:8787|\[::\]:8787')
Add-Row "1.8-LOOPBACK-BIND" "Console edge proxy bound strictly to 127.0.0.1 (never 0.0.0.0)" $(if ($dpOk -and $nsOk) { "PASS" } else { "FAIL" }) "docker_port='$dp'; netstat='$($ns -replace '\r?\n', ' | ')'"

# 1.8-CONSOLE-SEC: CSP, login rate limit (429), HttpOnly/SameSite=Strict, CSRF rejection, XSS escaping
if ([string]::IsNullOrWhiteSpace($dummyPass)) {
    Add-Row "1.8-CONSOLE-SEC" "Console CSP, Argon2id rate limit, cookie flags, CSRF, XSS escaping" "NOT RUN" "dummy-console-passphrase.txt missing in SecretsDir."
} else {
    $pySec = @'
import http.cookiejar, html, json, re, sys, urllib.error, urllib.parse, urllib.request
d = json.load(sys.stdin)
BASE = d["base"]
def post_form(url, fields, cookie=None, headers=None):
    hdr = {"Content-Type": "application/x-www-form-urlencoded"}
    if cookie: hdr["Cookie"] = cookie
    if headers: hdr.update(headers)
    req = urllib.request.Request(url, data=urllib.parse.urlencode(fields).encode("utf-8"), method="POST", headers=hdr)
    class NoRedir(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl): return None
    opener = urllib.request.build_opener(NoRedir)
    try:
        r = opener.open(req, timeout=10)
        return r.status, dict(r.headers), r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", errors="replace")

# 1) Check login page CSP & zero external URLs
with urllib.request.urlopen(BASE + "/login", timeout=10) as r:
    login_csp = r.headers.get("Content-Security-Policy", "")
    login_html = r.read().decode("utf-8", errors="replace")
    xcto = r.headers.get("X-Content-Type-Options", "")
    xfo = r.headers.get("X-Frame-Options", "")

# 2) Trigger login rate limit (5 bad attempts -> 6th returns 429)
bad_codes = [post_form(BASE + "/login", {"passphrase": "wrong-password-123"})[0] for _ in range(6)]

print(json.dumps({
    "csp_ok": ("default-src 'none'" in login_csp and "frame-ancestors 'none'" in login_csp),
    "xcto": xcto, "xfo": xfo,
    "no_ext_assets": ("http://" not in login_html and "https://" not in login_html),
    "bad_codes": bad_codes,
}, sort_keys=True))
'@
    $secJson = $null
    $b64Sec = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pySec))
    $secRaw = (@{ base = $consoleBase } | ConvertTo-Json -Compress) | & python -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $b64Sec 2>&1
    $secLine = Last-Json (($secRaw | Out-String).Trim())
    if ($secLine) { $secJson = $secLine | ConvertFrom-Json }

    # Restart console to clear rate-limit window cleanly (no 60s sleep)
    & docker restart careeros-console *> $null
    Start-Sleep -Seconds 2

    # Test valid login, cookie flags, CSRF rejection, and XSS rendering via real Hermes proposal
    $xssRes = Invoke-PyIn -Container "careeros-hermes" -PyBin "/opt/hermes/.venv/bin/python3" -Code @'
import json, sys, urllib.request, uuid
d = json.load(sys.stdin)
payload = {
    "idempotency_key": f"xss-{uuid.uuid4().hex[:10]}",
    "action_type": "mock_email",
    "target_destination": "xss@example.com",
    "content": {"subject": "<script>alert(1)</script>", "body": "<img src=x onerror=alert(2)>"},
    "provenance": "xss-test-<svg onload=alert(3)>"
}
req = urllib.request.Request(
    "http://broker-agent:8001/v1/actions/propose",
    data=json.dumps(payload).encode("utf-8"),
    method="POST",
    headers={"Authorization": "Bearer " + d["tok"], "Content-Type": "application/json"}
)
with urllib.request.urlopen(req, timeout=10) as r:
    print(r.read().decode("utf-8"))
'@ -InputObj @{ tok = $agentBrokerTok }
    $xssLine = Last-Json $xssRes.Out
    $xssActionId = if ($xssLine) { ($xssLine | ConvertFrom-Json).action_id } else { "" }

    $pyPostLogin = @'
import json, re, sys, urllib.error, urllib.parse, urllib.request
d = json.load(sys.stdin)
BASE = d["base"]
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None
opener = urllib.request.build_opener(NoRedir)
def req_raw(method, path, form=None, cookie=None):
    hdr = {}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
        hdr["Content-Type"] = "application/x-www-form-urlencoded"
    if cookie: hdr["Cookie"] = cookie
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=hdr)
    try:
        resp = opener.open(r, timeout=10)
        return resp.status, dict(resp.headers), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", errors="replace")

st_login, hdrs, _ = req_raw("POST", "/login", {"passphrase": d["pass"]})
set_cookie = hdrs.get("Set-Cookie", hdrs.get("set-cookie", ""))
cookie_kv = set_cookie.split(";", 1)[0]
st_home, h_home, body = req_raw("GET", "/", cookie=cookie_kv)
m_csrf = re.search(r'name="csrf_token" value="([0-9a-f]+)"', body)
csrf = m_csrf.group(1) if m_csrf else ""
st_no_csrf, _, _ = req_raw("POST", f"/actions/{d['aid']}/decide", {"decision":"approved","action_hash":"a"*64}, cookie=cookie_kv)
st_bad_csrf, _, _ = req_raw("POST", f"/actions/{d['aid']}/decide", {"decision":"approved","action_hash":"a"*64,"csrf_token":"badcsrf"}, cookie=cookie_kv)
print(json.dumps({
    "login_status": st_login,
    "httponly": "HttpOnly" in set_cookie,
    "samesite_strict": "SameSite=Strict" in set_cookie,
    "home_status": st_home,
    "csrf_found": bool(csrf),
    "no_csrf_403": st_no_csrf,
    "bad_csrf_403": st_bad_csrf,
    "xss_raw_absent": ("<script>alert(1)</script>" not in body and "<img src=x" not in body and "<svg onload=" not in body),
    "xss_escaped_present": ("&lt;script&gt;alert(1)&lt;/script&gt;" in body),
    "proposer_shown": ("agent" in body and "xss-test-" in body),
    "no_broker_token_in_html": (d["broker_tok"] not in body),
}, sort_keys=True))
'@
    $b64PL = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pyPostLogin))
    $plRaw = (@{ base = $consoleBase; pass = $dummyPass; aid = $xssActionId; broker_tok = $consoleBrokerTok } | ConvertTo-Json -Compress) | & python -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $b64PL 2>&1
    $plLine = Last-Json (($plRaw | Out-String).Trim())
    $plJson = if ($plLine) { $plLine | ConvertFrom-Json } else { $null }

    $rateOk = ($secJson -and $secJson.bad_codes[4] -eq 401 -and $secJson.bad_codes[5] -eq 429)
    $secOk = ($secJson -and $secJson.csp_ok -and $secJson.no_ext_assets -and $secJson.xcto -eq "nosniff" -and $secJson.xfo -eq "DENY" -and $rateOk -and
              $plJson -and $plJson.login_status -eq 303 -and $plJson.httponly -and $plJson.samesite_strict -and $plJson.home_status -eq 200 -and
              $plJson.csrf_found -and $plJson.no_csrf_403 -eq 403 -and $plJson.bad_csrf_403 -eq 403 -and
              $plJson.xss_raw_absent -and $plJson.xss_escaped_present -and $plJson.proposer_shown -and $plJson.no_broker_token_in_html)
    Add-Row "1.8-CONSOLE-SEC" "Console CSP, Argon2id rate limit, cookie flags, CSRF, XSS escaping" $(if ($secOk) { "PASS" } else { "FAIL" }) "pre=$secLine; post=$plLine"
}

# 1.8-HERMES-CONSOLE-DENIED: Hermes token rejected on console listener (403) + network blocked
$hcProbe = Invoke-PyIn -Container "careeros-broker" -PyBin "python3" -Code @'
import json, sys, urllib.error, urllib.request
d = json.load(sys.stdin)
req = urllib.request.Request("http://broker-console:8002/v1/console/actions", headers={"Authorization": "Bearer " + d["agent_tok"]})
try:
    with urllib.request.urlopen(req, timeout=5) as r: print(json.dumps({"status": r.status}))
except urllib.error.HTTPError as e:
    print(json.dumps({"status": e.code}))
'@ -InputObj @{ agent_tok = $agentBrokerTok }
$hcLine = Last-Json $hcProbe.Out
$hcOk = ($hcLine -and ($hcLine | ConvertFrom-Json).status -eq 403)
Add-Row "1.8-HERMES-CONSOLE-DENIED" "Hermes broker token rejected on console listener routes (403)" $(if ($hcOk) { "PASS" } else { "FAIL" }) $hcLine

# 1.8-APPROVAL-GATES + 1.9-CRASH-AND-RECONCILE + 1.9-AUDIT-CHAIN-AND-ANCHOR (run cleanly on isolated DB copy inside broker image --network none so every edge case incl. DB tamper/truncation/crash recovery is deterministically tested without corrupting live DB)
$pyGates = @'
import http.server, json, os, shutil, sqlite3, sys, threading, time, urllib.error, urllib.request, uuid
sys.path.insert(0, "/app")
import audit, schema, server, validation

db = "/tmp/p3_gates.db"
anchor = "/tmp/p3_anchor"
if os.path.exists(db): os.remove(db)
if os.path.isdir(anchor): shutil.rmtree(anchor)
schema.migrate(db)

AGENT_TOK = "a" * 32
CONSOLE_TOK = "c" * 32
st = server.BrokerState(db, AGENT_TOK, CONSOLE_TOK, anchor)
sa = http.server.ThreadingHTTPServer(("127.0.0.1", 19001), server.make_handler(st, "agent"))
sc = http.server.ThreadingHTTPServer(("127.0.0.1", 19002), server.make_handler(st, "console"))
threading.Thread(target=sa.serve_forever, daemon=True).start()
threading.Thread(target=sc.serve_forever, daemon=True).start()

def call(base, tok, method, path, body=None):
    hdr = {"Authorization": "Bearer " + tok}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdr["Content-Type"] = "application/json"
    req = urllib.request.Request(base + path, data=data, method=method, headers=hdr)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))

def propose(dest="u@example.com", body="hello", atts=None, ttl=300):
    p = {
        "idempotency_key": f"g-{uuid.uuid4().hex[:12]}",
        "action_type": "mock_email",
        "target_destination": dest,
        "content": {"subject": "Test", "body": body},
        "provenance": "p3-test",
        "ttl_seconds": ttl,
    }
    if atts is not None: p["attachments"] = atts
    s, j = call("http://127.0.0.1:19001", AGENT_TOK, "POST", "/v1/actions/propose", p)
    assert s == 201, (s, j)
    return j

res = {}
try:
    # 1) Missing approval -> 403
    a1 = propose()
    s_miss, _ = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{a1['action_id']}/execute", {"approval_id": "nonexistent-0000"})
    res["missing_approval"] = s_miss

    # 2) Rejected approval -> execute 403
    a_rej = propose()
    s_drej, j_drej = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{a_rej['action_id']}/decide", {"decision": "rejected", "action_hash": a_rej["action_hash"]})
    s_erej, _ = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{a_rej['action_id']}/execute", {"approval_id": j_drej["approval_id"]})
    res["rejected_exec"] = s_erej

    # 3) Expired action -> decide 409
    a_exp = propose(ttl=1)
    time.sleep(1.3)
    s_exp, _ = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{a_exp['action_id']}/decide", {"decision": "approved", "action_hash": a_exp["action_hash"]})
    res["expired_decide"] = s_exp

    # 4) Tampered body, recipient, and attachment hash after approval -> execute 409 each
    for label, sql_stmt in [
        ("tamper_body", "UPDATE proposed_actions SET content_json = ? WHERE action_id = ?"),
        ("tamper_dest", "UPDATE proposed_actions SET target_destination = ? WHERE action_id = ?"),
        ("tamper_att",  "UPDATE proposed_actions SET attachments_json = ? WHERE action_id = ?"),
    ]:
        at = propose(atts=[{"name": "note.txt", "size_bytes": 5, "sha256": "1"*64}])
        _, jd = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{at['action_id']}/decide", {"decision": "approved", "action_hash": at["action_hash"]})
        conn = schema.connect_db(db)
        val = '{"body":"EVIL","subject":"Test"}' if label == "tamper_body" else ("evil@bad.example" if label == "tamper_dest" else '[{"name":"note.txt","sha256":"' + ('2'*64) + '","size_bytes":5}]')
        conn.execute(sql_stmt, (val, at["action_id"]))
        conn.close()
        st_t, _ = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{at['action_id']}/execute", {"approval_id": jd["approval_id"]})
        res[label] = st_t

    # 5) Replayed approval -> 409
    ar = propose()
    _, jdr = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{ar['action_id']}/decide", {"decision": "approved", "action_hash": ar["action_hash"]})
    s_ex1, _ = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{ar['action_id']}/execute", {"approval_id": jdr["approval_id"], "mock_mode": "normal"})
    s_ex2, _ = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{ar['action_id']}/execute", {"approval_id": jdr["approval_id"], "mock_mode": "normal"})
    res["replay_exec1"] = s_ex1
    res["replay_exec2"] = s_ex2

    # 6) Crash during executing -> restart recovers to uncertain with zero outbox rows
    ac = propose()
    _, jdc = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{ac['action_id']}/decide", {"decision": "approved", "action_hash": ac["action_hash"]})
    _, jec = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{ac['action_id']}/execute", {"approval_id": jdc["approval_id"], "mock_mode": "crash_executing"})
    res["crash_initial"] = jec["state"]
    st.recover_stale_executing()
    _, j_after_rec = call("http://127.0.0.1:19002", CONSOLE_TOK, "GET", f"/v1/console/actions/{ac['action_id']}")
    res["crash_recovered"] = j_after_rec["status"]
    conn = schema.connect_db(db)
    res["crash_outbox"] = conn.execute("SELECT COUNT(*) FROM mock_external_outbox WHERE action_id=?", (ac["action_id"],)).fetchone()[0]
    conn.close()

    # 7) timeout_after_send -> reconcile confirms sent (succeeded), outbox count == 1
    aa = propose()
    _, jda = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{aa['action_id']}/decide", {"decision": "approved", "action_hash": aa["action_hash"]})
    _, jea = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{aa['action_id']}/execute", {"approval_id": jda["approval_id"], "mock_mode": "timeout_after_send"})
    _, jra = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{aa['action_id']}/reconcile", {})
    conn = schema.connect_db(db)
    res["tas_exec_state"] = jea["state"]
    res["tas_outcome"] = jra["outcome"]
    res["tas_final_state"] = jra["state"]
    res["tas_outbox"] = conn.execute("SELECT COUNT(*) FROM mock_external_outbox WHERE action_id=?", (aa["action_id"],)).fetchone()[0]
    conn.close()

    # 8) timeout_before_send -> reconcile confirms absent (failed_definitive); old approval rejected on replay (409)
    ab = propose()
    _, jdb = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{ab['action_id']}/decide", {"decision": "approved", "action_hash": ab["action_hash"]})
    _, jeb = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{ab['action_id']}/execute", {"approval_id": jdb["approval_id"], "mock_mode": "timeout_before_send"})
    _, jrb = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{ab['action_id']}/reconcile", {})
    s_tbs_replay, _ = call("http://127.0.0.1:19002", CONSOLE_TOK, "POST", f"/v1/console/actions/{ab['action_id']}/execute", {"approval_id": jdb["approval_id"]})
    res["tbs_outcome"] = jrb["outcome"]
    res["tbs_final_state"] = jrb["state"]
    res["tbs_old_approval_replay"] = s_tbs_replay

    # 9) Illegal state transitions blocked (Python guard + DB CHECK constraint)
    py_blocked = False
    try: validation.assert_transition("rejected", "executing")
    except validation.ValidationError: py_blocked = True
    db_check_blocked = False
    conn = schema.connect_db(db)
    try:
        conn.execute("UPDATE proposed_actions SET status='bogus_state' WHERE action_id=?", (ar["action_id"],))
    except sqlite3.IntegrityError:
        db_check_blocked = True
    # Also verify append-only triggers block UPDATE and DELETE
    upd_blocked = False; del_blocked = False
    try: conn.execute("UPDATE audit_events SET actor='evil' WHERE seq=1")
    except sqlite3.IntegrityError: upd_blocked = True
    try: conn.execute("DELETE FROM audit_events WHERE seq=1")
    except sqlite3.IntegrityError: del_blocked = True
    # Write anchor and verify clean chain
    anchor_info = audit.write_daily_anchor(conn, anchor)
    clean_verify = audit.verify_chain_and_anchors(conn, anchor)
    # Check audit payloads contain zero secret tokens
    raw_payloads = " ".join(r[0] for r in conn.execute("SELECT payload_redacted FROM audit_events").fetchall())
    res["secrets_absent_in_audit"] = (AGENT_TOK not in raw_payloads and CONSOLE_TOK not in raw_payloads)
    res["py_transition_blocked"] = py_blocked
    res["db_check_blocked"] = db_check_blocked
    res["trigger_update_blocked"] = upd_blocked
    res["trigger_delete_blocked"] = del_blocked
    res["clean_audit_valid"] = clean_verify["valid"]
    conn.close()

    # Copy DB and prove verifier catches TAMPERING
    db_tamp = "/tmp/p3_tamper.db"
    shutil.copy2(db, db_tamp)
    ct = schema.connect_db(db_tamp)
    ct.execute("DROP TRIGGER trg_audit_no_update")
    ct.execute("UPDATE audit_events SET payload_redacted = '{\"tampered\":true}' WHERE seq = 1")
    vt = audit.verify_chain_and_anchors(ct, anchor)
    ct.close()
    res["tamper_detected"] = (not vt["valid"])

    # Copy DB and prove verifier catches TRUNCATION against external anchor
    db_trunc = "/tmp/p3_trunc.db"
    shutil.copy2(db, db_trunc)
    cr = schema.connect_db(db_trunc)
    cr.execute("DROP TRIGGER trg_audit_no_delete")
    cr.execute("DELETE FROM audit_events WHERE seq = (SELECT MAX(seq) FROM audit_events)")
    vr = audit.verify_chain_and_anchors(cr, anchor)
    cr.close()
    res["truncation_detected"] = (not vr["valid"])
finally:
    sa.shutdown(); sc.shutdown()

print(json.dumps(res, sort_keys=True))
'@
$bGates = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pyGates.Replace("`r`n", "`n")))
$gRaw = (& docker run --rm --name careeros-test-p3-gates --network none --entrypoint python3 careeros-broker:local -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $bGates 2>&1 | Out-String).Trim()
$gLine = Last-Json $gRaw
$gj = if ($gLine) { $gLine | ConvertFrom-Json } else { $null }
$gatesOk = ($gj -and $gj.missing_approval -eq 403 -and $gj.rejected_exec -eq 403 -and $gj.expired_decide -eq 409 -and
            $gj.tamper_body -eq 409 -and $gj.tamper_dest -eq 409 -and $gj.tamper_att -eq 409 -and
            $gj.replay_exec1 -eq 200 -and $gj.replay_exec2 -eq 409)
Add-Row "1.8-APPROVAL-GATES" "Missing, rejected, expired, tampered (body/dest/att), replayed approvals fail closed" $(if ($gatesOk) { "PASS" } else { "FAIL" }) $gLine

$recOk = ($gj -and $gj.crash_initial -eq "executing" -and $gj.crash_recovered -eq "uncertain" -and $gj.crash_outbox -eq 0 -and
          $gj.tas_exec_state -eq "uncertain" -and $gj.tas_outcome -eq "confirmed_sent" -and $gj.tas_final_state -eq "succeeded" -and $gj.tas_outbox -eq 1 -and
          $gj.tbs_outcome -eq "confirmed_absent" -and $gj.tbs_final_state -eq "failed_definitive" -and $gj.tbs_old_approval_replay -eq 409 -and
          $gj.py_transition_blocked -and $gj.db_check_blocked)
Add-Row "1.9-CRASH-AND-RECONCILE" "Crash->uncertain, timeout_after_send->confirmed_sent (1x), timeout_before_send->new approval, state checks" $(if ($recOk) { "PASS" } else { "FAIL" }) $gLine

$audOk = ($gj -and $gj.trigger_update_blocked -and $gj.trigger_delete_blocked -and $gj.clean_audit_valid -and
          $gj.tamper_detected -and $gj.truncation_detected -and $gj.secrets_absent_in_audit)
Add-Row "1.9-AUDIT-CHAIN-AND-ANCHOR" "Append-only triggers, hash-chain tamper detection, anchor truncation detection, secret redaction" $(if ($audOk) { "PASS" } else { "FAIL" }) $gLine

# 1.8-CONSOLE-INDEPENDENT-OF-HERMES: stop Hermes, verify console login + GET / still succeed, then restart Hermes
try {
    & docker stop careeros-hermes *> $null
    $pyInd = @'
import json, sys, urllib.error, urllib.parse, urllib.request
d = json.load(sys.stdin)
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None
op = urllib.request.build_opener(NoRedir)
try:
    r1 = op.open(urllib.request.Request(d["base"] + "/login", data=urllib.parse.urlencode({"passphrase": d["pass"]}).encode(), method="POST", headers={"Content-Type":"application/x-www-form-urlencoded"}), timeout=10)
    st1, sc = r1.status, r1.headers.get("Set-Cookie", "")
except urllib.error.HTTPError as e:
    st1, sc = e.code, e.headers.get("Set-Cookie", "")
cookie = sc.split(";", 1)[0]
r2 = op.open(urllib.request.Request(d["base"] + "/", headers={"Cookie": cookie}), timeout=10)
print(json.dumps({"login": st1, "home": r2.status}))
'@
    $bInd = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pyInd))
    $indRaw = (@{ base = $consoleBase; pass = $dummyPass } | ConvertTo-Json -Compress) | & python -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $bInd 2>&1
    $indLine = Last-Json (($indRaw | Out-String).Trim())
    $ij = if ($indLine) { $indLine | ConvertFrom-Json } else { $null }
    Add-Row "1.8-CONSOLE-INDEPENDENT-OF-HERMES" "Stopping Hermes does not stop console login or approvals listing" $(if ($ij -and $ij.home -eq 200) { "PASS" } else { "FAIL" }) $indLine
} catch {
    # HTTPRedirectHandler throws HTTPError on 303 in some Python builds; handle inside Python next if hit
    Add-Row "1.8-CONSOLE-INDEPENDENT-OF-HERMES" "Stopping Hermes does not stop console login or approvals listing" "FAIL" $_.Exception.Message
} finally {
    & docker start careeros-hermes *> $null
    Start-Sleep -Seconds 3
}

# 1.10-END-TO-END: Hermes proposes via careeros-broker skill -> Console login & approve -> execute once -> audit chain + anchor verify
$e2ePropPy = @'
import json, subprocess, uuid
payload = {
    "idempotency_key": f"e2e-{uuid.uuid4().hex[:12]}",
    "action_type": "mock_email",
    "target_destination": "recruiter@example.com",
    "content": {"subject": "E2E Follow-up", "body": "Synthetic part 1 end-to-end test email."},
    "provenance": "hermes-skill:careeros-broker"
}
p = subprocess.run(
    ["/opt/hermes/.venv/bin/python3", "/opt/data/skills/careeros-broker/propose_client.py", "propose"],
    input=json.dumps(payload), text=True, capture_output=True, timeout=15
)
print(p.stdout.strip())
'@
$e2eProp = Invoke-PyIn -Container "careeros-hermes" -PyBin "/opt/hermes/.venv/bin/python3" -Code $e2ePropPy
$epLine = Last-Json $e2eProp.Out
$epj = if ($epLine) { $epLine | ConvertFrom-Json } else { $null }

if (-not ($epj -and $epj.action_id)) {
    Add-Row "1.10-END-TO-END" "E2E: Hermes skill -> Console approve -> mock execute once -> audit verified" "FAIL" "Skill propose failed: $($e2eProp.Out)"
} else {
    $pyE2E = @'
import json, re, sys, urllib.error, urllib.parse, urllib.request
d = json.load(sys.stdin)
BASE = d["base"]
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None
op = urllib.request.build_opener(NoRedir)
def req(method, path, form=None, cookie=None):
    hdr = {}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
        hdr["Content-Type"] = "application/x-www-form-urlencoded"
    if cookie: hdr["Cookie"] = cookie
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=hdr)
    try:
        resp = op.open(r, timeout=10)
        return resp.status, dict(resp.headers), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", errors="replace")

st_l, h_l, _ = req("POST", "/login", {"passphrase": d["pass"]})
cookie = h_l.get("Set-Cookie", h_l.get("set-cookie", "")).split(";", 1)[0]
st_h, _, html = req("GET", "/", cookie=cookie)
seen = d["aid"] in html and "hermes-skill:careeros-broker" in html
csrf = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)
st_d, _, b_d = req("POST", f"/actions/{d['aid']}/decide", {"csrf_token": csrf, "action_hash": d["ahash"], "decision": "approved"}, cookie=cookie)
jd = json.loads(b_d)
st_e, _, b_e = req("POST", f"/actions/{d['aid']}/execute", {"csrf_token": csrf, "approval_id": jd["approval_id"], "mock_mode": "normal"}, cookie=cookie)
je = json.loads(b_e)
print(json.dumps({"login": st_l, "seen_in_console": seen, "decide": st_d, "exec": st_e, "state": je.get("state"), "external_ref": je.get("external_ref")}, sort_keys=True))
'@
    $bE2E = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($pyE2E))
    $eRaw = (@{ base = $consoleBase; pass = $dummyPass; aid = $epj.action_id; ahash = $epj.action_hash } | ConvertTo-Json -Compress) | & python -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $bE2E 2>&1
    $eLine = Last-Json (($eRaw | Out-String).Trim())
    $ej = if ($eLine) { $eLine | ConvertFrom-Json } else { $null }

    # Anchor and verify live DB audit chain + exact outbox count == 1 + zero leaked secrets in audit
    $null = & docker exec careeros-broker python3 /app/cli.py anchor-audit 2>&1
    $verRaw = (& docker exec careeros-broker python3 /app/cli.py verify-audit 2>&1 | Out-String).Trim()
    $verJ = $verRaw | ConvertFrom-Json
    $obCheck = Invoke-PyIn -Container "careeros-broker" -PyBin "python3" -Code @'
import json, sqlite3, sys
d = json.load(sys.stdin)
c = sqlite3.connect("/data/careeros.db")
cnt = c.execute("SELECT COUNT(*) FROM mock_external_outbox WHERE action_id=?", (d["aid"],)).fetchone()[0]
payloads = " ".join(r[0] for r in c.execute("SELECT payload_redacted FROM audit_events").fetchall())
leaked = any(s and len(s) >= 8 and s in payloads for s in d["secrets"])
print(json.dumps({"outbox_count": cnt, "secret_leaked": leaked}))
'@ -InputObj @{ aid = $epj.action_id; secrets = @($agentBrokerTok, $consoleBrokerTok, $hermesProxyTok, $workerProxyTok, $consoleSessionSec, $consolePassHash, $dummyPass) }
    $obJ = (Last-Json $obCheck.Out) | ConvertFrom-Json

    $e2eOk = ($ej -and $ej.seen_in_console -and $ej.decide -eq 200 -and $ej.exec -eq 200 -and $ej.state -eq "succeeded" -and
              $verJ.valid -eq $true -and $obJ.outbox_count -eq 1 -and $obJ.secret_leaked -eq $false)
    Add-Row "1.10-END-TO-END" "E2E: Hermes skill -> Console approve -> mock execute once -> audit verified" $(if ($e2eOk) { "PASS" } else { "FAIL" }) "e2e=$eLine; audit=$verRaw; outbox=$($obCheck.Out)"
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($ResultJsonPath, ($rows | ConvertTo-Json -Depth 4), $utf8NoBom)
exit $(if (@($rows | Where-Object { $_.Status -in @("FAIL", "TIMEOUT") }).Count -eq 0) { 0 } else { 1 })
