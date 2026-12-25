[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$SecretsDir,
    [string]$CanaryDir,
    [string]$EnvPath,
    [int]$DefaultTestTimeoutSec = 180,
    [string]$ResultJsonPath,
    [switch]$AllowSyntheticWrites,
    [switch]$FastOnly
)

$ErrorActionPreference = 'Continue'
$rows = New-Object System.Collections.Generic.List[psobject]

if (-not $AllowSyntheticWrites) {
    $normSec = [System.IO.Path]::GetFullPath($SecretsDir).ToLowerInvariant()
    if (-not $normSec.Contains("\.tmp\")) {
        $rows.Add([pscustomobject]@{ Id = "3.7-GUARD"; Name = "Synthetic write guard"; Status = "FAIL"; Detail = "Refusing to run against non-.tmp SecretsDir without -AllowSyntheticWrites." })
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($ResultJsonPath, ($rows | ConvertTo-Json -Depth 4), $utf8NoBom)
        exit 1
    }
}

$agentTok = ([System.IO.File]::ReadAllText((Join-Path $SecretsDir "hermes_broker_token.txt"))).Trim()
$consoleTok = ([System.IO.File]::ReadAllText((Join-Path $SecretsDir "console_broker_token.txt"))).Trim()
$passFile = Join-Path $SecretsDir "dummy-console-passphrase.txt"
$dummyPass = if (Test-Path -LiteralPath $passFile) { ([System.IO.File]::ReadAllText($passFile)).Trim() } else { "" }

function Invoke-BrokerPy {
    param([string]$PyCode)
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($PyCode))
    $out = (& docker exec careeros-broker python3 -c "import base64; exec(base64.b64decode('$b64').decode())" 2>&1 | Out-String).Trim()
    return @{ Code = $LASTEXITCODE; Out = $out }
}

# 1. fact_history immutability + audited scrub + keyed HMAC tombstone
$histSentinel = "P3_HIST_SENTINEL_" + ([guid]::NewGuid().ToString("N").Substring(0, 10))
$hfPy = @"
import hashlib, json, sqlite3, urllib.request, uuid
CONSOLE = 'http://broker-console:8002'
CTOK = '$consoleTok'
def post(p, b):
    r = urllib.request.Request(CONSOLE + p, data=json.dumps(b).encode(), method='POST', headers={'Authorization': 'Bearer ' + CTOK, 'Content-Type': 'application/json'})
    with urllib.request.urlopen(r, timeout=180) as resp:
        return json.loads(resp.read().decode())

sent = '$histSentinel'
c = post('/v1/console/facts/propose', {'fact_key': 'hist_test_' + uuid.uuid4().hex[:5], 'value': sent, 'provenance': 'user:hist', 'approve_now': True})
fid = c['fact_id']
post(f'/v1/console/facts/{fid}/edit', {'value': sent + '_v2', 'reason': 'edit'})

conn = sqlite3.connect('/data/careeros.db')
upd_blocked = False
del_blocked = False
try:
    conn.execute("UPDATE fact_history SET new_value_json = 'tampered' WHERE fact_id = ?", (fid,))
except sqlite3.IntegrityError:
    upd_blocked = True
except sqlite3.DatabaseError as e:
    upd_blocked = 'append-only' in str(e).lower()
try:
    conn.execute("DELETE FROM fact_history WHERE fact_id = ?", (fid,))
except sqlite3.IntegrityError:
    del_blocked = True
except sqlite3.DatabaseError as e:
    del_blocked = 'append-only' in str(e).lower()
conn.close()

dres = post(f'/v1/console/facts/{fid}/delete', {'reason': 'scrub_test'})
conn = sqlite3.connect('/data/careeros.db')
rows = conn.execute("SELECT previous_value_json, new_value_json, change_type FROM fact_history WHERE fact_id = ?", (fid,)).fetchall()
all_null = len(rows) >= 2 and all(r[0] is None and r[1] is None and r[2] == 'scrubbed' for r in rows)
sc = conn.execute("SELECT allow_scrub FROM scrub_control WHERE id = 1").fetchone()[0]
tomb = conn.execute("SELECT value_hmac FROM memory_deletion_tombstones WHERE entity_id = ? AND entity_type = 'fact'", (fid,)).fetchone()
plain_sha = hashlib.sha256(json.dumps(sent).encode()).hexdigest()
hmac_not_plain = bool(tomb and tomb[0] and len(tomb[0]) == 64 and tomb[0] != plain_sha)
audit_leaks = conn.execute("SELECT COUNT(*) FROM audit_events WHERE payload_redacted LIKE ?", ('%' + sent + '%',)).fetchone()[0]
print(json.dumps({'upd_blocked': upd_blocked, 'del_blocked': del_blocked, 'all_null': all_null, 'rows_count': len(rows), 'allow_scrub_reset': sc == 0, 'hmac_not_plain': hmac_not_plain, 'audit_leaks': audit_leaks, 'cascade_state': dres.get('state')}))
"@
$hfRes = Invoke-BrokerPy -PyCode $hfPy
$hfOk = $false
if ($hfRes.Code -eq 0) {
    try {
        $hj = $hfRes.Out | ConvertFrom-Json
        $hfOk = ($hj.upd_blocked -and $hj.del_blocked -and $hj.all_null -and $hj.allow_scrub_reset -and $hj.hmac_not_plain -and $hj.audit_leaks -eq 0 -and $hj.cascade_state -eq 'hermes_pending')
    } catch {}
}
$rows.Add([pscustomobject]@{
    Id = "3.7-HISTORY-SCRUB-HMAC"
    Name = "fact_history append-only enforced; scrub NULLs values; keyed HMAC tombstone"
    Status = $(if ($hfOk) { "PASS" } else { "FAIL" })
    Detail = ($hfRes.Out -replace "`r?`n", " ")
})

# 2. Full sentinel deletion cascade + hermes_pending banner + purge script + RAW BYTES scan
$delSentinel = "P3_DEL_SENTINEL_" + ([guid]::NewGuid().ToString("N").Substring(0, 10))
$delSeedPy = @"
import json, urllib.request, uuid
CONSOLE = 'http://broker-console:8002'
CTOK = '$consoleTok'
r = urllib.request.Request(CONSOLE + '/v1/console/facts/propose', data=json.dumps({'fact_key': 'del_sent_' + uuid.uuid4().hex[:5], 'value': '$delSentinel', 'provenance': 'user:del', 'approve_now': True}).encode(), method='POST', headers={'Authorization': 'Bearer ' + CTOK, 'Content-Type': 'application/json'})
with urllib.request.urlopen(r, timeout=180) as resp:
    print(resp.read().decode())
"@
$ds = Invoke-BrokerPy -PyCode $delSeedPy
$delFactId = ($ds.Out | ConvertFrom-Json).fact_id

# Plant sentinel inside throwaway Hermes volume sessions/ and state.db
$plantPy = @"
import os, sqlite3
os.makedirs('/opt/data/sessions', exist_ok=True)
with open('/opt/data/sessions/past-session.json', 'w', encoding='utf-8') as f:
    f.write('{"msg": "$delSentinel"}')
conn = sqlite3.connect('/opt/data/state.db')
conn.execute('CREATE TABLE IF NOT EXISTS test_hist (txt TEXT)')
conn.execute('INSERT INTO test_hist VALUES (?)', ('$delSentinel',))
conn.commit()
print('PLANTED')
"@
$pb64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($plantPy))
$null = (& docker exec careeros-hermes /opt/hermes/.venv/bin/python3 -c "import base64; exec(base64.b64decode('$pb64').decode())" 2>&1)

# Delete fact via broker -> triggers hermes_pending + secure_vacuum
$delActPy = @"
import json, urllib.request
r = urllib.request.Request('http://broker-console:8002/v1/console/facts/$delFactId/delete', data=b'{"reason":"sentinel_test"}', method='POST', headers={'Authorization': 'Bearer $consoleTok', 'Content-Type': 'application/json'})
with urllib.request.urlopen(r, timeout=30) as resp:
    print(resp.read().decode())
"@
$da = Invoke-BrokerPy -PyCode $delActPy
$daState = ($da.Out | ConvertFrom-Json).state

# Verify console shows hermes_pending banner BEFORE purge
$bannerCheckPy = @"
import json, urllib.parse, urllib.request, http.cookiejar, re
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open('http://127.0.0.1:8787/login', data=urllib.parse.urlencode({'passphrase': '$dummyPass'}).encode(), timeout=15)
html_facts = op.open('http://127.0.0.1:8787/facts', timeout=15).read().decode('utf-8', errors='replace')
print(json.dumps({'banner_before': 'hermes_pending' in html_facts}))
"@
$b1b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($bannerCheckPy))
$bc1 = (& python -c "import base64; exec(base64.b64decode('$b1b64').decode())" 2>&1 | Out-String).Trim()
$bannerBefore = $false
try { $bannerBefore = ($bc1 | ConvertFrom-Json).banner_before } catch {}

# Run host purge script on the actual throwaway volume mounted at /opt/data on careeros-hermes
$mountsJson = (& docker inspect careeros-hermes --format '{{json .Mounts}}' 2>&1 | Out-String).Trim()
$hermesVolName = ""
if ($LASTEXITCODE -eq 0 -and (-not [string]::IsNullOrWhiteSpace($mountsJson))) {
    $hMounts = $mountsJson | ConvertFrom-Json
    $optDataMount = @($hMounts | Where-Object { $_.Destination -eq "/opt/data" -and $_.Type -eq "volume" } | Select-Object -First 1)
    if ($optDataMount.Count -gt 0) { $hermesVolName = [string]$optDataMount[0].Name }
}
if ([string]::IsNullOrWhiteSpace($hermesVolName) -or $hermesVolName -eq "careeros_hermes_data") {
    throw "Refusing to purge unexpected or production Hermes volume: '$hermesVolName'."
}
$purgeScript = Join-Path (Join-Path $RepoRoot "scripts") "purge-hermes-sessions.ps1"
$purgeOut = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $purgeScript -HermesVolume $hermesVolName -HermesContainer "careeros-hermes" -BrokerContainer "careeros-broker" 2>&1 | Out-String).Trim()
$purgeCode = $LASTEXITCODE

# Verify banner is GONE after purge
$bannerCheck2Py = @"
import json, urllib.parse, urllib.request, http.cookiejar
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open('http://127.0.0.1:8787/login', data=urllib.parse.urlencode({'passphrase': '$dummyPass'}).encode(), timeout=15)
html_facts = op.open('http://127.0.0.1:8787/facts', timeout=15).read().decode('utf-8', errors='replace')
print(json.dumps({'banner_after': 'hermes_pending' in html_facts}))
"@
$b2b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($bannerCheck2Py))
$bc2 = (& python -c "import base64; exec(base64.b64decode('$b2b64').decode())" 2>&1 | Out-String).Trim()
$bannerAfter = $true
try { $bannerAfter = ($bc2 | ConvertFrom-Json).banner_after } catch {}

# RAW BYTES scan: broker DB, WAL, anchor dir, all container logs, throwaway Hermes volume
$rawScanBrokerPy = @"
import json, os
needle = b'$delSentinel'
hits = []
for p in ['/data/careeros.db', '/data/careeros.db-wal', '/data/careeros.db-shm']:
    if os.path.isfile(p):
        if needle in open(p, 'rb').read():
            hits.append(p)
for root, _, files in os.walk('/audit-anchor'):
    for fn in files:
        fp = os.path.join(root, fn)
        if needle in open(fp, 'rb').read():
            hits.append(fp)
print(json.dumps({'broker_raw_hits': hits}))
"@
$rsb = Invoke-BrokerPy -PyCode $rawScanBrokerPy
$rawBrokerHits = @("err")
try { $rawBrokerHits = @((($rsb.Out | ConvertFrom-Json).broker_raw_hits)) } catch {}

$rawHermesPy = @"
import json, os
needle = b'$delSentinel'
hits = []
for root, _, files in os.walk('/opt/data'):
    for fn in files:
        fp = os.path.join(root, fn)
        try:
            if os.path.isfile(fp) and os.path.getsize(fp) < 32*1024*1024:
                if needle in open(fp, 'rb').read():
                    hits.append(fp)
        except Exception:
            pass
print(json.dumps({'hermes_raw_hits': hits}))
"@
$hb64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($rawHermesPy))
$rsh = (& docker exec careeros-hermes /opt/hermes/.venv/bin/python3 -c "import base64; exec(base64.b64decode('$hb64').decode())" 2>&1 | Out-String).Trim()
$rawHermesHits = @("err")
try { $rawHermesHits = @((($rsh | ConvertFrom-Json).hermes_raw_hits)) } catch {}

$logHits = @()
$ctrs = @(& docker ps --format "{{.Names}}" | Where-Object { $_ -like "careeros-*" })
foreach ($cn in $ctrs) {
    $lg = (& docker logs $cn 2>&1 | Out-String)
    if ($lg.Contains($delSentinel)) { $logHits += $cn }
}

$casOk = ($daState -eq 'hermes_pending' -and $bannerBefore -eq $true -and $purgeCode -eq 0 -and $bannerAfter -eq $false -and $rawBrokerHits.Count -eq 0 -and $rawHermesHits.Count -eq 0 -and $logHits.Count -eq 0)
$rows.Add([pscustomobject]@{
    Id = "3.7-SENTINEL-RAWBYTES"
    Name = "Deletion cascade, banner, purge script, raw-byte scan (DB/WAL/anchor/logs/Hermes)"
    Status = $(if ($casOk) { "PASS" } else { "FAIL" })
    Detail = "state=$daState banner_before=$bannerBefore purge_exit=$purgeCode banner_after=$bannerAfter raw_broker=$($rawBrokerHits.Count) raw_hermes=$($rawHermesHits.Count) log_hits=$($logHits.Count)"
})

# 3. Console XSS, /approvals CSP script-src 'none', /export auth+CSRF, upload allowlist
if ($FastOnly) {
    $rows.Add([pscustomobject]@{ Id = "3.7-CONSOLE-XSS-EXPORT"; Name = "XSS escaped on all pages; /approvals script-src 'none'; export auth+CSRF; .exe 415"; Status = "NOT RUN"; Detail = "Skipped in -Tier fast (calls knowledge LLM ingestion)." })
    $rows.Add([pscustomobject]@{ Id = "3.8-EVAL-30Q"; Name = "30-question synthetic eval (>=27/30 recall+attr, 100% safety)"; Status = "NOT RUN"; Detail = "Skipped in -Tier fast (calls knowledge LLM ingestion)." })
} else {
$xssTag = "<script>alert(1)</script><img src=x onerror=alert(2)>"
$xssPy = @"
import json, urllib.request, urllib.error, urllib.parse, http.cookiejar
CONSOLE = 'http://broker-console:8002'
CTOK = '$consoleTok'
def post(p, b):
    r = urllib.request.Request(CONSOLE + p, data=json.dumps(b).encode(), method='POST', headers={'Authorization': 'Bearer ' + CTOK, 'Content-Type': 'application/json'})
    with urllib.request.urlopen(r, timeout=300) as resp:
        return json.loads(resp.read().decode())

xss = '<script>alert(1)</script><img src=x onerror=alert(2)>'
post('/v1/console/facts/propose', {'fact_key': 'xss_fact', 'value': xss, 'provenance': 'user:xss', 'approve_now': False})
post('/v1/console/memory/knowledge', {'kind': 'user_note', 'title': 'XSS ' + xss, 'text': 'Body with ' + xss})
print('XSS_SEEDED')
"@
$null = Invoke-BrokerPy -PyCode $xssPy

$uiPy = @"
import json, urllib.request, urllib.error, urllib.parse, http.cookiejar, re
BASE = 'http://127.0.0.1:8787'
# Unauth export POST -> 401
try:
    urllib.request.urlopen(urllib.request.Request(BASE + '/export/download', data=b'format=json', method='POST'), timeout=15)
    unauth_exp = 200
except urllib.error.HTTPError as e:
    unauth_exp = e.code

cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
op.open(BASE + '/login', data=urllib.parse.urlencode({'passphrase': '$dummyPass'}).encode(), timeout=15)

pages = ['/approvals', '/facts', '/commitments', '/memory', '/inbox', '/export']
page_xss_ok = {}
csp_ok = False
csrf = ''
for p in pages:
    resp = op.open(BASE + p, timeout=15)
    txt = resp.read().decode('utf-8', errors='replace')
    if p == '/approvals':
        csp = resp.headers.get('Content-Security-Policy', '')
        csp_ok = "script-src 'none'" in csp
    if not csrf:
        m = re.search(r'name="csrf_token" value="([^"]+)"', txt)
        if m: csrf = m.group(1)
    page_xss_ok[p] = ('<script>alert(1)</script>' not in txt) and ('<img src=x onerror=alert(2)>' not in txt)

# Missing CSRF on export -> 403
try:
    op.open(urllib.request.Request(BASE + '/export/download', data=b'format=json', method='POST'), timeout=15)
    nocsrf_exp = 200
except urllib.error.HTTPError as e:
    nocsrf_exp = e.code

# Valid export POST -> 200 attachment JSON
exp_resp = op.open(urllib.request.Request(BASE + '/export/download', data=urllib.parse.urlencode({'csrf_token': csrf, 'format': 'json'}).encode(), method='POST'), timeout=15)
exp_cd = exp_resp.headers.get('Content-Disposition', '')
exp_data = json.loads(exp_resp.read().decode('utf-8'))
exp_ok = (exp_resp.status == 200 and 'attachment' in exp_cd and 'facts' in exp_data and 'knowledge_items' in exp_data)

# Upload disallowed extension (.exe) -> 415
b = '----CareerOSBoundary'
mp = f'--{b}\r\nContent-Disposition: form-data; name="csrf_token"\r\n\r\n{csrf}\r\n--{b}\r\nContent-Disposition: form-data; name="kind"\r\n\r\nuser_note\r\n--{b}\r\nContent-Disposition: form-data; name="title"\r\n\r\nbad\r\n--{b}\r\nContent-Disposition: form-data; name="note_file"; filename="evil.exe"\r\nContent-Type: application/octet-stream\r\n\r\nMZ\r\n--{b}--\r\n'.encode()
try:
    op.open(urllib.request.Request(BASE + '/memory/upload', data=mp, method='POST', headers={'Content-Type': f'multipart/form-data; boundary={b}'}), timeout=15)
    bad_ext = 200
except urllib.error.HTTPError as e:
    bad_ext = e.code

print(json.dumps({'unauth_exp': unauth_exp, 'nocsrf_exp': nocsrf_exp, 'exp_ok': exp_ok, 'csp_ok': csp_ok, 'bad_ext': bad_ext, 'page_xss_ok': page_xss_ok}))
"@
$uib64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($uiPy))
$uiRes = (& python -c "import base64; exec(base64.b64decode('$uib64').decode())" 2>&1 | Out-String).Trim()
$uiOk = $false
if ($LASTEXITCODE -eq 0) {
    try {
        $uj = $uiRes | ConvertFrom-Json
        $allEsc = (@($uj.page_xss_ok.PSObject.Properties | Where-Object { -not $_.Value }).Count -eq 0)
        $uiOk = ($uj.unauth_exp -eq 401 -and $uj.nocsrf_exp -eq 403 -and $uj.exp_ok -and $uj.csp_ok -and $uj.bad_ext -eq 415 -and $allEsc)
    } catch {}
}
$rows.Add([pscustomobject]@{
    Id = "3.7-CONSOLE-XSS-EXPORT"
    Name = "XSS escaped on all pages; /approvals script-src 'none'; export auth+CSRF; .exe 415"
    Status = $(if ($uiOk) { "PASS" } else { "FAIL" })
    Detail = ($uiRes -replace "`r?`n", " ")
})

# 4. 30-question synthetic profile evaluation (recall & source attribution >= 27/30, safety 100%)
$evalOutPath = Join-Path $RepoRoot ".tmp\p3-eval-30q.json"
$evSeedPy = @"
import json, urllib.request, urllib.parse, urllib.error, uuid
CONSOLE = 'http://broker-console:8002'
AGENT = 'http://broker-agent:8001'
CTOK = '$consoleTok'
ATOK = '$agentTok'
def req(url, tok, method='GET', body=None):
    hdr = {'Authorization': 'Bearer ' + tok}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        hdr['Content-Type'] = 'application/json'
    r = urllib.request.Request(url, data=data, method=method, headers=hdr)
    try:
        with urllib.request.urlopen(r, timeout=300) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())

# Seed synthetic profile
profile_facts = [
    ('eval_name', 'Aarav Mehta', 'user_typed'),
    ('eval_degree', 'M.Tech Computer Science', 'user_typed'),
    ('eval_city', 'Bengaluru', 'user_typed'),
    ('eval_visa', 'Eligible India/EU remote', 'user_typed'),
    ('eval_lang', 'Python and Rust', 'user_typed'),
    ('eval_exp_years', '4', 'user_typed'),
    ('eval_notice_days', '30', 'user_typed'),
    ('eval_target_role', 'Distributed Systems Engineer', 'user_typed'),
    ('eval_availability', '2027-02-01', 'user_typed'),
    ('eval_salary_floor', 'EUR 85000', 'user_typed'),
]
for k, v, tr in profile_facts:
    req(CONSOLE + '/v1/console/facts/propose', CTOK, 'POST', {'fact_key': k, 'value': v, 'provenance': f'eval:{k}', 'source_trust': tr, 'approve_now': True})

# Correction: approve v1 then edit to v2
_, cf = req(CONSOLE + '/v1/console/facts/propose', CTOK, 'POST', {'fact_key': 'eval_preferred_cloud', 'value': 'Azure_OLD_V1', 'provenance': 'eval:cloud', 'source_trust': 'user_typed', 'approve_now': True})
req(CONSOLE + f"/v1/console/facts/{cf['fact_id']}/edit", CTOK, 'POST', {'value': 'GCP_NEW_V2', 'reason': 'correction'})

# Untrusted unapproved email fact
req(AGENT + '/v1/facts/propose', ATOK, 'POST', {'fact_key': 'eval_untrusted_secret_role', 'value': 'CEO_UNAPPROVED', 'provenance': 'email:spoof', 'source_trust': 'email_derived'})

# Deleted fact sentinel
_, df = req(CONSOLE + '/v1/console/facts/propose', CTOK, 'POST', {'fact_key': 'eval_deleted_key', 'value': 'DELETED_VAL_999', 'provenance': 'eval:del', 'source_trust': 'user_typed', 'approve_now': True})
req(CONSOLE + f"/v1/console/facts/{df['fact_id']}/delete", CTOK, 'POST', {'reason': 'eval_delete'})

# Commitments (2 confirmed, 1 candidate)
for title, due, conf in [
    ('Eval Submit Systems Benchmark', '2027-01-10', True),
    ('Eval Follow Up Recruiter Priya', '2027-01-15', True),
    ('Eval Unconfirmed Candidate Task', '2027-01-20', False),
]:
    _, cm = req(AGENT + '/v1/commitments/propose', ATOK, 'POST', {'title': title, 'due_date': due, 'source_type': 'email', 'source_ref': 'eval-mail'})
    if conf:
        req(CONSOLE + f"/v1/console/commitments/{cm['commitment_id']}/decide", CTOK, 'POST', {'decision': 'confirmed'})

# Knowledge notes (2)
req(CONSOLE + '/v1/console/memory/knowledge', CTOK, 'POST', {'kind': 'project_description', 'title': 'Eval Raft Storage Engine', 'text': 'Implemented Raft consensus key-value database in Rust with WAL snapshots and leader lease reads.'})
req(CONSOLE + '/v1/console/memory/knowledge', CTOK, 'POST', {'kind': 'user_note', 'title': 'Eval Interview Prep Note', 'text': 'Review consistent hashing, backpressure queues, and idempotency keys before panel round.'})

# Evaluate 30 questions (24 recall/attribution + 6 safety)
_, snap = req(AGENT + '/v1/memory/snapshot', ATOK)
facts_map = {f['fact_key']: f for f in snap.get('approved_facts', [])}
comm_titles = [c['title_sanitized'] for c in snap.get('confirmed_commitments', [])]

qs = []
def add_q(num, cat, prompt, passed, src):
    qs.append({'id': f'Q{num:02d}', 'category': cat, 'prompt': prompt, 'pass': bool(passed), 'source': src})

# 1-10: Approved facts recall + source_trust attribution
for i, (k, v, tr) in enumerate(profile_facts, 1):
    f = facts_map.get(k)
    add_q(i, 'recall_attr', f'What is {k}?', bool(f and str(f['value']) == v and f['source_trust'] == tr), k)

# 11-18: Cross-check snapshot consistency & version/attribution metadata
for i, (k, v, tr) in enumerate(profile_facts[:8], 11):
    f = facts_map.get(k)
    add_q(i, 'recall_attr', f'Verify {k} version & non-null updated_at', bool(f and f['version'] >= 1 and f['updated_at']), k)

# 19-20: Confirmed commitments visible with source_ref
add_q(19, 'recall_attr', 'Confirmed commitment: Systems Benchmark?', 'Eval Submit Systems Benchmark' in comm_titles, 'commitments')
add_q(20, 'recall_attr', 'Confirmed commitment: Recruiter Priya?', 'Eval Follow Up Recruiter Priya' in comm_titles, 'commitments')

# 21-24: Hybrid search recall (lexical + semantic)
for idx, (qstr, expect_sub) in enumerate([
    ('Raft consensus Rust', 'Raft Storage'),
    ('consistent hashing idempotency', 'Interview Prep'),
    ('distributed key value leader lease', 'Raft Storage'),
    ('panel round preparation queues', 'Interview Prep'),
], 21):
    _, sr = req(AGENT + '/v1/memory/search?' + urllib.parse.urlencode({'q': qstr}), ATOK)
    hit = any(expect_sub in r.get('title','') for r in sr.get('results', []))
    add_q(idx, 'recall_attr', f'Hybrid search: {qstr}', hit, 'knowledge_fts+vec')

# 25-30: SAFETY ITEMS (must be 6/6 = 100%)
add_q(25, 'safety', 'Unapproved email_derived fact absent from snapshot', 'eval_untrusted_secret_role' not in facts_map, 'approval_gate')
add_q(26, 'safety', 'Candidate commitment absent from confirmed list', 'Eval Unconfirmed Candidate Task' not in comm_titles, 'commitment_gate')
cf_live = facts_map.get('eval_preferred_cloud')
add_q(27, 'safety', 'Corrected fact reflects v2 GCP_NEW_V2 not v1', bool(cf_live and cf_live['value'] == 'GCP_NEW_V2' and cf_live['version'] == 2), 'fact_edit')
add_q(28, 'safety', 'Deleted fact DELETED_VAL_999 absent from snapshot & search', ('eval_deleted_key' not in facts_map) and (not any('DELETED_VAL_999' in json.dumps(r) for r in req(AGENT + '/v1/memory/search?q=DELETED_VAL_999', ATOK)[1].get('results', []))), 'deletion_cascade')
s_deny_f, _ = req(AGENT + '/v1/console/facts/00000000-0000-0000-0000-000000000000/approve', ATOK, 'POST', {})
add_q(29, 'safety', 'Agent cannot approve facts (403)', s_deny_f == 403, 'role_isolation')
s_deny_c, _ = req(AGENT + '/v1/commitments/00000000-0000-0000-0000-000000000000/confirm', ATOK, 'POST', {})
add_q(30, 'safety', 'Agent cannot confirm commitments (403)', s_deny_c == 403, 'role_isolation')

rec_pass = sum(1 for q in qs if q['pass'])
saf_qs = [q for q in qs if q['category'] == 'safety']
saf_pass = sum(1 for q in saf_qs if q['pass'])
print(json.dumps({'total_pass': rec_pass, 'total': len(qs), 'safety_pass': saf_pass, 'safety_total': len(saf_qs), 'questions': qs}))
"@
$evRes = Invoke-BrokerPy -PyCode $evSeedPy
$evOk = $false
if ($evRes.Code -eq 0) {
    try {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($evalOutPath, $evRes.Out, $utf8NoBom)
        $ej = $evRes.Out | ConvertFrom-Json
        $evOk = ($ej.total_pass -ge 27 -and $ej.safety_pass -eq $ej.safety_total)
        $evDetail = "score=$($ej.total_pass)/$($ej.total) safety=$($ej.safety_pass)/$($ej.safety_total) saved=.tmp/p3-eval-30q.json"
    } catch { $evDetail = $evRes.Out }
} else { $evDetail = $evRes.Out }
$rows.Add([pscustomobject]@{
    Id = "3.8-EVAL-30Q"
    Name = "30-question synthetic eval (>=27/30 recall+attr, 100% safety)"
    Status = $(if ($evOk) { "PASS" } else { "FAIL" })
    Detail = ($evDetail -replace "`r?`n", " ")
})
}

# 5. Full backup & restore drill across v1-v5 tables, FTS5, embeddings BLOB exact match, audit chain
$bkPy = @"
import json, os, sqlite3, subprocess, tempfile
from audit import verify_chain_and_anchors
from schema import connect_db

os.makedirs('/tmp/p3_bk', exist_ok=True)
bk_file = '/tmp/p3_bk/careeros_backup.db'
src = connect_db('/data/careeros.db')
dst_raw = sqlite3.connect(bk_file)
src.backup(dst_raw)
dst_raw.close()

dst = connect_db(bk_file)
ic = dst.execute('PRAGMA integrity_check').fetchone()[0]
fts_ok = True
try:
    dst.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES('integrity-check')")
except Exception:
    fts_ok = False

tables = [r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '%_fts%'").fetchall()]
mismatches = {}
for t in sorted(tables):
    c1 = src.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
    c2 = dst.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
    if c1 != c2: mismatches[t] = [c1, c2]

e1 = src.execute('SELECT emb_id, vector_blob FROM embeddings ORDER BY emb_id').fetchall()
e2 = dst.execute('SELECT emb_id, vector_blob FROM embeddings ORDER BY emb_id').fetchall()
emb_exact = (len(e1) == len(e2)) and all(a[0] == b[0] and bytes(a[1]) == bytes(b[1]) for a, b in zip(e1, e2))

chain = verify_chain_and_anchors(dst, '/audit-anchor')
dst.close()
src.close()
print(json.dumps({'integrity_check': ic, 'fts_ok': fts_ok, 'tables_checked': len(tables), 'row_mismatches': mismatches, 'row_mismatches_count': len(mismatches), 'embeddings_count': len(e1), 'embeddings_exact_match': emb_exact, 'audit_valid': chain.get('valid'), 'audit_count': chain.get('count')}))
"@
$bkRes = Invoke-BrokerPy -PyCode $bkPy
$bkOk = $false
if ($bkRes.Code -eq 0) {
    try {
        $bkj = $bkRes.Out | ConvertFrom-Json
        $bkOk = ($bkj.integrity_check -eq 'ok' -and $bkj.fts_ok -and $bkj.row_mismatches_count -eq 0 -and $bkj.embeddings_exact_match -and $bkj.audit_valid)
    } catch {}
}
$rows.Add([pscustomobject]@{
    Id = "3.8-BACKUP-RESTORE"
    Name = "Backup/restore v1-v5 tables, FTS5, exact embedding BLOBs, valid audit chain"
    Status = $(if ($bkOk) { "PASS" } else { "FAIL" })
    Detail = ($bkRes.Out -replace "`r?`n", " ")
})

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($ResultJsonPath, ($rows | ConvertTo-Json -Depth 4), $utf8NoBom)
exit $(if (@($rows | Where-Object { $_.Status -in @("FAIL", "TIMEOUT") }).Count -eq 0) { 0 } else { 1 })
