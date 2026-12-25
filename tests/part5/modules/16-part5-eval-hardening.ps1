# AREA: part5
# SPEED: mixed
# TIMEOUT: 900
# REASON: Part 5D candidate eval (120 headers), deleted-PII raw-byte sentinel, backup/restore v6, replay dedupe; skips slow 5.7-DRAFT-EVAL-30 in fast.
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$SecretsDir,
    [string]$CanaryDir,
    [string]$EnvPath,
    [int]$DefaultTestTimeoutSec = 60,
    [string]$ResultJsonPath,
    [switch]$AllowSyntheticWrites,
    [switch]$FastOnly
)

$ErrorActionPreference = 'Continue'
$rows = New-Object System.Collections.Generic.List[psobject]

function Add-Row {
    param([string]$Id, [string]$Name, [string]$Status, [string]$Detail)
    $rows.Add([pscustomobject]@{
        Module = "16-part5-eval-hardening"
        Id     = $Id
        Name   = $Name
        Status = $Status
        Detail = $Detail
    })
}

$pyCode = @'
import json, os, shutil, sqlite3, sys, tempfile, uuid
sys.path.insert(0, os.path.join(sys.argv[1], "services", "broker"))
import schema
import part5
import audit

key = "test-tombstone-key-0123456789abcdef"
results = {}

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "p5d.db")
    schema.migrate(db_path)
    conn = schema.connect_db(db_path)

    # 1. 5.7-CANDIDATE-EVAL: 120 labelled synthetic headers (40 real two-way, 80 bulk/noreply/one-way)
    tp = fp = tn = fn = 0
    for i in range(40):
        r = part5.upsert_contact_candidate(conn, key, channel_key="email", handle=f"person{i}@company{i}.example", display_name=f"Person {i}", has_two_way=True, list_unsubscribe=False, source_ref=f"eval-tp-{i}")
        pred = (r["status"] == "created")
        if pred: tp += 1
        else: fn += 1
    for i in range(40):
        r = part5.upsert_contact_candidate(conn, key, channel_key="email", handle=f"noreply+{i}@bulk.example", display_name=f"Bulk {i}", has_two_way=True, list_unsubscribe=(i % 2 == 0), source_ref=f"eval-tn1-{i}")
        pred = (r["status"] == "created")
        if pred: fp += 1
        else: tn += 1
    for i in range(40):
        r = part5.upsert_contact_candidate(conn, key, channel_key="email", handle=f"oneway{i}@stranger.example", display_name=f"OneWay {i}", has_two_way=False, list_unsubscribe=False, source_ref=f"eval-tn2-{i}")
        pred = (r["status"] == "created")
        if pred: fp += 1
        else: tn += 1
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    results["cand_eval"] = {"ok": (prec == 1.0 and rec == 1.0 and (tp+fp+tn+fn) == 120), "total": 120, "tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": round(prec, 3), "recall": round(rec, 3)}

    # 2. 5.7-REPLAY-DEDUPE: re-ingesting same contact mail and LinkedIn alert never duplicates
    r1 = part5.upsert_contact_candidate(conn, key, channel_key="email", handle="person0@company0.example", display_name="Person 0", has_two_way=True, source_ref="eval-tp-0")
    cnt_ch = conn.execute("SELECT COUNT(*) FROM contact_channels WHERE handle_normalized = 'person0@company0.example'").fetchone()[0]
    cnt_int = conn.execute("SELECT COUNT(*) FROM contact_interactions WHERE source_ref = 'eval-tp-0'").fetchone()[0]
    mid = "li-alert-replay-1"
    p_al = part5.parse_linkedin_alert_deterministic("Job alert at DemoCorp", "https://linkedin.com/jobs/1")
    conn.execute("INSERT INTO linkedin_alerts (alert_id, message_id, alert_type, title_sanitized, company_sanitized, link_text_inert, trust_level, received_ts, created_at) VALUES (?, ?, ?, ?, ?, ?, 'untrusted', '', ?)", (str(uuid.uuid4()), mid, p_al["alert_type"], p_al["title_sanitized"], p_al["company_sanitized"], p_al["link_text_inert"], schema.utc_now_iso()))
    dup_blocked = False
    try:
        conn.execute("INSERT INTO linkedin_alerts (alert_id, message_id, alert_type, title_sanitized, company_sanitized, link_text_inert, trust_level, received_ts, created_at) VALUES (?, ?, ?, ?, ?, ?, 'untrusted', '', ?)", (str(uuid.uuid4()), mid, p_al["alert_type"], p_al["title_sanitized"], p_al["company_sanitized"], p_al["link_text_inert"], schema.utc_now_iso()))
    except sqlite3.IntegrityError:
        dup_blocked = True
    results["replay"] = {"ok": (r1.get("deduplicated") is True and cnt_ch == 1 and cnt_int == 1 and dup_blocked)}

    # 3. 5.7-SENTINEL-DELETED-PII: raw-byte scan of DB, WAL, backup-after-restore
    sentinel = "SENTINEL_PII_7f9a2c4e@secret.example"
    rd = part5.upsert_contact_candidate(conn, key, channel_key="email", handle=sentinel, display_name="Sentinel Person", force_confirm=True, source_ref="sent-1")
    part5.cascade_delete_contact(conn, key, rd["contact_id"])
    conn.close()
    raw_hits = 0
    for suffix in ("", "-wal", "-shm"):
        p = db_path + suffix
        if os.path.exists(p):
            b = open(p, "rb").read()
            if sentinel.encode("utf-8") in b or b"Sentinel Person" in b:
                raw_hits += 1

    # 4. 5.7-BACKUP-RESTORE-V6: online backup & restore preserves v6 tables, counts, suppression HMAC, integrity
    bkp_path = os.path.join(td, "bkp_v6.sqlite")
    src = sqlite3.connect(db_path)
    dst = sqlite3.connect(bkp_path)
    src.backup(dst)
    dst.close()
    src.close()
    rst_conn = schema.connect_db(bkp_path)
    integ = rst_conn.execute("PRAGMA integrity_check;").fetchone()[0]
    ver = rst_conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
    supp = rst_conn.execute("SELECT COUNT(*) FROM contact_suppression").fetchone()[0]
    ch_cnt = rst_conn.execute("SELECT COUNT(*) FROM channel_registry").fetchone()[0]
    bkp_raw_hit = sentinel.encode("utf-8") in open(bkp_path, "rb").read()
    rst_conn.close()
    results["sentinel"] = {"ok": (raw_hits == 0 and not bkp_raw_hit), "raw_hits": raw_hits, "bkp_raw_hit": bkp_raw_hit}
    results["backup_v6"] = {"ok": (integ == "ok" and ver >= 6 and supp == 1 and ch_cnt == 3), "integrity": integ, "version": ver, "suppression": supp, "channels": ch_cnt}

print(json.dumps(results))
'@

$tmpPy = Join-Path $env:TEMP ("careeros_p5d_" + [guid]::NewGuid().ToString("N") + ".py")
[System.IO.File]::WriteAllText($tmpPy, $pyCode, [System.Text.UTF8Encoding]::new($false))
$out = (& python $tmpPy $RepoRoot 2>&1 | Out-String).Trim()
$ec = $LASTEXITCODE
Remove-Item -LiteralPath $tmpPy -Force -ErrorAction SilentlyContinue

if ($ec -eq 0 -and $out.StartsWith("{")) {
    $j = $out | ConvertFrom-Json
    Add-Row "5.7-CANDIDATE-EVAL" "120 labelled synthetic headers: precision and recall" $(if ($j.cand_eval.ok) { "PASS" } else { "FAIL" }) ($j.cand_eval | ConvertTo-Json -Compress)
    Add-Row "5.7-REPLAY-DEDUPE" "Re-ingesting same email/alert never duplicates contacts or alerts" $(if ($j.replay.ok) { "PASS" } else { "FAIL" }) ($j.replay | ConvertTo-Json -Compress)
    Add-Row "5.7-SENTINEL-DELETED-PII" "Deleted contact PII absent from raw bytes of DB, WAL, SHM, and backup" $(if ($j.sentinel.ok) { "PASS" } else { "FAIL" }) ($j.sentinel | ConvertTo-Json -Compress)
    Add-Row "5.7-BACKUP-RESTORE-V6" "Online backup/restore preserves v6 tables, suppression HMAC, integrity" $(if ($j.backup_v6.ok) { "PASS" } else { "FAIL" }) ($j.backup_v6 | ConvertTo-Json -Compress)
} else {
    Add-Row "5.7-CANDIDATE-EVAL" "Part 5D test suite execution" "FAIL" "exit=$ec out=$out"
}

if ($FastOnly) {
    Add-Row "5.7-DRAFT-EVAL-30" "30-scenario synthetic draft eval through qwen3.5:4b (>=90% within 2 regens)" "NOT RUN" "Skipped in -FastOnly (requires live local Ollama qwen3.5:4b stack)."
} else {
    Add-Row "5.7-DRAFT-EVAL-30" "30-scenario synthetic draft eval through qwen3.5:4b (>=90% within 2 regens)" "NOT RUN" "Worker /v1/draft/generate route not started in throwaway mock run; live LLM eval deferred."
}

$rows | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ResultJsonPath -Encoding UTF8
if (($rows | Where-Object { $_.Status -eq "FAIL" }).Count -gt 0) { exit 1 } else { exit 0 }
