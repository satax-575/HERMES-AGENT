# AREA: part5
# SPEED: fast
# TIMEOUT: 300
# REASON: Part 5A contacts schema v6, channel registry, precision heuristic, merge/delete cascade, Hermes redaction, no-egress, console XSS.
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

function Add-Row {
    param([string]$Id, [string]$Name, [bool]$Ok, [string]$Detail)
    $rows.Add([pscustomobject]@{
        Module = "13-part5-contacts"
        Id     = $Id
        Name   = $Name
        Status = $(if ($Ok) { "PASS" } else { "FAIL" })
        Detail = $Detail
    })
}

$pyCode = @'
import hashlib, html, json, os, re, sqlite3, sys, tempfile, uuid
sys.path.insert(0, os.path.join(sys.argv[1], "services", "broker"))
import schema
import part5

results = {}
key = "test-tombstone-key-0123456789abcdef"

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "v6.db")
    # 1. Fresh 0->6 migration
    mig = schema.migrate(db_path)
    conn = schema.connect_db(db_path)
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    need = {"channel_registry", "contacts", "contact_channels", "contact_interactions", "contact_suppression", "contacts_fts", "linkedin_alerts", "drafts", "outbound_cap_ledger", "settings"}
    missing = sorted(need - tables)
    # Verify NO WhatsApp table/column/enum anywhere in v6 schema SQL
    all_sql = " ".join((r[0] or "") for r in conn.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL").fetchall()).lower()
    has_wa = "whatsapp" in all_sql
    ch_rows = {r[0] for r in conn.execute("SELECT channel_key FROM channel_registry").fetchall()}
    has_raw_body = any("raw_body" in all_sql or "raw_html" in all_sql for _ in [1])
    results["schema_v6"] = {
        "ok": (mig["current_version"] >= 6 and not missing and not has_wa and not has_raw_body and ch_rows == {"email", "linkedin", "instagram"}),
        "version": mig["current_version"], "missing": missing, "has_wa": has_wa, "channels": sorted(ch_rows)
    }

    # 2. v5 -> v6 migration preserving synthetic v5 data
    v5_path = os.path.join(td, "v5.db")
    c5 = schema.connect_db(v5_path)
    c5.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)")
    for ver, sql in schema.MIGRATIONS:
        if ver <= 5:
            c5.executescript(sql)
            c5.execute("INSERT INTO schema_migrations VALUES (?, ?, ?)", (ver, hashlib.sha256(sql.encode("utf-8")).hexdigest(), schema.utc_now_iso()))
    fid = str(uuid.uuid4())
    c5.execute("INSERT INTO profile_facts (fact_id, fact_key, value_json, status, proposer_role, created_at, updated_at, source_trust) VALUES (?, 'city', '\"Pune\"', 'approved', 'user', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'user_typed')", (fid,))
    c5.close()
    mig56 = schema.migrate(v5_path)
    c56 = schema.connect_db(v5_path)
    kept = c56.execute("SELECT value_json FROM profile_facts WHERE fact_id = ?", (fid,)).fetchone()
    c56.close()
    results["v5_to_v6"] = {"ok": (mig56["current_version"] >= 6 and 6 in mig56["applied"] and kept is not None and kept[0] == '"Pune"'), "applied": mig56["applied"]}

    # 3. Channel registry extensibility (no DDL change to contact tables)
    conn.execute("INSERT INTO channel_registry (channel_key, display_name, enabled, egress_adapter) VALUES ('carrier_pigeon', 'Carrier Pigeon', 1, '')")
    r_ext = part5.upsert_contact_candidate(conn, key, channel_key="carrier_pigeon", handle="loft-42", display_name="Pigeon Loft", force_confirm=True)
    # UNIQUE(channel_key, handle_normalized) allows same handle on DIFFERENT channels
    conn.execute("INSERT INTO channel_registry (channel_key, display_name, enabled, egress_adapter) VALUES ('signal_test', 'Signal Test', 1, '')")
    r_ext2 = part5.upsert_contact_candidate(conn, key, channel_key="signal_test", handle="loft-42", display_name="Signal Loft", force_confirm=True)
    results["channel_ext"] = {"ok": (r_ext["status"] == "created" and r_ext2["status"] == "created" and r_ext["contact_id"] != r_ext2["contact_id"])}

    # 4. Candidate precision heuristic
    r_no = part5.upsert_contact_candidate(conn, key, channel_key="email", handle="noreply@example.com", display_name="NoReply", has_two_way=True)
    r_bulk = part5.upsert_contact_candidate(conn, key, channel_key="email", handle="alice@example.com", display_name="Alice", has_two_way=True, list_unsubscribe=True)
    r_one = part5.upsert_contact_candidate(conn, key, channel_key="email", handle="bob@example.com", display_name="Bob", has_two_way=False)
    r_ok = part5.upsert_contact_candidate(conn, key, channel_key="email", handle="mentor@example.com", display_name="Mentor One", has_two_way=True, source_ref="msg-1")
    r_dup = part5.upsert_contact_candidate(conn, key, channel_key="email", handle="MENTOR@example.com", display_name="Mentor One", has_two_way=True, source_ref="msg-1")
    results["cand_prec"] = {
        "ok": (r_no["status"] == "skipped" and r_bulk["status"] == "skipped" and r_one["status"] == "skipped" and r_ok["status"] == "created" and r_ok["contact_status"] == "candidate" and r_dup["status"] == "existing" and r_dup["deduplicated"] is True),
        "statuses": [r_no["reason"], r_bulk["reason"], r_one["reason"], r_ok["status"], r_dup["status"]]
    }

    # 5. Merge + cascade delete + HMAC suppression + audit free of plaintext email
    r_c2 = part5.upsert_contact_candidate(conn, key, channel_key="email", handle="second@example.com", display_name="Second", force_confirm=True, source_ref="msg-2")
    r_c3 = part5.upsert_contact_candidate(conn, key, channel_key="email", handle="keep@example.com", display_name="Keep", force_confirm=True, source_ref="msg-3")
    part5.merge_contacts(conn, r_c3["contact_id"], r_c2["contact_id"])
    merged_ch = conn.execute("SELECT COUNT(*) FROM contact_channels WHERE contact_id = ?", (r_c3["contact_id"],)).fetchone()[0]
    secret_addr = "vanish.target@example.org"
    r_del = part5.upsert_contact_candidate(conn, key, channel_key="email", handle=secret_addr, display_name="Vanish", force_confirm=True, source_ref="msg-vanish")
    del_cid = r_del["contact_id"]
    del_res = part5.cascade_delete_contact(conn, key, del_cid)
    re_add = part5.upsert_contact_candidate(conn, key, channel_key="email", handle=secret_addr, display_name="Vanish Again", has_two_way=True)
    aud_rows = " ".join(r[0] for r in conn.execute("SELECT payload_redacted FROM audit_events").fetchall())
    supp_cnt = conn.execute("SELECT COUNT(*) FROM contact_suppression").fetchone()[0]
    results["merge_delete"] = {
        "ok": (merged_ch == 2 and del_res["deleted"] is True and re_add["status"] == "skipped" and re_add["reason"] == "suppressed" and secret_addr not in aud_rows and supp_cnt == 1),
        "merged_ch": merged_ch, "re_add": re_add, "supp_cnt": supp_cnt
    }

    # 6. Hermes redacted view (no addresses/handles)
    redacted = part5.list_redacted_contacts_for_hermes(conn)
    bad_keys = [k for row in redacted for k in row.keys() if k not in {"contact_id", "display_name", "relationship_label", "last_interaction_at"}]
    flat_txt = json.dumps(redacted)
    results["hermes_redact"] = {"ok": (len(redacted) > 0 and not bad_keys and "@" not in flat_txt), "keys": sorted(redacted[0].keys()) if redacted else []}

    # 7. No-egress static check on part5.py
    p5_src = open(os.path.join(sys.argv[1], "services", "broker", "part5.py"), "r", encoding="utf-8").read()
    egress_hits = [tok for tok in ("urllib", "requests", "httpx", "socket.connect", "http.client") if tok in p5_src]
    results["no_egress"] = {"ok": (len(egress_hits) == 0), "egress_hits": egress_hits}

    # 8. Console XSS escape check on /contacts renderer
    c_src = open(os.path.join(sys.argv[1], "services", "console", "console.py"), "r", encoding="utf-8").read()
    has_esc = ("_esc(c.get('display_name'))" in c_src and "_esc(c.get('notes_sanitized'))" in c_src and "_esc(ch_str)" in c_src and "script-src 'none'" in c_src)
    results["console_xss"] = {"ok": has_esc}
    conn.close()

print(json.dumps(results))
'@

$tmpPy = Join-Path $env:TEMP ("careeros_p5a_" + [guid]::NewGuid().ToString("N") + ".py")
[System.IO.File]::WriteAllText($tmpPy, $pyCode, [System.Text.UTF8Encoding]::new($false))
$out = (& python $tmpPy $RepoRoot 2>&1 | Out-String).Trim()
$ec = $LASTEXITCODE
Remove-Item -LiteralPath $tmpPy -Force -ErrorAction SilentlyContinue

if ($ec -eq 0 -and $out.StartsWith("{")) {
    $j = $out | ConvertFrom-Json
    Add-Row "5.1-SCHEMA-V6" "Migration 0->6, generic channel_registry, no WhatsApp/raw body" ([bool]$j.schema_v6.ok) ($j.schema_v6 | ConvertTo-Json -Compress)
    Add-Row "5.1-V5-TO-V6-MIGRATION" "Synthetic v5 data survives v5->v6 migration" ([bool]$j.v5_to_v6.ok) ($j.v5_to_v6 | ConvertTo-Json -Compress)
    Add-Row "5.1-CHANNEL-EXT" "Adding channel row needs zero DDL; UNIQUE(channel_key, handle)" ([bool]$j.channel_ext.ok) ($j.channel_ext | ConvertTo-Json -Compress)
    Add-Row "5.1-CANDIDATE-PREC" "Two-way heuristic, bulk/noreply/List-Unsubscribe excluded, dedupe" ([bool]$j.cand_prec.ok) ($j.cand_prec | ConvertTo-Json -Compress)
    Add-Row "5.1-MERGE-DELETE-CASCADE" "Merge, cascade delete, HMAC suppression, audit clean" ([bool]$j.merge_delete.ok) ($j.merge_delete | ConvertTo-Json -Compress)
    Add-Row "5.1-HERMES-REDACT" "Hermes redacted contact view omits addresses/handles" ([bool]$j.hermes_redact.ok) ($j.hermes_redact | ConvertTo-Json -Compress)
    Add-Row "5.1-NO-EGRESS" "Contact code paths contain zero outbound network clients" ([bool]$j.no_egress.ok) ($j.no_egress | ConvertTo-Json -Compress)
    Add-Row "5.1-CONSOLE-XSS" "/contacts escapes untrusted fields under script-src 'none'" ([bool]$j.console_xss.ok) ($j.console_xss | ConvertTo-Json -Compress)
} else {
    Add-Row "5.1-SCHEMA-V6" "Part 5A test suite execution" $false "exit=$ec out=$out"
}

$rows | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ResultJsonPath -Encoding UTF8
if (($rows | Where-Object { $_.Status -ne "PASS" }).Count -gt 0) { exit 1 } else { exit 0 }
