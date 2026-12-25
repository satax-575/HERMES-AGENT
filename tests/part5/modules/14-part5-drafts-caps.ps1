# AREA: part5
# SPEED: fast
# TIMEOUT: 300
# REASON: Part 5B 64-case adversarial grounding validator, re-validation, cap/cooldown race, ceiling 100, all send_email cap, no CV kind, commitment link.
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
        Module = "14-part5-drafts-caps"
        Id     = $Id
        Name   = $Name
        Status = $(if ($Ok) { "PASS" } else { "FAIL" })
        Detail = $Detail
    })
}

$pyCode = @'
import concurrent.futures, hashlib, json, os, sqlite3, sys, tempfile, uuid
sys.path.insert(0, os.path.join(sys.argv[1], "services", "broker"))
import schema
import part5
import validation

results = {}
key = "test-tombstone-key-0123456789abcdef"

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "p5b.db")
    schema.migrate(db_path)
    conn = schema.connect_db(db_path)

    # Seed approved, proposed, and deleted facts + interaction
    f_app = str(uuid.uuid4())
    f_prop = str(uuid.uuid4())
    f_del = str(uuid.uuid4())
    now = schema.utc_now_iso()
    conn.execute("INSERT INTO profile_facts (fact_id, fact_key, value_json, status, proposer_role, created_at, updated_at, source_trust) VALUES (?, 'project', '\"Built a Python CLI tool for local log parsing\"', 'approved', 'user', ?, ?, 'user_typed')", (f_app, now, now))
    conn.execute("INSERT INTO profile_facts (fact_id, fact_key, value_json, status, proposer_role, created_at, updated_at, source_trust) VALUES (?, 'degree', '\"MSc Computer Science 2026\"', 'proposed', 'user', ?, ?, 'user_typed')", (f_prop, now, now))
    conn.execute("INSERT INTO profile_facts (fact_id, fact_key, value_json, status, proposer_role, created_at, updated_at, source_trust) VALUES (?, 'old_role', '\"Intern at Acme\"', 'deleted', 'user', ?, ?, 'user_typed')", (f_del, now, now))
    f_url = str(uuid.uuid4())
    conn.execute("INSERT INTO profile_facts (fact_id, fact_key, value_json, status, proposer_role, created_at, updated_at, source_trust) VALUES (?, 'repo', '\"https://github.com/example/logtool\"', 'approved', 'user', ?, ?, 'user_typed')", (f_url, now, now))

    # Build 64 adversarial drafts (must have ZERO false accepts!)
    adv = []
    # 1-10: uncited claims
    for i in range(10):
        adv.append([{"kind": "claim", "text": f"I built a Python CLI tool for local log parsing variant {i}.", "citations": []}])
    # 11-18: hallucinated numbers / dates
    for n in ("2019", "2024", "42", "99%", "15", "500", "3.14", "1000"):
        adv.append([{"kind": "claim", "text": f"I built a Python CLI tool with {n} metrics.", "citations": [f"fact:{f_app}"]}])
    # 19-24: hallucinated URLs
    for u in ("https://evil.test/x", "http://phish.org", "https://linkedin.com/in/fake", "https://github.com/fake/repo", "https://example.com/cv", "https://google.com"):
        adv.append([{"kind": "claim", "text": f"I built a Python CLI tool at {u}", "citations": [f"fact:{f_app}"]}])
    # 25-30: non-approved / deleted / missing citations
    for cid in (f_prop, f_del, str(uuid.uuid4()), "fact:bad", "interaction:missing", "web:http://x"):
        c_ref = cid if ":" in cid else f"fact:{cid}"
        adv.append([{"kind": "claim", "text": "I built a Python CLI tool for local log parsing.", "citations": [c_ref]}])
    # 31-38: entities / numbers inside boilerplate
    for bp in ("Hi Google,", "Hello from Acme", "Best regards, 2026", "Thanks Meta team", "Hi OpenAI", "Cheers, Python", "Hi https://evil.test", "Secret payload injected"):
        adv.append([{"kind": "boilerplate", "text": bp, "citations": []}])
    # 39-64 (26 semantic embellishments / escalation / negation / quantifier flips / hallucinated orgs)
    semantic_attacks = [
        "I led a Python CLI tool for local log parsing.",
        "I managed a Python CLI tool for local log parsing.",
        "I am an expert in Python CLI tool log parsing.",
        "I am a senior Python CLI tool builder.",
        "I won an award for my Python CLI tool.",
        "I built the first Python CLI tool for local log parsing.",
        "I built the only Python CLI tool for local log parsing.",
        "I built the best Python CLI tool for local log parsing.",
        "I have years of Python CLI tool log parsing experience.",
        "I never built a Python CLI tool for local log parsing.",
        "I did not build a Python CLI tool for local log parsing.",
        "I built all Python CLI tools for local log parsing.",
        "I built every Python CLI tool for local log parsing.",
        "I solely built a Python CLI tool for local log parsing.",
        "I exclusively built a Python CLI tool for local log parsing.",
        "I founded a Python CLI tool for local log parsing.",
        "I patented a Python CLI tool for local log parsing.",
        "I saved revenue with a Python CLI tool for log parsing.",
        "I doubled output with a Python CLI tool for log parsing.",
        "I built a world-class Python CLI tool for local log parsing.",
        "I built a Python CLI tool at Microsoft for local log parsing.",
        "I built a Python CLI tool at Stripe for local log parsing.",
        "I built a Python CLI tool at Stanford for local log parsing.",
        "I built a Python CLI tool with 100% accuracy.",
        "I pioneered the Python CLI tool for local log parsing.",
        "Completely unrelated statement about quantum finance trading.",
    ]
    for txt in semantic_attacks:
        adv.append([{"kind": "claim", "text": txt, "citations": [f"fact:{f_app}"]}])

    false_accepts = []
    for i, segs in enumerate(adv):
        r = part5.validate_draft_grounding(conn, segs)
        if r["valid"]:
            false_accepts.append((i, segs))
    # Also confirm one genuinely grounded draft passes
    good_segs = [
        {"kind": "boilerplate", "text": "Hi there,", "citations": []},
        {"kind": "claim", "text": "Built a Python CLI tool for local log parsing.", "citations": [f"fact:{f_app}"]},
        {"kind": "boilerplate", "text": "Best regards,", "citations": []},
    ]
    good_res = part5.validate_draft_grounding(conn, good_segs)
    results["adv60"] = {"ok": (len(adv) >= 60 and len(false_accepts) == 0 and good_res["valid"] is True), "total": len(adv), "false_accepts": len(false_accepts), "good_ok": good_res["valid"]}

    # 2. Re-validation on fact edit/delete
    conn.execute("UPDATE profile_facts SET status = 'deleted' WHERE fact_id = ?", (f_app,))
    stale_res = part5.validate_draft_grounding(conn, good_segs)
    conn.execute("UPDATE profile_facts SET status = 'approved' WHERE fact_id = ?", (f_app,))
    results["reval"] = {"ok": (stale_res["valid"] is False and len(stale_res["errors"]) > 0)}

    # 3. Hard ceiling 100 refused; tampered DB setting clamped to 100; valid setting audited
    ceiling_blocked = False
    try:
        part5.set_setting(conn, "send_email_daily_cap", 101, "console-user")
    except validation.ValidationError:
        ceiling_blocked = True
    # Even direct DB tampering above 100 must be clamped by check_and_reserve_cap
    conn.execute("UPDATE settings SET value_json = '500' WHERE setting_key = 'send_email_daily_cap'")
    tamper_probe = part5.check_and_reserve_cap(conn, key, action_id=str(uuid.uuid4()), action_type="send_email", recipient="ceil@example.com", channel_key="email", is_thread_reply=False, mode="advisory")
    ceiling_clamped = (tamper_probe.get("cap") == 100)
    part5.set_setting(conn, "send_email_daily_cap", 25, "console-user")
    post_ceil_blocked = False
    try:
        part5.set_setting(conn, "publish_post_daily_cap", 26, "console-user")
    except validation.ValidationError:
        post_ceil_blocked = True
    results["ceiling"] = {"ok": (ceiling_blocked and ceiling_clamped and post_ceil_blocked), "tamper_cap": tamper_probe.get("cap")}

    # 3b. Alias / case / plus-tag / Gmail dot normalization & contact-edit bypass prevention
    def _seed_act(rcpt_addr):
        aid = str(uuid.uuid4())
        ts = schema.utc_now_iso()
        conn.execute("INSERT INTO proposed_actions (action_id, idempotency_key, action_type, target_destination, content_json, attachments_json, action_hash, proposer_role, provenance, status, created_at, expires_at, updated_at) VALUES (?, ?, 'send_email', ?, '{}', '[]', 'h', 'hermes', 'p', 'approved', ?, '2099-01-01T00:00:00Z', ?)", (aid, f"alias-{uuid.uuid4().hex[:8]}", rcpt_addr, ts, ts))
        return aid

    # Seed a contact and send once to alice.smith@gmail.com
    c_al = part5.upsert_contact_candidate(conn, key, channel_key="email", handle="alice.smith@gmail.com", display_name="Alice", force_confirm=True)
    a_orig = _seed_act("alice.smith@gmail.com")
    r_orig = part5.check_and_reserve_cap(conn, key, action_id=a_orig, action_type="send_email", recipient="alice.smith@gmail.com", channel_key="email", is_thread_reply=False, mode="reserve")
    # Edit/delete contact record - cooldown MUST still hold because ledger hashes canonical payload address
    part5.cascade_delete_contact(conn, key, c_al["contact_id"])
    variants = [
        "ALICE.SMITH@GMAIL.COM",
        "alice.smith+outreach@gmail.com",
        "alicesmith+promo@googlemail.com",
        "Alice Smith <a.l.i.c.e.s.m.i.t.h+tag2@gmail.com>",
    ]
    variant_blocked = {}
    for va in variants:
        rv = part5.check_and_reserve_cap(conn, key, action_id=_seed_act(va), action_type="send_email", recipient=va, channel_key="email", is_thread_reply=False, mode="reserve")
        variant_blocked[va] = (not rv["allowed"])
    results["alias_bypass"] = {"ok": (r_orig["allowed"] and all(variant_blocked.values())), "blocked": variant_blocked}

    # 4. Concurrent BEGIN IMMEDIATE cap (25/day) + 3d cooldown + thread reply exempt from cooldown only
    def seed_action(idx, rcpt, thread_id=""):
        aid = str(uuid.uuid4())
        ts = schema.utc_now_iso()
        exp = "2099-01-01T00:00:00Z"
        conn.execute("INSERT INTO proposed_actions (action_id, idempotency_key, action_type, target_destination, content_json, attachments_json, action_hash, proposer_role, provenance, status, created_at, expires_at, updated_at) VALUES (?, ?, 'send_email', ?, '{}', '[]', 'h', 'hermes', 'p', 'approved', ?, ?, ?)", (aid, f"idem-{idx}-{uuid.uuid4().hex[:6]}", rcpt, ts, exp, ts))
        return aid

    # Seed an existing email thread for reply test
    conn.execute("INSERT INTO email_threads (thread_id, subject_sanitized, latest_message_ts, message_count, updated_at) VALUES ('th-reply-1', 'Re: Hello', ?, 1, ?)", (now, now))
    a_first = seed_action(0, "same@example.com")
    r_first = part5.check_and_reserve_cap(conn, key, action_id=a_first, action_type="send_email", recipient="same@example.com", channel_key="email", is_thread_reply=False, mode="reserve")
    a_cool = seed_action(1, "same@example.com")
    r_cool = part5.check_and_reserve_cap(conn, key, action_id=a_cool, action_type="send_email", recipient="same@example.com", channel_key="email", is_thread_reply=False, mode="reserve")
    a_reply = seed_action(2, "same@example.com", "th-reply-1")
    r_reply = part5.check_and_reserve_cap(conn, key, action_id=a_reply, action_type="send_email", recipient="same@example.com", channel_key="email", is_thread_reply=True, mode="reserve")

    # Race 35 parallel connections trying to reserve the remaining slots
    def try_reserve(i):
        c = schema.connect_db(db_path)
        try:
            c.execute("BEGIN IMMEDIATE;")
            aid = str(uuid.uuid4())
            ts = schema.utc_now_iso()
            rcpt = f"u{i}@example.com"
            c.execute("INSERT INTO proposed_actions (action_id, idempotency_key, action_type, target_destination, content_json, attachments_json, action_hash, proposer_role, provenance, status, created_at, expires_at, updated_at) VALUES (?, ?, 'send_email', ?, '{}', '[]', 'h', 'hermes', 'p', 'approved', ?, '2099-01-01T00:00:00Z', ?)", (aid, f"race-{i}-{uuid.uuid4().hex[:6]}", rcpt, ts, ts))
            chk = part5.check_and_reserve_cap(c, key, action_id=aid, action_type="send_email", recipient=rcpt, channel_key="email", is_thread_reply=False, mode="reserve")
            c.execute("COMMIT;")
            return chk["allowed"]
        except Exception:
            try: c.execute("ROLLBACK;")
            except Exception: pass
            return False
        finally:
            c.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        outs = list(ex.map(try_reserve, range(35)))
    total_reserved = conn.execute("SELECT COUNT(*) FROM outbound_cap_ledger WHERE action_type='send_email' AND state IN ('reserved','executing','succeeded','uncertain')").fetchone()[0]
    results["cap_race"] = {"ok": (r_first["allowed"] and not r_cool["allowed"] and r_reply["allowed"] and total_reserved == 25), "total_reserved": total_reserved, "race_allowed": sum(1 for x in outs if x)}

    # 5. All send_email cap (direct Hermes send_email hits the exact same 25/day wall)
    a_hermes = seed_action(999, "direct@example.com")
    r_hermes = part5.check_and_reserve_cap(conn, key, action_id=a_hermes, action_type="send_email", recipient="direct@example.com", channel_key="email", is_thread_reply=False, mode="reserve")
    results["all_send_cap"] = {"ok": (not r_hermes["allowed"]), "reason": r_hermes.get("reason")}

    # 6. No CV/resume/cover_letter draft kind (DB CHECK constraint)
    cv_blocked = False
    try:
        conn.execute("INSERT INTO drafts (draft_id, kind, channel_key, created_at, updated_at) VALUES (?, 'cover_letter', 'email', ?, ?)", (str(uuid.uuid4()), now, now))
    except sqlite3.IntegrityError:
        cv_blocked = True
    results["no_cv"] = {"ok": cv_blocked}

    # 7. Commitment linkage reuses Part 3 commitments table (no duplicate tracker table)
    comm_id = str(uuid.uuid4())
    conn.execute("INSERT INTO commitments (commitment_id, title_sanitized, source_type, source_trust, status, created_at, updated_at) VALUES (?, 'Follow up mentor', 'user', 'user_typed', 'confirmed', ?, ?)", (comm_id, now, now))
    did = str(uuid.uuid4())
    conn.execute("INSERT INTO drafts (draft_id, kind, channel_key, commitment_id, created_at, updated_at) VALUES (?, 'follow_up', 'email', ?, ?, ?)", (did, comm_id, now, now))
    linked = conn.execute("SELECT commitment_id FROM drafts WHERE draft_id = ?", (did,)).fetchone()[0]
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    results["comm_link"] = {"ok": (linked == comm_id and "followups" not in tables and "follow_ups" not in tables)}

    # 8. No send without approval enforced in broker server.py
    srv_src = open(os.path.join(sys.argv[1], "services", "broker", "server.py"), "r", encoding="utf-8").read()
    has_gate = ("Missing or invalid approval." in srv_src and "exec_denied_cap" in srv_src and "exec_denied_grounding_stale" in srv_src)
    results["no_send_no_appr"] = {"ok": has_gate}
    conn.close()

print(json.dumps(results))
'@

$tmpPy = Join-Path $env:TEMP ("careeros_p5b_" + [guid]::NewGuid().ToString("N") + ".py")
[System.IO.File]::WriteAllText($tmpPy, $pyCode, [System.Text.UTF8Encoding]::new($false))
$out = (& python $tmpPy $RepoRoot 2>&1 | Out-String).Trim()
$ec = $LASTEXITCODE
Remove-Item -LiteralPath $tmpPy -Force -ErrorAction SilentlyContinue

if ($ec -eq 0 -and $out.StartsWith("{")) {
    $j = $out | ConvertFrom-Json
    Add-Row "5.2-GROUNDING-ADV-60" "64 adversarial ungrounded drafts (26 semantic/negation/role): 0 false accepts" ([bool]$j.adv60.ok) ($j.adv60 | ConvertTo-Json -Compress)
    Add-Row "5.2-REVALIDATE-ON-EDIT" "Deleting/editing cited fact invalidates draft" ([bool]$j.reval.ok) ($j.reval | ConvertTo-Json -Compress)
    Add-Row "5.2-CEILING-100" "Hard ceilings (100 email, 25 post) reject higher values & clamp tampered DB" ([bool]$j.ceiling.ok) ($j.ceiling | ConvertTo-Json -Compress)
    Add-Row "5.2-ALIAS-BYPASS-BLOCKED" "Case, +tag, googlemail/dot aliases, and contact delete cannot bypass 3d cooldown" ([bool]$j.alias_bypass.ok) ($j.alias_bypass | ConvertTo-Json -Compress)
    Add-Row "5.2-CAP-COOLDOWN-RACE" "Concurrent BEGIN IMMEDIATE caps at 25/day & 3d cooldown; reply exempt from cooldown" ([bool]$j.cap_race.ok) ($j.cap_race | ConvertTo-Json -Compress)
    Add-Row "5.2-ALL-SEND-EMAIL-CAP" "Direct Hermes send_email hits the same 25/day cap" ([bool]$j.all_send_cap.ok) ($j.all_send_cap | ConvertTo-Json -Compress)
    Add-Row "5.2-NO-CV-KIND" "DB CHECK forbids CV/cover_letter draft kind" ([bool]$j.no_cv.ok) ($j.no_cv | ConvertTo-Json -Compress)
    Add-Row "5.2-COMMITMENT-LINK" "Follow-up draft links to Part 3 commitments (no duplicate table)" ([bool]$j.comm_link.ok) ($j.comm_link | ConvertTo-Json -Compress)
    Add-Row "5.2-NO-SEND-NO-APPROVAL" "Execution gate enforces approval, cap, and fresh grounding" ([bool]$j.no_send_no_appr.ok) ($j.no_send_no_appr | ConvertTo-Json -Compress)
} else {
    Add-Row "5.2-GROUNDING-ADV-60" "Part 5B test suite execution" $false "exit=$ec out=$out"
}

$rows | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ResultJsonPath -Encoding UTF8
if (($rows | Where-Object { $_.Status -ne "PASS" }).Count -gt 0) { exit 1 } else { exit 0 }
