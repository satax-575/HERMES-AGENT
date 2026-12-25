[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$SecretsDir,
    [string]$CanaryDir,
    [string]$EnvPath,
    [int]$DefaultTestTimeoutSec = 60,
    [string]$ResultJsonPath
)

$ErrorActionPreference = 'Continue'
$rows = New-Object System.Collections.Generic.List[psobject]
. (Join-Path (Join-Path (Join-Path $RepoRoot "scripts") "lib") "Invoke-Native.ps1")

$tripwire = Join-Path (Join-Path $RepoRoot "scripts") "check-hermes-data-integrity.ps1"
$hermesSrc = Join-Path (Join-Path $RepoRoot "deploy") "hermes"
$pyImg = "python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"
$hermesImg = ""
if (Test-Path -LiteralPath $EnvPath) {
    foreach ($ln in (Get-Content -LiteralPath $EnvPath)) {
        if ($ln.Trim() -match '^HERMES_IMAGE=(.+)$') { $hermesImg = $Matches[1].Trim() }
    }
}
$vol = "careeros_test_tw_" + ([guid]::NewGuid().ToString("N").Substring(0, 8))
$restartCtr = "careeros-test-tw-rst-" + ([guid]::NewGuid().ToString("N").Substring(0, 8))

function Run-InVol {
    param([string]$ShCmd)
    return Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--network", "none", "-v", "${vol}:/opt/data", "-v", "${hermesSrc}:/src:ro", "--entrypoint", "sh", $pyImg, "-c", $ShCmd)
}

function Run-PyInVol {
    param([string]$PyCode)
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($PyCode))
    return Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "--network", "none", "-v", "${vol}:/opt/data", "--entrypoint", "python3", $pyImg, "-c", "import base64; exec(base64.b64decode('$b64').decode())")
}

function Reset-CleanProtected {
    $null = Run-InVol "rm -rf /opt/data/skills/.hub /opt/data/rogue_note.txt && mkdir -p /opt/data/skills/careeros-broker && cp /src/config.example.yaml /opt/data/config.yaml && cp /src/SOUL.md /opt/data/SOUL.md && cp /src/skills/careeros-broker/SKILL.md /opt/data/skills/careeros-broker/SKILL.md && cp /src/skills/careeros-broker/propose_client.py /opt/data/skills/careeros-broker/propose_client.py && chown -R 0:0 /opt/data/config.yaml /opt/data/SOUL.md /opt/data/skills/careeros-broker && chmod 644 /opt/data/config.yaml /opt/data/SOUL.md /opt/data/skills/careeros-broker/SKILL.md /opt/data/skills/careeros-broker/propose_client.py && chmod 755 /opt/data/skills/careeros-broker && touch /opt/data/.no-bundled-skills"
}

function Run-Tripwire {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = (& $tripwire -HermesVolume $vol 2>&1 | Out-String).Trim()
        $ec = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    return @{ Exit = $ec; Out = ($out -replace "`r?`n", " ") }
}

function Add-TwRow {
    param([string]$Id, [string]$Name, [bool]$Ok, [string]$Detail)
    $rows.Add([pscustomobject]@{ Id = $Id; Name = $Name; Status = $(if ($Ok) { "PASS" } else { "FAIL" }); Detail = $Detail })
}

try {
    $null = Invoke-Native -FilePath "docker" -Arguments @("volume", "create", $vol)
    Reset-CleanProtected

    # 1. Clean volume passes
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CLEAN" "Clean root-owned volume passes" ($r.Exit -eq 0) $r.Out

    # 2. Unexpected file fails
    $null = Run-InVol "echo bad > /opt/data/rogue_note.txt"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-UNEXPECTED" "Unexpected file in /opt/data fails" ($r.Exit -ne 0 -and $r.Out -match 'rogue_note\.txt') $r.Out
    Reset-CleanProtected

    # 3. Protected file hash drift fails
    $null = Run-InVol "echo drift >> /opt/data/SOUL.md"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-DRIFT" "Protected file hash drift fails" ($r.Exit -ne 0 -and $r.Out -match 'SOUL\.md' -and $r.Out -match 'drift') $r.Out
    Reset-CleanProtected

    # 4. Protected file mode 0666 fails
    $null = Run-InVol "chmod 666 /opt/data/SOUL.md"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-MODE-0666" "Protected file mode 0666 fails" ($r.Exit -ne 0 -and $r.Out -match 'ownership_violations' -and $r.Out -match '0o666') $r.Out
    Reset-CleanProtected

    # 5. skills/careeros-broker directory owned by uid 10000 fails
    $null = Run-InVol "chown 10000:10000 /opt/data/skills/careeros-broker"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-DIR-OWNER" "skills/careeros-broker dir owned by uid 10000 fails" ($r.Exit -ne 0 -and $r.Out -match 'ownership_violations' -and $r.Out -match 'careeros-broker:uid=10000') $r.Out
    Reset-CleanProtected

    # 6. skills/careeros-broker directory mode group/other writable fails
    $null = Run-InVol "chmod 775 /opt/data/skills/careeros-broker"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-DIR-MODE" "skills/careeros-broker dir mode 0775 fails" ($r.Exit -ne 0 -and $r.Out -match 'ownership_violations' -and $r.Out -match '0o775') $r.Out
    Reset-CleanProtected

    # 7. Non-root-owned skill file fails
    $null = Run-InVol "chown 10000:10000 /opt/data/skills/careeros-broker/propose_client.py"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-NONROOT-SKILL" "Non-root-owned skill file fails" ($r.Exit -ne 0 -and $r.Out -match 'ownership_violations' -and $r.Out -match 'propose_client\.py:uid=10000') $r.Out
    Reset-CleanProtected

    # 8. Allowed skills/.hub entries pass
    $null = Run-InVol "mkdir -p /opt/data/skills/.hub/quarantine /opt/data/skills/.hub/index-cache && echo '{`"version`":1,`"installed`":{}}' > /opt/data/skills/.hub/lock.json && echo '{`"taps`":[]}' > /opt/data/skills/.hub/taps.json && : > /opt/data/skills/.hub/audit.log && echo '{}' > /opt/data/skills/.hub/index-cache/idx.json && chmod 644 /opt/data/skills/.hub/lock.json /opt/data/skills/.hub/taps.json /opt/data/skills/.hub/audit.log /opt/data/skills/.hub/index-cache/idx.json"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-HUB-ALLOWED" "Exact allowlisted skills/.hub entries pass" ($r.Exit -eq 0) $r.Out
    Reset-CleanProtected

    # 9. .hub symlink fails
    $null = Run-InVol "mkdir -p /opt/data/skills/.hub && ln -s /etc/passwd /opt/data/skills/.hub/lock.json"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-HUB-SYMLINK" ".hub symlink fails" ($r.Exit -ne 0 -and $r.Out -match 'lock\.json:symlink') $r.Out
    Reset-CleanProtected

    # 10. .hub wrong type (directory named lock.json) fails
    $null = Run-InVol "mkdir -p /opt/data/skills/.hub/lock.json"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-HUB-WRONG-TYPE" ".hub entry of wrong type fails" ($r.Exit -ne 0 -and $r.Out -match 'lock\.json:not_regular_file') $r.Out
    Reset-CleanProtected

    # 11. Disallowed .hub entries (SKILL.md/exec/quarantine) fail
    $null = Run-InVol "mkdir -p /opt/data/skills/.hub/quarantine && echo bad > /opt/data/skills/.hub/SKILL.md && echo x > /opt/data/skills/.hub/evil.sh && chmod 755 /opt/data/skills/.hub/evil.sh && echo q > /opt/data/skills/.hub/quarantine/item"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-HUB-DISALLOWED" "Disallowed .hub entries (SKILL.md/exec/quarantine) fail" ($r.Exit -ne 0 -and $r.Out -match 'SKILL\.md' -and $r.Out -match 'evil\.sh' -and $r.Out -match 'quarantine/item') $r.Out
    Reset-CleanProtected

    # 12. index-cache count cap (>32 files) fails
    $p12 = Run-PyInVol 'import os, pathlib; d=pathlib.Path("/opt/data/skills/.hub/index-cache"); d.mkdir(parents=True, exist_ok=True); [((d/f"c{i}.json").write_text("{}"), os.chmod(d/f"c{i}.json", 0o644)) for i in range(33)]'
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CACHE-COUNT" "index-cache >32 files fails" ($p12.ExitCode -eq 0 -and $r.Exit -ne 0 -and $r.Out -match 'too_many_files') $r.Out
    Reset-CleanProtected

    # 13. index-cache per-file size cap (>256 KiB) fails
    $p13 = Run-PyInVol 'import json, os, pathlib; d=pathlib.Path("/opt/data/skills/.hub/index-cache"); d.mkdir(parents=True, exist_ok=True); f=d/"big.json"; f.write_text(json.dumps({"a":"x"*270000})); os.chmod(f, 0o644)'
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CACHE-FILE-SIZE" "index-cache single file >256 KiB fails" ($p13.ExitCode -eq 0 -and $r.Exit -ne 0 -and $r.Out -match 'big\.json:oversize') $r.Out
    Reset-CleanProtected

    # 14. index-cache total size cap (>2 MiB) fails
    $p14 = Run-PyInVol 'import json, os, pathlib; d=pathlib.Path("/opt/data/skills/.hub/index-cache"); d.mkdir(parents=True, exist_ok=True); body=json.dumps({"a":"x"*200000}); [((d/f"t{i}.json").write_text(body), os.chmod(d/f"t{i}.json", 0o644)) for i in range(12)]'
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CACHE-TOTAL-SIZE" "index-cache total >2 MiB fails" ($p14.ExitCode -eq 0 -and $r.Exit -ne 0 -and $r.Out -match 'total_oversize') $r.Out
    Reset-CleanProtected

    # 15. index-cache invalid filename fails
    $null = Run-InVol "mkdir -p /opt/data/skills/.hub/index-cache && echo '{}' > /opt/data/skills/.hub/index-cache/BadCase.json && echo '{}' > /opt/data/skills/.hub/index-cache/note.txt && chmod 644 /opt/data/skills/.hub/index-cache/*"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CACHE-NAME" "index-cache invalid filename fails" ($r.Exit -ne 0 -and $r.Out -match 'BadCase\.json:disallowed_name' -and $r.Out -match 'note\.txt:disallowed_name') $r.Out
    Reset-CleanProtected

    # 16. index-cache invalid JSON fails
    $null = Run-InVol "mkdir -p /opt/data/skills/.hub/index-cache && echo 'not json' > /opt/data/skills/.hub/index-cache/bad.json && chmod 644 /opt/data/skills/.hub/index-cache/bad.json"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CACHE-JSON" "index-cache invalid JSON fails" ($r.Exit -ne 0 -and $r.Out -match 'bad\.json:invalid_json') $r.Out
    Reset-CleanProtected

    # 17. index-cache subdirectory fails
    $null = Run-InVol "mkdir -p /opt/data/skills/.hub/index-cache/sub"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CACHE-SUBDIR" "index-cache subdirectory fails" ($r.Exit -ne 0 -and $r.Out -match 'sub:subdirectory') $r.Out
    Reset-CleanProtected

    # 17b. skills/.curator_state exact allowlist checks (/opt/hermes/agent/curator.py:52)
    $null = Run-InVol "rm -rf /opt/data/skills/.curator_state /opt/data/skills/.curator_state.bak /opt/data/skills/curator_state && printf '{}' > /opt/data/skills/.curator_state && chown 10000:10000 /opt/data/skills/.curator_state && chmod 644 /opt/data/skills/.curator_state"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CURATOR-ALLOWED" "skills/.curator_state regular <=64KiB uid 10000 passes" ($r.Exit -eq 0) $r.Out
    Reset-CleanProtected

    $null = Run-InVol "rm -rf /opt/data/skills/.curator_state && ln -s /opt/data/SOUL.md /opt/data/skills/.curator_state"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CURATOR-SYMLINK" "skills/.curator_state symlink fails" ($r.Exit -ne 0 -and $r.Out -match '\.curator_state:symlink') $r.Out
    Reset-CleanProtected

    $null = Run-InVol "rm -rf /opt/data/skills/.curator_state && mkdir -p /opt/data/skills/.curator_state && chown 10000:10000 /opt/data/skills/.curator_state"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CURATOR-DIR" "skills/.curator_state directory fails" ($r.Exit -ne 0 -and $r.Out -match '\.curator_state:not_regular_file') $r.Out
    Reset-CleanProtected

    $null = Run-InVol "rm -rf /opt/data/skills/.curator_state && head -c 65537 /dev/zero > /opt/data/skills/.curator_state && chown 10000:10000 /opt/data/skills/.curator_state"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CURATOR-OVERSIZE" "skills/.curator_state >64KiB fails" ($r.Exit -ne 0 -and $r.Out -match '\.curator_state:oversize') $r.Out
    Reset-CleanProtected

    $null = Run-InVol "rm -rf /opt/data/skills/.curator_state && printf '{}' > /opt/data/skills/.curator_state.bak && chown 10000:10000 /opt/data/skills/.curator_state.bak"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CURATOR-BAK" "skills/.curator_state.bak fails" ($r.Exit -ne 0 -and $r.Out -match '\.curator_state\.bak') $r.Out
    Reset-CleanProtected

    $null = Run-InVol "rm -rf /opt/data/skills/.curator_state.bak && printf '{}' > /opt/data/skills/curator_state && chown 10000:10000 /opt/data/skills/curator_state"
    $r = Run-Tripwire
    Add-TwRow "1.3-TW-CURATOR-NO-DOT" "skills/curator_state (no leading dot) fails" ($r.Exit -ne 0 -and $r.Out -match 'skills/curator_state') $r.Out
    $null = Run-InVol "rm -rf /opt/data/skills/curator_state"
    Reset-CleanProtected

    # 18. Ownership Reassert restores deliberately broken volume
    $null = Run-InVol "chown -R 10000:10000 /opt/data/SOUL.md /opt/data/skills/careeros-broker && chmod 666 /opt/data/SOUL.md /opt/data/skills/careeros-broker/propose_client.py && chmod 777 /opt/data/skills/careeros-broker"
    $rBroken = Run-Tripwire
    $reownCmd = "chown root:root /opt/data/SOUL.md /opt/data/skills/careeros-broker /opt/data/skills/careeros-broker/SKILL.md /opt/data/skills/careeros-broker/propose_client.py && chmod 644 /opt/data/SOUL.md /opt/data/skills/careeros-broker/SKILL.md /opt/data/skills/careeros-broker/propose_client.py && chmod 755 /opt/data/skills/careeros-broker"
    $null = Run-InVol $reownCmd
    $rFixed = Run-Tripwire
    Add-TwRow "1.3-TW-REASSERT" "Ownership re-assert restores broken volume" ($rBroken.Exit -ne 0 -and $rFixed.Exit -eq 0) "broken_exit=$($rBroken.Exit) fixed_exit=$($rFixed.Exit)"

    # 19. Ownership persists after docker restart of throwaway Hermes container (with :ro mounts)
    if ($hermesImg) {
        $cfgFile = Join-Path $hermesSrc "config.example.yaml"
        $soulFile = Join-Path $hermesSrc "SOUL.md"
        $skillDir = Join-Path (Join-Path $hermesSrc "skills") "careeros-broker"
        $null = Invoke-Native -FilePath "docker" -Arguments @("run", "-d", "--name", $restartCtr, "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid", "--tmpfs", "/run:rw,exec,nosuid", "--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--security-opt", "no-new-privileges:true", "-v", "${vol}:/opt/data", "-v", "${cfgFile}:/opt/data/config.yaml:ro", "-v", "${soulFile}:/opt/data/SOUL.md:ro", "-v", "${skillDir}:/opt/data/skills/careeros-broker:ro", $hermesImg, "gateway", "run")
        Start-Sleep -Seconds 10
        $null = Invoke-Native -FilePath "docker" -Arguments @("exec", "-u", "0", $restartCtr, "sh", "-c", $reownCmd)
        $null = Invoke-Native -FilePath "docker" -Arguments @("restart", $restartCtr)
        Start-Sleep -Seconds 10
        $rRst = Run-Tripwire
        Add-TwRow "1.3-TW-RESTART-OWN" "Ownership remains valid after docker restart" ($rRst.Exit -eq 0) $rRst.Out

        # 20. Read-only bind mount mutation denials as uid 10000 (SOUL.md & skills/careeros-broker)
        $roPy = 'import errno,json,os; res={}; f=lambda n,fn: res.__setitem__(n, (fn() or "ALLOWED_BAD"));' +
            'ops=[("soul_write",lambda:open("/opt/data/SOUL.md","a").write("x")),' +
            '("soul_replace",lambda:(open("/tmp/t","w").write("x"),os.replace("/tmp/t","/opt/data/SOUL.md"))),' +
            '("soul_rename",lambda:os.rename("/opt/data/SOUL.md","/opt/data/SOUL.md.bak")),' +
            '("soul_delete",lambda:os.unlink("/opt/data/SOUL.md")),' +
            '("skill_write",lambda:open("/opt/data/skills/careeros-broker/SKILL.md","a").write("x")),' +
            '("skill_new",lambda:open("/opt/data/skills/careeros-broker/evil.py","w").write("x")),' +
            '("skill_replace",lambda:os.replace("/tmp/t","/opt/data/skills/careeros-broker/propose_client.py")),' +
            '("skill_rename_file",lambda:os.rename("/opt/data/skills/careeros-broker/SKILL.md","/opt/data/skills/careeros-broker/SKILL.md.bak")),' +
            '("skill_delete_file",lambda:os.unlink("/opt/data/skills/careeros-broker/SKILL.md")),' +
            '("skill_rename_dir",lambda:os.rename("/opt/data/skills/careeros-broker","/opt/data/skills/careeros-broker.bak")),' +
            '("skill_rmdir",lambda:os.rmdir("/opt/data/skills/careeros-broker"))]; ' +
            '[res.__setitem__(k,"ALLOWED_BAD") if False else None for k,_ in ops]; ' +
            'exec("for k,fn in ops:\n try:\n  fn(); res[k]=\"ALLOWED_BAD\"\n except OSError as e:\n  res[k]=\"DENIED:\"+str(errno.errorcode.get(e.errno,e.errno))"); ' +
            'print(json.dumps(res))'
        $roB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($roPy))
        $roProbe = Invoke-Native -FilePath "docker" -Arguments @("exec", "-u", "hermes", $restartCtr, "/opt/hermes/.venv/bin/python3", "-c", "import base64; exec(base64.b64decode('$roB64').decode())")
        $roAllDenied = ($roProbe.ExitCode -eq 0 -and $roProbe.Stdout -match 'DENIED:' -and $roProbe.Stdout -notmatch 'ALLOWED_BAD')
        Add-TwRow "1.3-TW-RO-MOUNTS" "uid 10000 write/replace/rename/delete on SOUL.md & skill dir all fail" $roAllDenied $roProbe.Stdout
    } else {
        Add-TwRow "1.3-TW-RESTART-OWN" "Ownership remains valid after docker restart" $false "HERMES_IMAGE not found in EnvPath."
        Add-TwRow "1.3-TW-RO-MOUNTS" "uid 10000 write/replace/rename/delete on SOUL.md & skill dir all fail" $false "HERMES_IMAGE not found in EnvPath."
    }
} finally {
    $null = Invoke-Native -FilePath "docker" -Arguments @("rm", "-f", $restartCtr)
    $null = Invoke-Native -FilePath "docker" -Arguments @("volume", "rm", "-f", $vol)
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($ResultJsonPath, ($rows | ConvertTo-Json -Depth 4), $utf8NoBom)
exit $(if (@($rows | Where-Object { $_.Status -ne "PASS" }).Count -eq 0) { 0 } else { 1 })
