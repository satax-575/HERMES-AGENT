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

# Check Hermes container running
$inspectRaw = (& docker inspect careeros-hermes 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0) {
    $rows.Add([pscustomobject]@{ Id = "1.3-CAPS"; Name = "Hermes minimal cap_add (no FOWNER)"; Status = "NOT RUN"; Detail = "careeros-hermes not found." })
    $rows.Add([pscustomobject]@{ Id = "1.3-CONFIG"; Name = "Hermes config has reasoning_effort=none and offline_wait_minutes=0"; Status = "NOT RUN"; Detail = "careeros-hermes not found." })
    $rows.Add([pscustomobject]@{ Id = "1.3-SKILLS"; Name = "All bundled skills disabled (empty allowlist)"; Status = "NOT RUN"; Detail = "careeros-hermes not found." })
} else {
    $info = ($inspectRaw | ConvertFrom-Json)[0]
    $capDrop = @($info.HostConfig.CapDrop | ForEach-Object { ($_ -replace '^CAP_', '') } | Sort-Object)
    $capAdd = @($info.HostConfig.CapAdd | ForEach-Object { ($_ -replace '^CAP_', '') } | Sort-Object)
    $expectedAdd = @("CHOWN", "DAC_OVERRIDE", "SETGID", "SETUID")
    $capsOk = (($capDrop -join ",") -eq "ALL") -and (($capAdd -join ",") -eq ($expectedAdd -join ","))
    $rows.Add([pscustomobject]@{
        Id     = "1.3-CAPS"
        Name   = "Hermes minimal cap_add (no FOWNER)"
        Status = $(if ($capsOk) { "PASS" } else { "FAIL" })
        Detail = "CapDrop=[$($capDrop -join ',')] CapAdd=[$($capAdd -join ',')]"
    })

    $cfgPy = @'
import yaml, sys
cfg = yaml.safe_load(open("/opt/data/config.yaml", encoding="utf-8")) or {}
agent = cfg.get("agent") or {}
print(f"reasoning_effort={agent.get('reasoning_effort')};offline_wait_minutes={agent.get('offline_wait_minutes')}")
sys.exit(0 if agent.get("reasoning_effort") == "none" and agent.get("offline_wait_minutes") == 0 else 1)
'@
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($cfgPy.Replace("`r`n", "`n")))
    $cfgOut = (& docker exec careeros-hermes /opt/hermes/.venv/bin/python3 -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $b64 2>&1 | Out-String).Trim()
    $cfgCode = $LASTEXITCODE
    $rows.Add([pscustomobject]@{
        Id     = "1.3-CONFIG"
        Name   = "Hermes config has reasoning_effort=none and offline_wait_minutes=0"
        Status = $(if ($cfgCode -eq 0) { "PASS" } else { "FAIL" })
        Detail = $cfgOut
    })

    $skillPy = @'
from tools.skills_tool import find_all_skills
names = sorted(s["name"] for s in find_all_skills())
print("skills=" + ",".join(names))
'@
    $sb64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($skillPy.Replace("`r`n", "`n")))
    $skillOut = (& docker exec -u hermes careeros-hermes /opt/hermes/.venv/bin/python3 -c 'import base64,sys;exec(base64.b64decode(sys.argv[1]))' $sb64 2>&1 | Out-String).Trim()
    $markerOut = (& docker exec careeros-hermes sh -c "test -f /opt/data/.no-bundled-skills && echo marker=present || echo marker=missing" 2>&1 | Out-String).Trim()
    # Upstream agent/skill_utils.py marks 'hermes-agent' in ESSENTIAL_SKILLS (never disableable without patching core)
    # Plus explicitly allowlisted local skills from deploy/hermes/allowed-skills.txt (careeros-broker)
    $allowedPath = Join-Path (Join-Path (Join-Path $RepoRoot "deploy") "hermes") "allowed-skills.txt"
    $allowed = @("hermes-agent")
    if (Test-Path -LiteralPath $allowedPath) {
        foreach ($ln in (Get-Content -LiteralPath $allowedPath)) {
            $t = $ln.Trim()
            if ($t -and -not $t.StartsWith("#")) { $allowed += $t }
        }
    }
    $allowed = @($allowed | Sort-Object -Unique)
    $actual = if ($skillOut -match '^skills=(.*)$') {
        @($Matches[1] -split ',' | Where-Object { $_ } | Sort-Object -Unique)
    } else { @() }
    $extraSkills = @($actual | Where-Object { $allowed -notcontains $_ })
    $skillsOk = ($extraSkills.Count -eq 0) -and ($markerOut -match 'marker=present')
    $rows.Add([pscustomobject]@{
        Id     = "1.3-SKILLS"
        Name   = "Only allowlisted skills enabled (bundled skills disabled except ESSENTIAL_SKILLS)"
        Status = $(if ($skillsOk) { "PASS" } else { "FAIL" })
        Detail = "$skillOut; allowed=$($allowed -join ','); extra=$($extraSkills -join ','); $markerOut"
    })
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($ResultJsonPath, ($rows | ConvertTo-Json -Depth 4), $utf8NoBom)
exit $(if (@($rows | Where-Object { $_.Status -in @("FAIL", "TIMEOUT") }).Count -eq 0) { 0 } else { 1 })
