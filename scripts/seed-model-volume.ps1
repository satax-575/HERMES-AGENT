<#
.SYNOPSIS
Seeds the careeros_ollama_models Docker volume from the host user's existing Ollama store.

.DESCRIPTION
Copies $env:USERPROFILE\.ollama\models (manifests and blobs) into the named
Docker volume careeros_ollama_models using a one-shot container based on the
pinned OLLAMA_IMAGE with OLLAMA_NOPRUNE=1 (no Ollama server started and no new
model downloads). Verifies copied manifests via find and file counts.
Compatible with Windows PowerShell 5.1.
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [string]$SecretsDir = ""
)

$ErrorActionPreference = 'Stop'

. (Join-Path (Join-Path $PSScriptRoot "lib") "Invoke-Native.ps1")

$repoRoot = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path (Join-Path (Join-Path $repoRoot "deploy") "inference") ".env"

if (-not (Test-Path -LiteralPath $envPath)) {
    throw "Missing '$envPath'. Run scripts/pin-images.ps1 first."
}

$ollamaImage = $null
foreach ($line in (Get-Content -LiteralPath $envPath)) {
    $trimmed = $line.Trim()
    if ($trimmed -match '^OLLAMA_IMAGE=(.+)$') {
        $ollamaImage = $Matches[1].Trim()
        break
    }
}

if ([string]::IsNullOrWhiteSpace($ollamaImage) -or ($ollamaImage -match 'REPLACE_WITH') -or ($ollamaImage -match ':latest$')) {
    throw "Invalid or unpinned OLLAMA_IMAGE in '$envPath': '$ollamaImage'"
}

if ([string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
    throw "USERPROFILE environment variable is not set."
}

$sourceModels = Join-Path (Join-Path $env:USERPROFILE ".ollama") "models"
$sourceManifests = Join-Path $sourceModels "manifests"
$sourceBlobs = Join-Path $sourceModels "blobs"

if (-not (Test-Path -LiteralPath $sourceManifests) -or -not (Test-Path -LiteralPath $sourceBlobs)) {
    throw "Expected Ollama model store directories not found under '$sourceModels' (requires manifests and blobs)."
}

$vcRes = Invoke-Native -FilePath "docker" -Arguments @("volume", "create", "careeros_ollama_models")
if ($vcRes.ExitCode -ne 0) {
    throw "Failed to create or verify Docker volume 'careeros_ollama_models': $($vcRes.Output)"
}

$forceFlag = if ($Force) { "1" } else { "0" }
$copyScript = @'
set -eu
if [ -d /dst/manifests ] && [ -n "$(ls -A /dst/manifests 2>/dev/null || true)" ]; then
  if [ "${FORCE_OVERWRITE}" != "1" ]; then
    echo "ERROR: /dst/manifests is not empty. Re-run with -Force to overwrite." >&2
    exit 1
  fi
  rm -rf /dst/manifests /dst/blobs /dst/manifests-v2 /dst/metadata
fi
mkdir -p /dst
for dir in manifests blobs manifests-v2 metadata; do
  if [ -d "/src/$dir" ]; then
    cp -a "/src/$dir" /dst/
  fi
done
echo "=== /dst contents ==="
ls -la /dst
echo "=== /dst/manifests ==="
find /dst/manifests -type f | sort
if [ -d /dst/manifests-v2 ]; then
  echo "=== /dst/manifests-v2 ==="
  find /dst/manifests-v2 -type f | sort
fi
manifest_count=$(find /dst/manifests -type f | wc -l)
blob_count=$(find /dst/blobs -type f | wc -l)
echo "Manifest files: ${manifest_count}"
echo "Blob files: ${blob_count}"
'@

$copyScriptUnix = $copyScript.Replace("`r`n", "`n")

Write-Host "Seeding careeros_ollama_models from '$sourceModels' using '$ollamaImage'..."
$seedRes = Invoke-Native -FilePath "docker" -Arguments @("run", "--rm", "-i", "--name", "careeros-test-seed-models", "--entrypoint", "sh", "-e", "OLLAMA_NOPRUNE=1", "-e", "OLLAMA_NO_CLOUD=1", "-e", "OLLAMA_MODELS=/dst", "-e", "FORCE_OVERWRITE=$forceFlag", "-v", "${sourceModels}:/src:ro", "-v", "careeros_ollama_models:/dst", $ollamaImage, "-s") -StdInText $copyScriptUnix -StreamStdout
if ($seedRes.ExitCode -ne 0) {
    throw "Model volume seeding failed with exit code $($seedRes.ExitCode): $($seedRes.Stderr)"
}

Write-Host "Model store seeded into careeros_ollama_models. Verify model list with 'ollama list' after starting production Ollama."
