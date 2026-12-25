<#
.SYNOPSIS
Shared Windows PowerShell 5.1 helper for calling native executables safely.

.DESCRIPTION
Runs any native command (docker, git, icacls, nvidia-smi, python, etc.) with
local $ErrorActionPreference = 'Continue' so stderr never triggers a terminating
NativeCommandError even when the caller uses $ErrorActionPreference = 'Stop'.
Separates stdout and stderr cleanly and returns a structured object:
  @{ ExitCode; Stdout; Stderr; Output; TimedOut }
Compatible with Windows PowerShell 5.1.
#>

function Invoke-Native {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [string[]]$Arguments = @(),

        [string]$StdInText = "",

        [switch]$HasStdIn,

        [switch]$StreamStdout
    )

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $stdoutLines = New-Object System.Collections.Generic.List[string]
    $stderrLines = New-Object System.Collections.Generic.List[string]
    $ec = 0
    try {
        $raw = if ($HasStdIn -or (-not [string]::IsNullOrEmpty($StdInText))) {
            $StdInText | & $FilePath @Arguments 2>&1
        } else {
            & $FilePath @Arguments 2>&1
        }
        $ec = $LASTEXITCODE
        if ($null -eq $ec) { $ec = 0 }
        foreach ($item in @($raw)) {
            if ($item -is [System.Management.Automation.ErrorRecord]) {
                $msg = if ($item.Exception) { [string]$item.Exception.Message } else { [string]$item }
                $stderrLines.Add($msg)
            } else {
                $line = [string]$item
                $stdoutLines.Add($line)
                if ($StreamStdout) { Write-Host $line }
            }
        }
    } finally {
        $ErrorActionPreference = $prevEap
    }

    $stdoutStr = ($stdoutLines -join "`n").Trim()
    $stderrStr = ($stderrLines -join "`n").Trim()
    $combined = if ([string]::IsNullOrEmpty($stderrStr)) {
        $stdoutStr
    } elseif ([string]::IsNullOrEmpty($stdoutStr)) {
        $stderrStr
    } else {
        ($stdoutStr + "`n" + $stderrStr).Trim()
    }

    return [pscustomobject]@{
        ExitCode = [int]$ec
        Stdout   = $stdoutStr
        Stderr   = $stderrStr
        Output   = $combined
        TimedOut = $false
    }
}

function Invoke-NativeTimed {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $true)]
        [string]$Arguments,

        [string]$StdInText = "",

        [int]$TimeoutSec = 15
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $null = $proc.Start()
    if (-not [string]::IsNullOrEmpty($StdInText)) {
        $proc.StandardInput.Write($StdInText)
    }
    $proc.StandardInput.Close()

    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $done = $proc.WaitForExit($TimeoutSec * 1000)
    if (-not $done) {
        try { $proc.Kill() } catch {}
        $proc.Dispose()
        return [pscustomobject]@{
            ExitCode = -1
            Stdout   = ""
            Stderr   = "Timed out after ${TimeoutSec}s"
            Output   = "Timed out after ${TimeoutSec}s"
            TimedOut = $true
        }
    }
    $outTask.Wait(3000) | Out-Null
    $errTask.Wait(3000) | Out-Null
    $outStr = if ($outTask.IsCompleted) { $outTask.Result.Trim() } else { "" }
    $errStr = if ($errTask.IsCompleted) { $errTask.Result.Trim() } else { "" }
    $combined = if ([string]::IsNullOrEmpty($errStr)) {
        $outStr
    } elseif ([string]::IsNullOrEmpty($outStr)) {
        $errStr
    } else {
        ($outStr + "`n" + $errStr).Trim()
    }
    $ec = [int]$proc.ExitCode
    $proc.Dispose()
    return [pscustomobject]@{
        ExitCode = $ec
        Stdout   = $outStr
        Stderr   = $errStr
        Output   = $combined
        TimedOut = $false
    }
}
