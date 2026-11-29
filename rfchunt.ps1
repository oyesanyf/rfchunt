#!/usr/bin/env pwsh
<#
.SYNOPSIS
    RFCHunt zero-PATH standalone CLI launcher for Windows PowerShell / pwsh.
    Runs 100% independently without Antigravity, MCP clients, or global PATH mutations.
#>
$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

function Resolve-RfchuntPython {
    if ($env:RFCHUNT_PYTHON -and (Test-Path -LiteralPath $env:RFCHUNT_PYTHON)) {
        return $env:RFCHUNT_PYTHON
    }
    $venvPy = Join-Path $ScriptDir ".venv\Scripts\python.exe"
    if (Test-Path -LiteralPath $venvPy) { return $venvPy }

    $cmdPy = Get-Command python.exe -ErrorAction SilentlyContinue | Where-Object { $_.Source -notmatch "WindowsApps" } | Select-Object -First 1
    if ($cmdPy) { return $cmdPy.Source }

    $pyRoot = Join-Path $env:LOCALAPPDATA "Python"
    if ($env:LOCALAPPDATA -and (Test-Path -LiteralPath $pyRoot)) {
        $found = Get-ChildItem -Path $pyRoot -Directory -Filter "pythoncore-*" -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName "python.exe" } |
            Where-Object { Test-Path -LiteralPath $_ } |
            Select-Object -First 1
        if ($found) { return $found }
    }

    $cmdPy3 = Get-Command python3 -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmdPy3) { return $cmdPy3.Source }

    return $null
}

$PyBin = Resolve-RfchuntPython
if (-not $PyBin) {
    Write-Error "RFCHunt standalone launcher could not locate Python 3.11+. Set `$env:RFCHUNT_PYTHON or install Python."
    exit 1
}

if (-not $env:RFCHUNT_STANDALONE) {
    $env:RFCHUNT_STANDALONE = "1"
}

& $PyBin -u (Join-Path $ScriptDir "rfc_hunt_swarm.py") @args
exit $LASTEXITCODE
