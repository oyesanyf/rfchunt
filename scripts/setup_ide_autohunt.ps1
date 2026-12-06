<#
.SYNOPSIS
    One-click developer setup script integrating RFCHunt Fast AutoHunt
    (READY -> ASSESS -> VERIFY & DRAFT -> POST) with Antigravity / VS Code / Cursor.
.DESCRIPTION
    Configures workspace .vscode/tasks.json, exports an importable MCP snippet,
    scaffolds git-ignored .env.local credential comments, and prints live post readiness.
    Zero Windows Registry or global PATH mutations.
.EXAMPLE
    .\scripts\setup_ide_autohunt.ps1
.EXAMPLE
    .\scripts\setup_ide_autohunt.ps1 -Program chia_network -TargetsDir c:\harfile\targets -DryRun
#>
param(
    [string]$Program = "chia_network",
    [string]$TargetsDir = "c:\harfile\targets",
    [switch]$DryRun,
    [switch]$Json
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$PyCandidates = @(
    @(
        "C:\Users\$env:USERNAME\AppData\Local\Python\pythoncore-3.14-64\python.exe",
        (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
    ) | Where-Object { $_ -and (Test-Path $_) }
)

if (-not $PyCandidates -or $PyCandidates.Count -eq 0) {
    Write-Error "Python executable not found. Ensure Python 3.11+ is installed."
    exit 1
}

$Py = $PyCandidates[0]
$ScriptArgs = @(
    (Join-Path $RepoRoot "scripts\setup_ide_autohunt.py"),
    "--program", $Program,
    "--targets-dir", $TargetsDir
)
if ($DryRun) { $ScriptArgs += "--dry-run" }
if ($Json) { $ScriptArgs += "--json" }

& $Py @ScriptArgs
exit $LASTEXITCODE
