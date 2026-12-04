# Windows equivalent of scripts/verify.sh. Usage: powershell -File scripts/verify.ps1 [-RustOnly]
param([switch]$RustOnly)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

function Invoke-Step([string]$exe, [string[]]$argv) {
    & $exe @argv
    if ($LASTEXITCODE -ne 0) { throw "$exe $($argv -join ' ') failed ($LASTEXITCODE)" }
}

Push-Location (Join-Path $root 'rust')
try {
    Invoke-Step cargo @('fmt', '--all', '--', '--check')
    Invoke-Step cargo @('clippy', '--workspace', '--all-targets', '--all-features', '--', '-D', 'warnings')
    Invoke-Step cargo @('test', '--workspace', '--all-targets')
    cargo audit --version *> $null
    if ($LASTEXITCODE -eq 0) { Invoke-Step cargo @('audit', '--deny', 'warnings') } else { Write-Host '(cargo-audit not installed; skipping)' }
} finally { Pop-Location }

if ($RustOnly) { return }
Push-Location (Join-Path $root 'android')
try {
    Invoke-Step .\gradlew.bat @('assembleDebug', 'testDebugUnitTest', 'lintDebug')
} finally { Pop-Location }
Write-Host 'All checks passed.'
