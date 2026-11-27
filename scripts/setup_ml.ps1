# Creates the project's Python 3.11 virtual environment, installs the pinned ML
# dependencies from PyPI into it, and runs the ML test suite, linter and type checker.
# Touches only this project folder. Needs internet access for pip. No admin rights.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$venv = Join-Path $root '.venv'
$py   = Join-Path $venv 'Scripts\python.exe'
$logDir = Join-Path $root 'logs'
$log  = Join-Path $logDir 'setup_ml.log'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
Set-Content -Path $log -Value "setup_ml started $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -Encoding UTF8
$env:PYTHONUTF8 = '1'

function Log([string]$text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
function Fail([string]$text) { Log "FAILED: $text"; Write-Host "See $log" -ForegroundColor Red; exit 1 }
function Run([string]$title, [string]$exe, [string[]]$cmdArgs) {
    Log ''
    Log "=== $title ==="
    & $exe @cmdArgs 2>&1 | ForEach-Object { Log "$_" }
    if ($LASTEXITCODE -ne 0) { Fail "$title (exit code $LASTEXITCODE)" }
}

if (-not (Get-Command py -ErrorAction SilentlyContinue)) { Fail 'The Python launcher (py) was not found.' }
& py -3.11 --version 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { Fail 'Python 3.11 was not found by the py launcher.' }

if (-not (Test-Path $py)) {
    Run 'Create virtual environment (.venv, Python 3.11)' 'py' @('-3.11', '-m', 'venv', $venv)
} else {
    Log "Virtual environment already exists: $venv"
}
Run 'Interpreter version' $py @('--version')
Run 'Upgrade pip inside .venv' $py @('-m', 'pip', 'install', '--upgrade', 'pip', '--disable-pip-version-check', '-q')
Run 'Install pinned dependencies' $py @('-m', 'pip', 'install', '--disable-pip-version-check', '-q',
    '-r', (Join-Path $root 'ml\requirements.txt'), '-r', (Join-Path $root 'ml\requirements-dev.txt'))
Run 'Install the threat_ml package (editable)' $py @('-m', 'pip', 'install', '--disable-pip-version-check', '-q', '--no-deps', '-e', (Join-Path $root 'ml'))
Run 'Installed versions' $py @('-m', 'pip', 'list', '--disable-pip-version-check')

Push-Location (Join-Path $root 'ml')
try {
    Run 'Unit and pipeline tests (pytest)' $py @('-m', 'pytest')
    Run 'Lint (ruff)' $py @('-m', 'ruff', 'check', '.')
    Run 'Type check (mypy)' $py @('-m', 'mypy', 'threat_ml')
} finally { Pop-Location }

Log ''
Log 'SETUP OK'
Write-Host "Log written to $log" -ForegroundColor Green
