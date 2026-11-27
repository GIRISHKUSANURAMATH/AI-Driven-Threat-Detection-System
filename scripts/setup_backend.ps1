# Stage B0: adds the pinned backend packages to the EXISTING project .venv (Python 3.11),
# installs the threat_api package, then runs the ML tests, backend tests, ruff and mypy.
#
# Safety:
# - Uses only .venv\Scripts\python.exe. Never installs globally and never creates a new venv.
# - Dry run first: if installing would upgrade or downgrade ANY already-installed package
#   (numpy, pandas, scikit-learn, xgboost, ...), it stops and installs nothing.
# - Writes only a new timestamped log and install-plan file in logs\. Overwrites nothing.
# - Does not touch models\, data\, reports\ or ml\ source files. No admin rights needed.
# - Needs internet access for pip (PyPI only).
$ErrorActionPreference = 'Continue'
$root  = Split-Path -Parent $PSScriptRoot
$py    = Join-Path $root '.venv\Scripts\python.exe'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$logDir = Join-Path $root 'logs'
$log   = Join-Path $logDir "setup_backend-$stamp.log"
$plan  = Join-Path $logDir "backend_install_plan-$stamp.json"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
Set-Content -Path $log -Value "setup_backend started $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -Encoding UTF8
$env:PYTHONUTF8 = '1'

function Log([string]$text) { Write-Host $text; Add-Content -Path $log -Value $text -Encoding UTF8 }
function Fail([string]$text) { Log "FAILED: $text"; Write-Host "See $log" -ForegroundColor Red; exit 1 }

# Any error PowerShell itself raises (instead of the script's own checks) is logged and
# ends the script with exit code 1. Nothing can stop the script silently.
trap {
    Log "FAILED: unexpected PowerShell error: $($_.Exception.Message)"
    Write-Host "See $log" -ForegroundColor Red
    exit 1
}

# Quote one argument for a Windows command line (the rules CommandLineToArgvW and
# Python use): wrap in quotes when needed, double backslashes that precede a quote.
function Format-Argument([string]$arg) {
    if ($arg.Length -gt 0 -and $arg -notmatch '[\s"]') { return $arg }
    $quoted = $arg -replace '(\\*)"', '$1$1\"'
    $quoted = $quoted -replace '(\\+)$', '$1$1'
    return '"' + $quoted + '"'
}

# Runs a program and waits for it. Its stdout and stderr are read directly by .NET and
# written to the log, so they never pass through PowerShell's native-command error
# handling (which in Windows PowerShell 5.1 can turn stderr output into errors).
# Success is decided by the program's exit code only.
function Invoke-Program([string]$exe, [string[]]$cmdArgs) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $exe
    $info.Arguments = ($cmdArgs | ForEach-Object { Format-Argument $_ }) -join ' '
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.CreateNoWindow = $true
    $info.WorkingDirectory = (Get-Location).ProviderPath
    $info.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $info.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $process = [System.Diagnostics.Process]::Start($info)
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $code = $process.ExitCode
    $process.Dispose()
    return [pscustomobject]@{ ExitCode = $code; Output = $stdout.Result; Errors = $stderr.Result }
}

function Write-Lines([string]$text, [string]$prefix) {
    if ([string]::IsNullOrEmpty($text)) { return }
    foreach ($line in ($text -split "\r?\n")) { if ($line.Length -gt 0) { Log "$prefix$line" } }
}

function Run([string]$title, [string]$exe, [string[]]$cmdArgs) {
    Log ''
    Log "=== $title ==="
    Write-Host '(running; output appears when this step finishes)' -ForegroundColor DarkGray
    $result = Invoke-Program $exe $cmdArgs
    Write-Lines $result.Output ''
    Write-Lines $result.Errors '[stderr] '
    if ($result.ExitCode -ne 0) { Fail "$title (exit code $($result.ExitCode))" }
}

if (-not (Test-Path -LiteralPath $py)) { Fail "The project virtual environment is missing ($py). Run scripts\setup_ml.ps1 first." }
$py = (Resolve-Path -LiteralPath $py).ProviderPath
$version = (Invoke-Program $py @('-c', "import sys; print('%d.%d' % sys.version_info[:2])")).Output.Trim()
if ($version -ne '3.11') { Fail "Expected Python 3.11 in .venv, found '$version'." }

$backendReq = Join-Path $root 'backend\requirements.txt'
$backendDev = Join-Path $root 'backend\requirements-dev.txt'
$mlReq      = Join-Path $root 'ml\requirements.txt'
$mlDev      = Join-Path $root 'ml\requirements-dev.txt'
$common     = @('--disable-pip-version-check', '-r', $backendReq, '-r', $backendDev, '-c', $mlReq, '-c', $mlDev)

Run 'Interpreter version' $py @('--version')
Run 'Dry run: resolve backend packages (installs nothing)' $py (@('-m', 'pip', 'install', '--dry-run', '--quiet', '--report', $plan) + $common)
Run 'Check the plan: no installed package may change version' $py @((Join-Path $root 'scripts\check_install_plan.py'), $plan)
Run 'Install backend packages into .venv' $py (@('-m', 'pip', 'install', '--quiet') + $common)
Run 'Check installed packages are consistent' $py @('-m', 'pip', 'check', '--disable-pip-version-check')
Run 'Install the threat_api package (editable, no dependencies)' $py @('-m', 'pip', 'install', '--quiet', '--disable-pip-version-check', '--no-deps', '-e', (Join-Path $root 'backend'))

Push-Location (Join-Path $root 'ml')
try {
    Run 'ML tests (expect 113 passed)' $py @('-m', 'pytest')
} finally { Pop-Location }

Push-Location (Join-Path $root 'backend')
try {
    Run 'Backend tests (expect 1911 passed, 31 skipped on Windows)' $py @('-m', 'pytest')
    Run 'Backend lint (ruff)' $py @('-m', 'ruff', 'check', '.')
    Run 'Backend type check (mypy)' $py @('-m', 'mypy', '--config-file', 'pyproject.toml', 'threat_api', 'tests')
} finally { Pop-Location }

Log ''
Log 'SETUP BACKEND OK'
Write-Host "Log written to $log" -ForegroundColor Green
