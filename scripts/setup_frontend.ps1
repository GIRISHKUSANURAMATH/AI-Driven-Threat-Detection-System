# Stage B7: installs the dashboard's pinned packages (npm ci, from package-lock.json)
# and builds it into frontend\dist, which the backend serves at http://127.0.0.1:8000/.
#
#   powershell -ExecutionPolicy Bypass -File scripts\setup_frontend.ps1           (install + build)
#   powershell -ExecutionPolicy Bypass -File scripts\setup_frontend.ps1 -Check    (also lint, type-check, test)
#
# Needs Node.js 22.12 or newer and internet access to the npm registry. Writes only
# frontend\node_modules, frontend\dist and a log in logs\. No admin rights needed.
param([switch]$Check)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
$log = New-ScriptLog 'setup_frontend'
trap { Write-Log $log "FAILED: $($_.Exception.Message)"; Write-Host "See $log" -ForegroundColor Red; exit 1 }

$node = Get-Command node -ErrorAction SilentlyContinue
$npm = Get-Command npm.cmd -ErrorAction SilentlyContinue
if ($null -eq $node -or $null -eq $npm) {
    Write-Log $log 'FAILED: Node.js and npm were not found. Install Node.js 22.12 or newer (LTS) and open a new window.'
    exit 1
}
$version = (& node --version).Trim()
Write-Log $log "Node.js $version, npm $((& npm.cmd --version).Trim())"
$parts = $version.TrimStart('v').Split('.')
if ([int]$parts[0] -lt 22 -or ([int]$parts[0] -eq 22 -and [int]$parts[1] -lt 12)) {
    Write-Log $log "FAILED: Node.js 22.12 or newer is needed (found $version)."
    exit 1
}
if (-not (Test-Path -LiteralPath (Join-Path $script:Frontend 'package-lock.json'))) {
    Write-Log $log 'FAILED: frontend\package-lock.json is missing; the install would not be reproducible.'
    exit 1
}

Write-Log $log '=== npm ci (exact versions from package-lock.json)'
$code = Invoke-Logged $log $script:Frontend 'npm.cmd' @('ci', '--no-audit', '--no-fund')
if ($code -ne 0) { Write-Log $log "FAILED: npm ci exit code $code"; exit 1 }

if ($Check) {
    foreach ($step in @(@('run', 'typecheck'), @('run', 'lint'), @('test'))) {
        Write-Log $log "=== npm $($step -join ' ')"
        $code = Invoke-Logged $log $script:Frontend 'npm.cmd' $step
        if ($code -ne 0) { Write-Log $log "FAILED: npm $($step -join ' ') exit code $code"; exit 1 }
    }
}

Write-Log $log '=== npm run build'
$code = Invoke-Logged $log $script:Frontend 'npm.cmd' @('run', 'build')
if ($code -ne 0) { Write-Log $log "FAILED: build exit code $code"; exit 1 }
$index = Join-Path $script:Frontend 'dist\index.html'
if (-not (Test-Path -LiteralPath $index)) { Write-Log $log 'FAILED: dist\index.html was not produced.'; exit 1 }
Write-Log $log 'FRONTEND READY: the server will serve it at http://127.0.0.1:8000/ (scripts\start.ps1)'
exit 0
