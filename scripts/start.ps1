# Starts the threat detection server (API + dashboard) on http://127.0.0.1:8000/.
# It listens on this computer only. Stop it with scripts\stop.ps1.
#
#   powershell -ExecutionPolicy Bypass -File scripts\start.ps1            (background, logs in logs\)
#   powershell -ExecutionPolicy Bypass -File scripts\start.ps1 -Open      (and open the browser)
#   powershell -ExecutionPolicy Bypass -File scripts\start.ps1 -Foreground (in this window; Ctrl+C stops)
#
# Checks first: the .venv, backend\.env, the database and its schema revision (it never
# migrates: a database that needs init-db is reported and nothing is started).
param([int]$Port = 8000, [switch]$Open, [switch]$Foreground, [int]$WaitSeconds = 120)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
$log = New-ScriptLog 'start'
trap { Write-Log $log "FAILED: $($_.Exception.Message)"; exit 1 }

$running = Get-ServerInfo
if ($null -ne $running) {
    Write-Log $log "ALREADY RUNNING: process $($running.pid) on http://127.0.0.1:$($running.port)/ (since $($running.started_utc) UTC)"
    exit 0
}
if (Test-PortListening $Port) {
    Write-Log $log "FAILED: another program is listening on port $Port. Stop it, or start with -Port <other>."
    exit 1
}
if (-not (Test-Path -LiteralPath $script:Py)) {
    Write-Log $log 'FAILED: .venv\Scripts\python.exe not found. Run scripts\setup_backend.ps1 first.'
    exit 1
}
if (-not (Test-Path -LiteralPath (Join-Path $script:Backend '.env'))) {
    Write-Log $log 'FAILED: backend\.env not found. Create it with: cd backend; ..\.venv\Scripts\python.exe -m threat_api.cli init-secret'
    exit 1
}
if (-not (Test-Path -LiteralPath $script:Db)) {
    Write-Log $log 'FAILED: data\app\threat.db not found. Create it with: cd backend; ..\.venv\Scripts\python.exe -m threat_api.cli init-db'
    exit 1
}
Write-Log $log '=== Database schema (read only)'
$code = Invoke-Logged $log $script:Backend $script:Py @('-m', 'threat_api.cli', 'db-status')
if ($code -eq 3) { Write-Log $log 'FAILED: the database is locked by another program (a server or a CLI command).'; exit 1 }
if ($code -ne 0) {
    Write-Log $log 'FAILED: the schema is not up to date. Migrating changes the database: back it up first (scripts\backup_db.ps1), then follow docs\MIGRATIONS.md.'
    exit 1
}
if (-not (Test-Path -LiteralPath (Join-Path $script:Frontend 'dist\index.html'))) {
    Write-Log $log 'NOTE: the dashboard is not built (frontend\dist). The API starts alone; build it with scripts\setup_frontend.ps1.'
}

if ($Foreground) {
    Write-Log $log "Starting in this window on http://127.0.0.1:$Port/ (Ctrl+C stops it)."
    Push-Location $script:Backend
    try { & $script:Py -m threat_api.run --port $Port } finally { Pop-Location }
    exit $LASTEXITCODE
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$out = Join-Path $script:LogDir "server-$stamp.out.log"
$err = Join-Path $script:LogDir "server-$stamp.err.log"
$process = Start-Process -FilePath $script:Py -ArgumentList @('-m', 'threat_api.run', '--port', "$Port") `
    -WorkingDirectory $script:Backend -WindowStyle Hidden -RedirectStandardOutput $out `
    -RedirectStandardError $err -PassThru
# On Windows $process is the venv's python.exe redirector; the server runs in the base
# python.exe it starts as a child. The server's own PID comes from its PID file.
Write-Log $log "Launched process $($process.Id); waiting for the server to answer (up to $WaitSeconds s; loading the model takes a while)..."
$deadline = (Get-Date).AddSeconds($WaitSeconds)
$ready = $false
$server = $null
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 1
    if ($process.HasExited) { break }
    $server = Get-ServerInfo
    # Only the PID file of the server this script launched counts (itself, or the
    # child of the redirector it launched), never a stale one.
    $ours = ($null -ne $server) -and (([int]$server.pid -eq $process.Id) -or ([int]$server.parent_pid -eq $process.Id))
    if ($ours -and (Test-Health $Port)) { $ready = $true; break }
}
if (-not $ready) {
    if ($process.HasExited) {
        Write-Log $log "FAILED: the server stopped during start-up (exit code $($process.ExitCode)). Last lines of $err :"
    } else {
        Write-Log $log "FAILED: no answer after $WaitSeconds s. It may still be loading; check $err, or stop it with scripts\stop.ps1. Last lines:"
    }
    if (Test-Path -LiteralPath $err) { Get-Content -LiteralPath $err -Tail 25 | ForEach-Object { Write-Log $log "  $_" } }
    exit 1
}
Write-Log $log "SERVER RUNNING: http://127.0.0.1:$Port/  (server process $($server.pid), launched as process $($process.Id))"
Write-Log $log "Logs: $err"
Write-Log $log 'Stop it with: powershell -ExecutionPolicy Bypass -File scripts\stop.ps1'
if ($Open) { Start-Process "http://127.0.0.1:$Port/" }
exit 0
