# Stops the server started by scripts\start.ps1, gracefully: it writes the server's own
# stop token (from data\app\server.pid) to data\app\server.stop; the server finishes its
# requests, runs its normal shutdown and exits. Nothing is killed unless -Force is given.
#
#   powershell -ExecutionPolicy Bypass -File scripts\stop.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\stop.ps1 -Force   (kill if it has not stopped in time)
param([int]$TimeoutSeconds = 60, [switch]$Force)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
$log = New-ScriptLog 'stop'
trap { Write-Log $log "FAILED: $($_.Exception.Message)"; exit 1 }

$info = Read-ServerPidFile
if ($null -eq $info) {
    if (Test-PortListening 8000) {
        Write-Log $log 'No server PID file, but something is listening on port 8000. If it is a server started in another window, press Ctrl+C there.'
        exit 1
    }
    Write-Log $log 'NOT RUNNING: no running server was found.'
    exit 0
}
$problem = ''
$process = Get-ServerProcess $info ([ref]$problem)
if ($null -eq $process) {
    # A PID file left by a server that did not shut down normally. Nothing is stopped:
    # the PID may now belong to another program. The file is left in place (the next
    # server replaces it).
    Write-Log $log "NOT RUNNING: data\app\server.pid is stale ($problem). Nothing was stopped."
    exit 0
}
$serverPid = $process.Id
Write-Log $log "Asking the server (process $serverPid) to stop..."
# The token only, no newline; the server compares it with its own. The stop request is
# only acted on by the server whose token it is.
[System.IO.File]::WriteAllText($script:StopFile, [string]$info.token, [System.Text.Encoding]::ASCII)
# Wait for the server process itself (on Windows the venv redirector that started it is
# its parent and exits right after it).
$stopped = $process.WaitForExit($TimeoutSeconds * 1000)
if ($stopped) {
    Write-Log $log 'SERVER STOPPED (graceful shutdown).'
    exit 0
}
if ($Force) {
    # Checked again just before killing: the same process, still the server.
    $again = Get-ServerProcess $info ([ref]$problem)
    if ($null -eq $again -or $again.Id -ne $serverPid) {
        Write-Log $log "Not killed: $problem"
        exit 1
    }
    Stop-Process -Id $serverPid -Force
    Write-Log $log 'SERVER KILLED after the timeout (-Force). Start-up recovery will check unfinished runs next time.'
    exit 0
}
Write-Log $log "Still running after $TimeoutSeconds s (a long upload may be finishing). Run again, or add -Force."
exit 1
