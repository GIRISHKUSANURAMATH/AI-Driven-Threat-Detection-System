# Shared helpers for the operating scripts (dot-sourced; Windows PowerShell 5.1).
# Nothing here changes files except the log file the calling script names.

$script:Root = Split-Path -Parent $PSScriptRoot
$script:Py = Join-Path $script:Root '.venv\Scripts\python.exe'
$script:Backend = Join-Path $script:Root 'backend'
$script:Frontend = Join-Path $script:Root 'frontend'
$script:AppDir = Join-Path $script:Root 'data\app'
$script:Db = Join-Path $script:AppDir 'threat.db'
$script:PidFile = Join-Path $script:AppDir 'server.pid'
$script:StopFile = Join-Path $script:AppDir 'server.stop'
$script:LogDir = Join-Path $script:Root 'logs'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'

function New-ScriptLog([string]$Name) {
    New-Item -ItemType Directory -Force -Path $script:LogDir | Out-Null
    $path = Join-Path $script:LogDir ("{0}-{1}.log" -f $Name, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Set-Content -Path $path -Value ("{0} started {1}" -f $Name, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) -Encoding UTF8
    return $path
}

function Write-Log([string]$Log, [string]$Text) {
    Write-Host $Text
    if ($Log) { Add-Content -Path $Log -Value $Text -Encoding UTF8 }
}

# Runs a native command in $Folder, sends its output to the screen and the log, and
# returns its exit code. Errors on stderr do not stop the script (PowerShell 5.1 would
# otherwise turn them into terminating NativeCommandError records).
# The tools write UTF-8 (Python with PYTHONUTF8, node/npm/vite); PowerShell 5.1 decodes
# native output with the console's legacy code page, which garbled characters such as
# the check mark in the logs. Output is decoded as UTF-8 for the call, then the console's
# setting is restored. Without a console (output redirected) the setting may not be
# changeable; the call then runs as before.
function Invoke-Logged([string]$Log, [string]$Folder, [string]$Exe, [string[]]$Arguments) {
    Push-Location $Folder
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $savedEncoding = $null
    try {
        $savedEncoding = [Console]::OutputEncoding
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    } catch {
        $savedEncoding = $null
    }
    try {
        & $Exe @Arguments 2>&1 | ForEach-Object { Write-Log $Log ("$_") }
        $code = $LASTEXITCODE
    } finally {
        if ($null -ne $savedEncoding) {
            try { [Console]::OutputEncoding = $savedEncoding } catch { }
        }
        $ErrorActionPreference = $previous
        Pop-Location
    }
    return $code
}

# The server's PID file as written (JSON: pid, parent_pid, port, token, started_utc), or
# $null when there is none or it cannot be read. Not proof that the server is running:
# use Get-ServerInfo for that.
function Read-ServerPidFile {
    if (-not (Test-Path -LiteralPath $script:PidFile)) { return $null }
    try {
        $info = Get-Content -LiteralPath $script:PidFile -Raw | ConvertFrom-Json
        if ($null -eq $info.pid -or $null -eq $info.token -or $null -eq $info.started_utc) { return $null }
        return $info
    } catch {
        return $null
    }
}

# The UTC time the server wrote its PID file. PowerShell 5.1 leaves the ISO string as a
# string; PowerShell 7 may already have turned it into a DateTime.
function Get-PidFileWrittenUtc($Info) {
    $value = $Info.started_utc
    if ($value -is [datetime]) { return $value.ToUniversalTime() }
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal
    return ([System.DateTimeOffset]::Parse([string]$value,
        [System.Globalization.CultureInfo]::InvariantCulture, $styles)).UtcDateTime
}

# The process the PID file names, only if it is still that server. On Windows the
# venv's python.exe is a redirector that runs the server in a child process, so the PID
# file holds the server's own PID (the child), never the redirector's. A PID file left
# by a server that died without cleaning up may name a PID that Windows has since given
# to another program: that program started after the server wrote the file, so a
# process that started later than started_utc is not the server and is never returned
# (stop.ps1 therefore never waits on it or kills it). $Problem receives the reason when
# $null is returned.
function Get-ServerProcess($Info, [ref]$Problem) {
    $Problem.Value = ''
    $process = Get-Process -Id ([int]$Info.pid) -ErrorAction SilentlyContinue
    if ($null -eq $process) { $Problem.Value = "process $($Info.pid) is not running"; return $null }
    if ($process.ProcessName -notlike 'python*') {
        $Problem.Value = "process $($Info.pid) is '$($process.ProcessName)', not the server"
        return $null
    }
    try {
        $processStartUtc = $process.StartTime.ToUniversalTime()
        $writtenUtc = Get-PidFileWrittenUtc $Info
    } catch {
        $Problem.Value = "cannot confirm that process $($Info.pid) is the server: $($_.Exception.Message)"
        return $null
    }
    if ($processStartUtc -gt $writtenUtc) {
        $Problem.Value = ("process $($Info.pid) started at {0:u}, after the PID file was written ({1:u}): it is another program that reused the PID" -f $processStartUtc, $writtenUtc)
        return $null
    }
    return $process
}

# The running server's PID file, or $null when no server is running (no file, an
# unreadable file, or a file whose PID is no longer the server: see Get-ServerProcess).
function Get-ServerInfo {
    $info = Read-ServerPidFile
    if ($null -eq $info) { return $null }
    $problem = ''
    if ($null -eq (Get-ServerProcess $info ([ref]$problem))) { return $null }
    return $info
}

function Test-PortListening([int]$Port) {
    $listening = $null
    try {
        $listening = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    } catch {
        $listening = $null
    }
    return ($null -ne $listening)
}

function Test-Health([int]$Port) {
    try {
        $r = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$Port/api/v1/health" -TimeoutSec 3
        return ($r.StatusCode -eq 200)
    } catch {
        return $false
    }
}
