# Online backup of the main database with SQLite's backup API, into a new folder
# backups\app-<timestamp>\threat.db with a threat.db.json record (SHA-256,
# integrity_check, foreign keys, revision, row counts). Never overwrites anything. The
# server must be stopped: the backup tool takes the application's process lock and
# refuses while it is held. A leftover threat.db-wal is fine (see docs\DATABASE.md).
#
#   powershell -ExecutionPolicy Bypass -File scripts\backup_db.ps1
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
$log = New-ScriptLog 'backup_db'
trap { Write-Log $log "FAILED: $($_.Exception.Message)"; exit 1 }

if ($null -ne (Get-ServerInfo)) { Write-Log $log 'FAILED: the server is running. Stop it first (scripts\stop.ps1).'; exit 1 }
if (-not (Test-Path -LiteralPath $script:Db)) { Write-Log $log 'FAILED: data\app\threat.db not found.'; exit 1 }
$folder = Join-Path $script:Root ("backups\app-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
$target = Join-Path $folder 'threat.db'
$tool = Join-Path $PSScriptRoot 'b6_db_tools.py'
$code = Invoke-Logged $log $script:Root $script:Py @('-I', $tool, 'backup', $script:Db, $target)
if ($code -ne 0) { Write-Log $log "FAILED: backup exit code $code (nothing was overwritten)."; exit 1 }
Write-Log $log "BACKUP WRITTEN: $target"
Write-Log $log 'Results files (data\app\runs) are not inside the database: copy that folder too if you need the scored records.'
exit 0
