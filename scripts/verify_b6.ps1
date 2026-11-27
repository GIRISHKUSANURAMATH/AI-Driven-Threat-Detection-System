# Stage B6 verification on Windows (Windows PowerShell 5.1).
#
# Run ONE stage at a time, in this order, from any folder:
#
#   powershell -ExecutionPolicy Bypass -File "D:\AI-Driven Threat Detection System\scripts\verify_b6.ps1" -Stage Preflight
#   ... -Stage Tests
#   ... -Stage Backup
#   ... -Stage Migrate -ConfirmMigration -BackupFile "<path printed by the Backup stage>"
#   ... -Stage PostMigration
#   ... -Stage Smoke            (the server must be running in another window)
#
# Preflight, Tests, PostMigration and Smoke never change the database. Backup only
# writes a new backup file. Migrate changes the database and runs only with
# -ConfirmMigration and a verified backup. Every stage writes a log to
# %USERPROFILE%\b6-verify\. Nothing here prints secrets, tokens or password hashes.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Preflight', 'Tests', 'Backup', 'Migrate', 'PostMigration', 'Smoke')]
    [string]$Stage,
    [string]$Root = 'D:\AI-Driven Threat Detection System',
    [switch]$ConfirmMigration,
    [string]$BackupFile = '',
    [int]$Port = 8000
)

$ErrorActionPreference = 'Stop'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'

$Py = Join-Path $Root '.venv\Scripts\python.exe'
$Backend = Join-Path $Root 'backend'
$Ml = Join-Path $Root 'ml'
$Tools = Join-Path $Root 'scripts\b6_db_tools.py'
$Manifest = Join-Path $Root 'scripts\b6_manifest.sha256'
$Db = Join-Path $Root 'data\app\threat.db'
$WorkDir = Join-Path $env:USERPROFILE 'b6-verify'
$Snapshot = Join-Path $WorkDir 'protected-before.json'
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$Log = Join-Path $WorkDir ("{0}-{1}.log" -f $Stage, (Get-Date -Format 'yyyyMMdd-HHmmss'))
$script:Failures = 0

function Write-Log([string]$Text) {
    Write-Host $Text
    Add-Content -Path $Log -Value $Text -Encoding UTF8
}

# Runs a native command; returns its exit code. Output goes to the screen and the log.
function Invoke-Native([string]$Label, [string]$Folder, [string]$Exe, [string[]]$Arguments) {
    Write-Log ''
    Write-Log "=== $Label"
    Push-Location $Folder
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Exe @Arguments 2>&1 | ForEach-Object { Write-Log ("$_") }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
        Pop-Location
    }
    Write-Log "--- exit code $code"
    return $code
}

function Expect([string]$Label, [bool]$Condition) {
    if ($Condition) {
        Write-Log "PASS: $Label"
    } else {
        Write-Log "FAIL: $Label"
        $script:Failures++
    }
}

function Test-ServerStopped {
    $listening = $null
    try {
        $listening = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    } catch {
        $listening = $null
    }
    return ($null -eq $listening)
}

function Get-DbFiles {
    $out = @{}
    foreach ($suffix in @('', '-wal', '-shm')) {
        $path = $Db + $suffix
        if (Test-Path -LiteralPath $path) {
            $item = Get-Item -LiteralPath $path
            $out[$suffix] = '{0}|{1}' -f $item.Length, $item.LastWriteTimeUtc.Ticks
        } else {
            $out[$suffix] = 'absent'
        }
    }
    $out['sha256'] = 'absent'
    if (Test-Path -LiteralPath $Db) { $out['sha256'] = (Get-FileHash -Algorithm SHA256 -LiteralPath $Db).Hash }
    return $out
}

function Compare-DbFiles($Before, $After) {
    foreach ($key in @('', '-wal', '-shm', 'sha256')) {
        if ($Before[$key] -ne $After[$key]) { return $false }
    }
    return $true
}

Write-Log "Stage B6 verification: $Stage   ($(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))"
Write-Log "Project: $Root"
Write-Log "Log: $Log"
if (-not (Test-Path -LiteralPath $Py)) { Write-Log "FAIL: $Py not found"; exit 1 }

switch ($Stage) {

    'Preflight' {
        # Read only. Records a hash snapshot of ml, models, reports, data\raw and
        # data\test_uploads in %USERPROFILE%\b6-verify (not in the project).
        Expect 'server is not listening (stop it before verification)' (Test-ServerStopped)
        $v = (& $Py -c 'import sys; print(sys.version.split()[0])').Trim()
        Expect "Python is 3.11.9 (got $v)" ($v -eq '3.11.9')
        $s = (& $Py -c 'import sqlite3; print(sqlite3.sqlite_version)').Trim()
        Write-Log "SQLite library: $s"
        Expect "SQLite is 3.45.1 (got $s)" ($s -eq '3.45.1')
        $c = Invoke-Native 'Dependency consistency (pip check)' $Root $Py @('-m', 'pip', 'check')
        Expect 'pip check reports no broken requirements' ($c -eq 0)
        $c = Invoke-Native 'Source manifest (every transferred file)' $Root $Py @('-I', $Tools, 'manifest-check', $Root, $Manifest)
        Expect 'every file matches scripts\b6_manifest.sha256' ($c -eq 0)
        $c = Invoke-Native 'Snapshot of protected folders' $Root $Py @('-I', $Tools, 'snapshot', $Root, $Snapshot)
        Expect 'snapshot recorded' ($c -eq 0)
        $before = Get-DbFiles
        $c = Invoke-Native 'Database inspection (read only; expect revision 0002_detection_runs)' $Root $Py @('-I', $Tools, 'inspect', $Db, '--expect-revision', '0002_detection_runs')
        Expect 'database integrity, foreign keys and revision 0002_detection_runs' ($c -eq 0)
        $c = Invoke-Native 'db-status (read only; exit code 1 = out of date is expected)' $Backend $Py @('-m', 'threat_api.cli', 'db-status')
        Expect 'db-status reports out of date (exit code 1)' ($c -eq 1)
        $c = Invoke-Native 'storage status (read only)' $Backend $Py @('-m', 'threat_api.cli', 'storage', 'status')
        Expect 'storage status runs (exit code 0)' ($c -eq 0)
        $after = Get-DbFiles
        Expect 'database, -wal and -shm unchanged by the read-only commands' (Compare-DbFiles $before $after)
    }

    'Tests' {
        # Tests use their own temporary databases; the real database is not opened.
        Expect 'server is not listening' (Test-ServerStopped)
        $before = Get-DbFiles
        $c = Invoke-Native 'ML tests (expect 104 passed)' $Ml $Py @('-m', 'pytest', '-q', '-p', 'no:cacheprovider')
        Expect 'ML tests pass' ($c -eq 0)
        $c = Invoke-Native 'ML lint (ruff)' $Ml $Py @('-m', 'ruff', 'check', '.')
        Expect 'ML ruff clean' ($c -eq 0)
        $c = Invoke-Native 'ML type check (mypy)' $Ml $Py @('-m', 'mypy', 'threat_ml')
        Expect 'ML mypy clean' ($c -eq 0)
        $c = Invoke-Native 'B6 storage, crash, admission and migration tests' $Backend $Py @('-m', 'pytest', '-q', '-p', 'no:cacheprovider', '-rs', 'tests/test_storage_state.py', 'tests/test_pending_recovery.py', 'tests/test_admission.py', 'tests/test_admission_coverage.py', 'tests/test_migration_guard.py')
        Expect 'B6 storage tests pass' ($c -eq 0)
        $c = Invoke-Native 'T3 worst-case page gate (T3 <= 56 pages, 64-page limit)' $Backend $Py @('-m', 'pytest', '-q', '-p', 'no:cacheprovider', '-s', 'tests/test_t3_page_gate.py')
        Expect 'T3 page gate passes' ($c -eq 0)
        $c = Invoke-Native 'Alert and workflow tests (incl. upload -> alerts -> workflow)' $Backend $Py @('-m', 'pytest', '-q', '-p', 'no:cacheprovider', 'tests/test_alerts.py', 'tests/test_alerts_api.py')
        Expect 'alert and workflow tests pass' ($c -eq 0)
        $c = Invoke-Native 'Backend tests, full suite (expect 1824 passed, 30 skipped)' $Backend $Py @('-m', 'pytest', '-q', '-p', 'no:cacheprovider', '-rs')
        Expect 'backend tests pass' ($c -eq 0)
        $c = Invoke-Native 'Backend lint (ruff)' $Backend $Py @('-m', 'ruff', 'check', '.')
        Expect 'backend ruff clean' ($c -eq 0)
        $c = Invoke-Native 'Backend type check (mypy, threat_api and tests)' $Backend $Py @('-m', 'mypy', '--config-file', 'pyproject.toml', 'threat_api', 'tests')
        Expect 'backend mypy clean' ($c -eq 0)
        $c = Invoke-Native 'Protected folders unchanged since Preflight' $Root $Py @('-I', $Tools, 'compare', $Root, $Snapshot)
        Expect 'ml, models, reports, data\raw, data\test_uploads unchanged' ($c -eq 0)
        $after = Get-DbFiles
        Expect 'real database untouched by the tests' (Compare-DbFiles $before $after)
    }

    'Backup' {
        Expect 'server is not listening' (Test-ServerStopped)
        if ($script:Failures -gt 0) { break }
        $folder = Join-Path $Root ("backups\app-before-b6-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $target = Join-Path $folder 'threat.db'
        $c = Invoke-Native 'Online backup of the main database (new file only)' $Root $Py @('-I', $Tools, 'backup', $Db, $target)
        Expect 'backup written and integrity_check ok' ($c -eq 0)
        if ($c -eq 0) {
            Write-Log ''
            Write-Log "Backup file: $target"
            Write-Log "Use it in the Migrate stage: -BackupFile `"$target`""
        }
    }

    'Migrate' {
        # Changes the database: runs only with -ConfirmMigration and a verified backup.
        if (-not $ConfirmMigration) { Write-Log 'REFUSED: add -ConfirmMigration to migrate.'; exit 1 }
        if ($BackupFile -eq '' -or -not (Test-Path -LiteralPath $BackupFile)) { Write-Log 'REFUSED: -BackupFile must name the backup from the Backup stage.'; exit 1 }
        $record = $BackupFile + '.json'
        if (-not (Test-Path -LiteralPath $record)) { Write-Log "REFUSED: $record not found."; exit 1 }
        $saved = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $BackupFile).Hash
        Expect 'backup file matches its recorded SHA-256' ($actual -eq $saved.backup_sha256)
        Expect 'server is not listening' (Test-ServerStopped)
        if ($script:Failures -gt 0) { Write-Log 'REFUSED: preconditions failed; nothing was changed.'; exit 1 }
        $c = Invoke-Native 'Migrate: init-db (0002_detection_runs -> 0003_alerts, under the migration guard)' $Backend $Py @('-m', 'threat_api.cli', 'init-db')
        Expect 'init-db reports DATABASE READY (exit code 0)' ($c -eq 0)
        $c = Invoke-Native 'storage status after the migration' $Backend $Py @('-m', 'threat_api.cli', 'storage', 'status')
        Expect 'storage status runs' ($c -eq 0)
    }

    'PostMigration' {
        Expect 'server is not listening' (Test-ServerStopped)
        $before = Get-DbFiles
        $c = Invoke-Native 'Database inspection (expect 0003_alerts, state 0x10000000)' $Root $Py @('-I', $Tools, 'inspect', $Db, '--expect-revision', '0003_alerts', '--expect-state', '10000000')
        Expect 'integrity ok, foreign keys ok, revision 0003_alerts, no pending or blocked class' ($c -eq 0)
        $c = Invoke-Native 'db-status (expect: Status: up to date)' $Backend $Py @('-m', 'threat_api.cli', 'db-status')
        Expect 'db-status exit code 0' ($c -eq 0)
        $c = Invoke-Native 'storage status (expect Writes: allowed)' $Backend $Py @('-m', 'threat_api.cli', 'storage', 'status')
        Expect 'storage status exit code 0' ($c -eq 0)
        $after = Get-DbFiles
        Expect 'db-status, storage status and inspection changed nothing on disk' (Compare-DbFiles $before $after)
    }

    'Smoke' {
        # Start the server first, in another window:
        #   cd "D:\AI-Driven Threat Detection System\backend"
        #   ..\.venv\Scripts\python.exe -m threat_api.run
        $base = "http://127.0.0.1:$Port/api/v1"
        try {
            $health = Invoke-RestMethod -Method Get -Uri "$base/health" -TimeoutSec 10
            Write-Log ("health: " + ($health | ConvertTo-Json -Compress))
            Expect 'GET /health answers' ($null -ne $health)
        } catch {
            Write-Log "FAIL: GET /health: $($_.Exception.Message)"
            $script:Failures++
        }
        $user = Read-Host 'Admin username for the readiness check'
        $secure = Read-Host 'Password (not shown, not logged)' -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try {
            $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
            $login = Invoke-RestMethod -Method Post -Uri "$base/auth/login" -ContentType 'application/x-www-form-urlencoded' -Body @{ username = $user; password = $plain } -TimeoutSec 30
        } catch {
            $login = $null
            Write-Log "FAIL: login: $($_.Exception.Message)"
            $script:Failures++
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            $plain = $null
        }
        if ($null -ne $login) {
            $headers = @{ Authorization = "Bearer $($login.access_token)" }
            try {
                $ready = Invoke-RestMethod -Method Get -Uri "$base/health/ready" -Headers $headers -TimeoutSec 30
            } catch {
                $ready = $null
                $resp = $_.Exception.Response
                if ($null -ne $resp) {
                    $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
                    $ready = $reader.ReadToEnd() | ConvertFrom-Json
                }
            }
            if ($null -ne $ready) {
                Write-Log ("readiness: status=$($ready.status) database=$($ready.database) storage=$($ready.storage) " +
                           "blocked=[$($ready.storage_blocked -join ',')] pending=[$($ready.storage_pending -join ',')] " +
                           "alert_policy=$($ready.alert_policy) model=$($ready.model.status)")
                Expect 'readiness status is ready' ($ready.status -eq 'ready')
                Expect 'storage is ok' ($ready.storage -eq 'ok')
                Expect 'alert policy is ok' ($ready.alert_policy -eq 'ok')
            } else {
                Write-Log 'FAIL: no readiness answer'
                $script:Failures++
            }
            $headers = $null
            $login = $null
        }
    }
}

Write-Log ''
if ($script:Failures -eq 0) {
    Write-Log "STAGE $Stage`: ALL CHECKS PASSED"
    exit 0
} else {
    Write-Log "STAGE $Stage`: $($script:Failures) CHECK(S) FAILED - see $Log"
    exit 1
}
