# Release verification on Windows (Windows PowerShell 5.1). Supersedes verify_b6.ps1.
#
# Run ONE stage at a time, in this order, from any folder:
#
#   powershell -ExecutionPolicy Bypass -File "D:\AI-Driven Threat Detection System\scripts\verify_release.ps1" -Stage Preflight
#   ... -Stage Tests
#   ... -Stage Rehearse        (migrates a temporary COPY of the database, never the real one)
#   ... -Stage Backup
#   ... -Stage Migrate -ConfirmMigration -BackupFile "<path printed by the Backup stage>"
#   ... -Stage PostMigration
#   ... -Stage Smoke           (start the server first: scripts\start.ps1)
#
# Preflight, Tests, Rehearse, PostMigration and Smoke never change the real database
# (Smoke signs in once: the usual session row and audit entry). Backup writes only a new
# backup folder. Migrate changes the database and runs only with -ConfirmMigration and a
# verified backup. Each stage writes a log to %USERPROFILE%\threat-verify\. Nothing here
# prints secrets, tokens or password hashes.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Preflight', 'Tests', 'Rehearse', 'Backup', 'Migrate', 'PostMigration', 'Smoke')]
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
$Frontend = Join-Path $Root 'frontend'
$Ml = Join-Path $Root 'ml'
$Tools = Join-Path $Root 'scripts\b6_db_tools.py'
$Manifest = Join-Path $Root 'scripts\release_manifest.sha256'
$Db = Join-Path $Root 'data\app\threat.db'
$WorkDir = Join-Path $env:USERPROFILE 'threat-verify'
$Snapshot = Join-Path $WorkDir 'protected-before.json'
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$Log = Join-Path $WorkDir ("{0}-{1}.log" -f $Stage, (Get-Date -Format 'yyyyMMdd-HHmmss'))
$script:Failures = 0

# Exact totals each suite must print (passed, skipped). The 31 Windows skips are listed in
# docs/TESTING.md: POSIX-only behaviour, SIGKILL, and symbolic links (Windows needs
# Developer Mode or administrator rights for those).
$ExpectBackendPassed = 1911; $ExpectBackendSkipped = 31
$ExpectMlPassed = 113; $ExpectMlSkipped = 0
$ExpectFrontendPassed = 41; $ExpectFrontendSkipped = 0
$ExpectBackend = "$ExpectBackendPassed passed, $ExpectBackendSkipped skipped"
$ExpectMl = "$ExpectMlPassed passed"
$ExpectFrontend = "$ExpectFrontendPassed passed"
. (Join-Path $PSScriptRoot 'test_counts.ps1')
$script:LastOutput = @()
$Head = '0003_alerts'

function Write-Log([string]$Text) {
    Write-Host $Text
    Add-Content -Path $Log -Value $Text -Encoding UTF8
}

function Invoke-Native([string]$Label, [string]$Folder, [string]$Exe, [string[]]$Arguments) {
    Write-Log ''
    Write-Log "=== $Label"
    Push-Location $Folder
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $lines = New-Object System.Collections.Generic.List[string]
    try {
        & $Exe @Arguments 2>&1 | ForEach-Object { $line = "$_"; $lines.Add($line); Write-Log $line }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
        Pop-Location
    }
    $script:LastOutput = $lines.ToArray()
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
    try { $listening = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue } catch { $listening = $null }
    return ($null -eq $listening) -and -not (Test-Path -LiteralPath (Join-Path $Root 'data\app\server.pid'))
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
    foreach ($key in @('', '-wal', '-shm', 'sha256')) { if ($Before[$key] -ne $After[$key]) { return $false } }
    return $true
}

Write-Log "Release verification: $Stage   ($(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))"
Write-Log "Project: $Root"
Write-Log "Log: $Log"
if (-not (Test-Path -LiteralPath $Py)) { Write-Log "FAIL: $Py not found"; exit 1 }

switch ($Stage) {

    'Preflight' {
        Expect 'server is stopped (scripts\stop.ps1)' (Test-ServerStopped)
        $v = ((& $Py -c 'import sys; print(sys.version.split()[0])') | Out-String).Trim()
        Expect "Python is 3.11.9 (got $v)" ($v -eq '3.11.9')
        $s = ((& $Py -c 'import sqlite3; print(sqlite3.sqlite_version)') | Out-String).Trim()
        Expect "SQLite is 3.45.1 (got $s)" ($s -eq '3.45.1')
        $node = Get-Command node -ErrorAction SilentlyContinue
        Expect 'Node.js is installed' ($null -ne $node)
        if ($null -ne $node) { Write-Log ("Node.js " + ((& node --version) | Out-String).Trim()) }
        $c = Invoke-Native 'Dependency consistency (pip check)' $Root $Py @('-m', 'pip', 'check')
        Expect 'pip check: no broken requirements' ($c -eq 0)
        $c = Invoke-Native 'Release manifest (every transferred file)' $Root $Py @('-I', $Tools, 'manifest-check', $Root, $Manifest)
        Expect 'every file matches scripts\release_manifest.sha256' ($c -eq 0)
        $c = Invoke-Native 'Snapshot of protected folders (models, reports, data\raw, ml)' $Root $Py @('-I', $Tools, 'snapshot', $Root, $Snapshot)
        Expect 'snapshot recorded' ($c -eq 0)
        $before = Get-DbFiles
        $c = Invoke-Native 'Database inspection (read only)' $Root $Py @('-I', $Tools, 'inspect', $Db)
        Expect 'integrity_check ok and foreign_key_check clean' ($c -eq 0)
        $c = Invoke-Native 'db-status (read only; exit 1 = out of date)' $Backend $Py @('-m', 'threat_api.cli', 'db-status')
        Expect 'db-status ran (0 = up to date, 1 = needs the migration)' ($c -eq 0 -or $c -eq 1)
        $c = Invoke-Native 'storage status (read only)' $Backend $Py @('-m', 'threat_api.cli', 'storage', 'status')
        Expect 'storage status ran' ($c -eq 0)
        Expect 'the read-only commands changed nothing on disk' (Compare-DbFiles $before (Get-DbFiles))
    }

    'Tests' {
        Expect 'server is stopped' (Test-ServerStopped)
        $before = Get-DbFiles
        $c = Invoke-Native "ML tests (expect $ExpectMl)" $Ml $Py @('-m', 'pytest', '-p', 'no:cacheprovider')
        $n = Get-TestCounts $script:LastOutput
        Expect 'ML tests pass' ($c -eq 0)
        Expect "ML totals are exactly $ExpectMl (got: $(Format-TestCounts $n))" (Test-ExpectedCounts $n $ExpectMlPassed $ExpectMlSkipped)
        $c = Invoke-Native 'ML lint (ruff)' $Ml $Py @('-m', 'ruff', 'check', '.')
        Expect 'ML ruff clean' ($c -eq 0)
        $c = Invoke-Native 'ML types (mypy)' $Ml $Py @('-m', 'mypy', 'threat_ml')
        Expect 'ML mypy clean' ($c -eq 0)
        $c = Invoke-Native "Backend tests, full suite (expect $ExpectBackend)" $Backend $Py @('-m', 'pytest', '-p', 'no:cacheprovider', '-rs')
        $n = Get-TestCounts $script:LastOutput
        Expect 'backend tests pass' ($c -eq 0)
        Expect "backend totals are exactly $ExpectBackend (got: $(Format-TestCounts $n))" (Test-ExpectedCounts $n $ExpectBackendPassed $ExpectBackendSkipped)
        $c = Invoke-Native 'T3 worst-case page gate' $Backend $Py @('-m', 'pytest', '-q', '-p', 'no:cacheprovider', '-s', 'tests/test_t3_page_gate.py')
        Expect 'T3 page gate passes (<= 56 pages, limit 64)' ($c -eq 0)
        $c = Invoke-Native 'Backend lint (ruff)' $Backend $Py @('-m', 'ruff', 'check', '.')
        Expect 'backend ruff clean' ($c -eq 0)
        $c = Invoke-Native 'Backend types (mypy, threat_api and tests)' $Backend $Py @('-m', 'mypy', '--config-file', 'pyproject.toml', 'threat_api', 'tests')
        Expect 'backend mypy clean' ($c -eq 0)
        $c = Invoke-Native "Frontend: install, typecheck, lint, tests (expect $ExpectFrontend), build" $Root 'powershell.exe' @('-ExecutionPolicy', 'Bypass', '-File', (Join-Path $Root 'scripts\setup_frontend.ps1'), '-Check')
        $n = Get-TestCounts $script:LastOutput
        Expect 'frontend checks and build pass' ($c -eq 0)
        Expect "frontend totals are exactly $ExpectFrontend (got: $(Format-TestCounts $n))" (Test-ExpectedCounts $n $ExpectFrontendPassed $ExpectFrontendSkipped)
        $c = Invoke-Native 'Protected folders unchanged since Preflight' $Root $Py @('-I', $Tools, 'compare', $Root, $Snapshot)
        Expect 'models, reports, data\raw, ml unchanged' ($c -eq 0)
        Expect 'real database untouched by the tests' (Compare-DbFiles $before (Get-DbFiles))
    }

    'Rehearse' {
        # Copy the real database with the backup API into a temporary folder and migrate
        # the copy. The real database is only read.
        Expect 'server is stopped' (Test-ServerStopped)
        $before = Get-DbFiles
        $folder = Join-Path $env:TEMP ("threat-rehearsal-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $copy = Join-Path $folder 'threat.db'
        $c = Invoke-Native 'Copy the database (backup API) to a temporary folder' $Root $Py @('-I', $Tools, 'backup', $Db, $copy)
        Expect 'copy written and checked' ($c -eq 0)
        if ($c -eq 0) {
            $env:THREAT_API_DATABASE_URL = 'sqlite:///' + ($copy -replace '\\', '/')
            try {
                $c = Invoke-Native 'Migrate the COPY (init-db under the migration guard)' $Backend $Py @('-m', 'threat_api.cli', 'init-db')
                Expect 'the copy migrates (DATABASE READY)' ($c -eq 0)
                $c = Invoke-Native 'Inspect the migrated copy' $Root $Py @('-I', $Tools, 'inspect', $copy, '--expect-revision', $Head)
                Expect "copy is at $Head with integrity and foreign keys ok" ($c -eq 0)
                $c = Invoke-Native 'Storage status of the copy' $Backend $Py @('-m', 'threat_api.cli', 'storage', 'status')
                Expect 'storage status of the copy runs' ($c -eq 0)
            } finally {
                Remove-Item Env:\THREAT_API_DATABASE_URL -ErrorAction SilentlyContinue
            }
            Write-Log "The rehearsal copy stays in $folder (delete it yourself when done)."
        }
        Expect 'the real database is unchanged' (Compare-DbFiles $before (Get-DbFiles))
    }

    'Backup' {
        Expect 'server is stopped' (Test-ServerStopped)
        if ($script:Failures -gt 0) { break }
        $folder = Join-Path $Root ("backups\app-before-b6-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $target = Join-Path $folder 'threat.db'
        $c = Invoke-Native 'Online backup of the main database (new folder only)' $Root $Py @('-I', $Tools, 'backup', $Db, $target)
        Expect 'backup written and integrity_check ok' ($c -eq 0)
        if ($c -eq 0) {
            Write-Log "Backup file: $target"
            Write-Log "Use it in the Migrate stage: -BackupFile `"$target`""
        }
    }

    'Migrate' {
        if (-not $ConfirmMigration) { Write-Log 'REFUSED: add -ConfirmMigration to migrate.'; exit 1 }
        if ($BackupFile -eq '' -or -not (Test-Path -LiteralPath $BackupFile)) { Write-Log 'REFUSED: -BackupFile must name the backup from the Backup stage.'; exit 1 }
        $record = $BackupFile + '.json'
        if (-not (Test-Path -LiteralPath $record)) { Write-Log "REFUSED: $record not found."; exit 1 }
        $saved = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
        Expect 'backup matches its recorded SHA-256' ((Get-FileHash -Algorithm SHA256 -LiteralPath $BackupFile).Hash -eq $saved.backup_sha256)
        Expect 'server is stopped' (Test-ServerStopped)
        if ($script:Failures -gt 0) { Write-Log 'REFUSED: preconditions failed; nothing was changed.'; exit 1 }
        $c = Invoke-Native "Migrate: init-db (to $Head, under the migration guard)" $Backend $Py @('-m', 'threat_api.cli', 'init-db')
        Expect 'init-db reports DATABASE READY' ($c -eq 0)
        $c = Invoke-Native 'storage status after the migration' $Backend $Py @('-m', 'threat_api.cli', 'storage', 'status')
        Expect 'storage status runs' ($c -eq 0)
    }

    'PostMigration' {
        Expect 'server is stopped' (Test-ServerStopped)
        $before = Get-DbFiles
        $c = Invoke-Native "Database inspection (expect $Head)" $Root $Py @('-I', $Tools, 'inspect', $Db, '--expect-revision', $Head)
        Expect "integrity ok, foreign keys ok, revision $Head" ($c -eq 0)
        $c = Invoke-Native 'db-status (expect: up to date)' $Backend $Py @('-m', 'threat_api.cli', 'db-status')
        Expect 'db-status exit code 0' ($c -eq 0)
        $c = Invoke-Native 'storage status (expect Writes: allowed)' $Backend $Py @('-m', 'threat_api.cli', 'storage', 'status')
        Expect 'storage status exit code 0' ($c -eq 0)
        $c = Invoke-Native 'Accounts (read only)' $Backend $Py @('-m', 'threat_api.cli', 'list-users')
        Expect 'list-users runs' ($c -eq 0)
        Expect 'the read-only commands changed nothing on disk' (Compare-DbFiles $before (Get-DbFiles))
    }

    'Smoke' {
        $base = "http://127.0.0.1:$Port"
        try {
            $index = Invoke-WebRequest -UseBasicParsing -Uri "$base/" -TimeoutSec 10
            Expect 'the dashboard page is served' ($index.StatusCode -eq 200 -and $index.Content -match '<div id="root">')
            Expect "the dashboard's content security policy allows only its own scripts" ($index.Headers['Content-Security-Policy'] -match "script-src 'self'" -and $index.Headers['Content-Security-Policy'] -notmatch 'unsafe')
            $health = Invoke-RestMethod -Method Get -Uri "$base/api/v1/health" -TimeoutSec 10
            Expect 'GET /api/v1/health answers ok' ($health.status -eq 'ok')
        } catch {
            Write-Log "FAIL: the server does not answer at $base ($($_.Exception.Message)). Start it with scripts\start.ps1."
            exit 1
        }
        $user = Read-Host 'Admin username'
        $secure = Read-Host 'Password (not shown, not logged)' -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try {
            $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
            $login = Invoke-RestMethod -Method Post -Uri "$base/api/v1/auth/login" -ContentType 'application/x-www-form-urlencoded' -Body @{ username = $user; password = $plain } -TimeoutSec 30
        } catch {
            $login = $null
            Write-Log "FAIL: sign-in refused: $($_.Exception.Message)"
            $script:Failures++
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            $plain = $null
        }
        if ($null -ne $login) {
            $headers = @{ Authorization = "Bearer $($login.access_token)" }
            try {
                $ready = Invoke-RestMethod -Method Get -Uri "$base/api/v1/health/ready" -Headers $headers -TimeoutSec 30
            } catch {
                $ready = $null
                $response = $_.Exception.Response
                if ($null -ne $response) { $ready = (New-Object System.IO.StreamReader($response.GetResponseStream())).ReadToEnd() | ConvertFrom-Json }
            }
            if ($null -ne $ready) {
                Write-Log ("readiness: status={0} database={1} storage={2} alert_policy={3} model={4}" -f $ready.status, $ready.database, $ready.storage, $ready.alert_policy, $ready.model.status)
                Expect 'readiness is ready' ($ready.status -eq 'ready')
            } else {
                Expect 'readiness answers' $false
            }
            try {
                $summary = Invoke-RestMethod -Method Get -Uri "$base/api/v1/dashboard/summary" -Headers $headers -TimeoutSec 30
                Write-Log ("summary: runs={0} flows_scored={1} alerts={2} open={3}" -f $summary.runs_total, $summary.flows_scored, $summary.alerts_total, $summary.alerts_open)
                Expect 'the dashboard summary answers' ($null -ne $summary.generated_at)
                $alerts = Invoke-RestMethod -Method Get -Uri "$base/api/v1/alerts?limit=5" -Headers $headers -TimeoutSec 30
                Expect 'the alert list answers' ($null -ne $alerts.items)
                $audit = Invoke-RestMethod -Method Get -Uri "$base/api/v1/admin/audit?limit=5&action=auth.login" -Headers $headers -TimeoutSec 30
                Expect 'the audit log shows this sign-in' ($audit.items.Count -ge 1)
            } catch {
                Write-Log "FAIL: $($_.Exception.Message)"
                $script:Failures++
            }
            try { Invoke-RestMethod -Method Post -Uri "$base/api/v1/auth/logout" -Headers $headers -TimeoutSec 10 | Out-Null } catch { }
            $headers = $null
        }
        Write-Log 'Then open http://127.0.0.1:8000/ in your browser and follow the manual checks in docs\WINDOWS_VERIFICATION.md.'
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
