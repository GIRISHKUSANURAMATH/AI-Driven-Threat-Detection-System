# Release 1.0 verification of the alert workflow on the REAL server (Windows PowerShell 5.1).
#
#   1. scripts\stop.ps1, then scripts\backup_db.ps1   (a verified backup, see below)
#   2. scripts\start.ps1
#   3. powershell -ExecutionPolicy Bypass -File scripts\verify_alert_workflow.ps1 -Confirm
#
# Without -Confirm it only checks that the server answers, that the smoke sample and a
# recent verified backup exist, and changes nothing.
#
# With -Confirm it signs in as an analyst or admin (the password is read as a secure
# string, never shown, logged or written; no account is created or changed) and:
#   1. checks that readiness is "ready" (database, storage, alert policy, model);
#   2. uploads data\test_uploads\b5-smoke-sample.csv again as a NEW run ("upload again").
#      The run, its results file, its alerts and the events below are permanent;
#      existing runs, alerts, accounts and backups are not modified or deleted;
#   3. waits for scoring and reports the measured verdicts, alerts and bands;
#   4. works the run's highest-ranked alert through acknowledge, assign (to the signed-in
#      user), note, unassign, resolve (inconclusive), reopen and resolve (inconclusive),
#      so it ends resolved; checks that a stale version is refused (409);
#   5. exports the run as CSV to %USERPROFILE%\threat-verify;
#   6. checks the alert's history and the audit log;
#   7. signs out, ending the session it created.
#
# Safety:
#   * Refuses to change anything unless the newest backups\app-*\threat.db.json is less
#     than -BackupMaxAgeHours old, recorded integrity_check "ok", and its threat.db still
#     has the recorded SHA-256. backup_db.ps1 needs the server stopped, so back up first.
#   * Stops before signing in if the server, sample or backup check fails, and before
#     uploading if readiness is not "ready" or the account is a viewer.
#   * Each server action is one database transaction. If the script stops part-way, the
#     records written so far stay valid; nothing is half-written. The only effect is that
#     the worked alert may be left in an intermediate status (it can be finished in the
#     dashboard). Run the script again only if you want another run.
#
# -Credential (optional, a PSCredential) replaces the two prompts; a plain-text password
# is never accepted on the command line. A log is written to %USERPROFILE%\threat-verify.
param([switch]$Confirm, [int]$Port = 8000, [int]$WaitSeconds = 300, [int]$BackupMaxAgeHours = 12,
      [System.Management.Automation.PSCredential]$Credential = [System.Management.Automation.PSCredential]::Empty)
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 redraws a progress bar for every web request, which makes
# Invoke-WebRequest and Invoke-RestMethod much slower.
$ProgressPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'common.ps1')

$WorkDir = Join-Path $env:USERPROFILE 'threat-verify'
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$Log = Join-Path $WorkDir ("alert-workflow-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
Set-Content -Path $Log -Value ("alert workflow verification {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) -Encoding UTF8
$script:Failures = 0
function Say([string]$Text) { Write-Log $Log $Text }
function Expect([string]$What, [bool]$Ok) {
    if ($Ok) { Say "PASS: $What" } else { Say "FAIL: $What"; $script:Failures++ }
}
function Stop-Unchanged([string]$Why) {
    Say "STOPPED: $Why"
    Say 'Nothing was changed on the server or in the database.'
    exit 1
}
# The HTTP status of a failed web request (Windows PowerShell 5.1: WebException with an
# HttpWebResponse; PowerShell 7: HttpResponseException). 0 when there was no response.
function Get-Status($ErrorRecord) {
    $response = $ErrorRecord.Exception.Response
    if ($null -eq $response) { return 0 }
    return [int]$response.StatusCode
}
# The newest backup record, if it is recent, says integrity_check ok and still matches
# its database file. Returns a one-line description, or $null with $Problem set.
function Test-RecentBackup([int]$MaxAgeHours, [ref]$Problem) {
    $Problem.Value = ''
    $folder = Join-Path $script:Root 'backups'
    $records = @(Get-ChildItem -LiteralPath $folder -Filter 'threat.db.json' -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.Directory.Name -like 'app-*' } | Sort-Object LastWriteTimeUtc -Descending)
    if ($records.Count -eq 0) { $Problem.Value = 'no backup record found under backups\'; return $null }
    $record = $records[0]
    try {
        $info = Get-Content -LiteralPath $record.FullName -Raw | ConvertFrom-Json
        $created = [System.DateTimeOffset]::Parse([string]$info.created_utc,
            [System.Globalization.CultureInfo]::InvariantCulture).UtcDateTime
    } catch {
        $Problem.Value = "cannot read $($record.FullName): $($_.Exception.Message)"; return $null
    }
    $age = ((Get-Date).ToUniversalTime() - $created).TotalHours
    if ($age -gt $MaxAgeHours) {
        $Problem.Value = ("the newest backup ({0}) is {1:N1} hours old (limit {2})" -f $record.Directory.Name, $age, $MaxAgeHours)
        return $null
    }
    $checks = @($info.integrity_check)
    if ($checks.Count -ne 1 -or $checks[0] -ne 'ok') { $Problem.Value = "backup $($record.Directory.Name) did not record integrity_check ok"; return $null }
    $file = Join-Path $record.DirectoryName 'threat.db'
    if (-not (Test-Path -LiteralPath $file)) { $Problem.Value = "backup file missing: $file"; return $null }
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    if ($hash -ne [string]$info.backup_sha256) { $Problem.Value = "backup $($record.Directory.Name) no longer matches its recorded SHA-256"; return $null }
    return ("{0} ({1:N1} h old, integrity ok, SHA-256 verified)" -f $record.Directory.Name, $age)
}

$base = "http://127.0.0.1:$Port/api/v1"
$sample = Join-Path $script:Root 'data\test_uploads\b5-smoke-sample.csv'

# Checks that change nothing.
try {
    $health = Invoke-RestMethod -Method Get -Uri "$base/health" -TimeoutSec 10
} catch {
    Stop-Unchanged "no server at http://127.0.0.1:$Port/ ($($_.Exception.Message)). Start it with scripts\start.ps1."
}
if ($health.status -ne 'ok') { Stop-Unchanged "the server's health is '$($health.status)'" }
Say 'PASS: the server answers'
if (-not (Test-Path -LiteralPath $sample)) { Stop-Unchanged "the smoke sample is missing: $sample" }
Say 'PASS: the smoke sample exists'
$backupProblem = ''
$backup = Test-RecentBackup $BackupMaxAgeHours ([ref]$backupProblem)
if ($null -eq $backup) {
    Stop-Unchanged ("$backupProblem. Make a verified backup first: scripts\stop.ps1, " +
        'scripts\backup_db.ps1, scripts\start.ps1, then run this script again.')
}
Say "PASS: recent verified backup: $backup"
if (-not $Confirm) {
    Say 'Nothing was changed. Run again with -Confirm to add the verification run (permanent).'
    exit 0
}

# Sign in. The password exists in plain text only for the login request.
if ($Credential -ne [System.Management.Automation.PSCredential]::Empty) {
    $user = $Credential.UserName
    $secure = $Credential.Password
} else {
    $user = Read-Host 'Username (analyst or admin)'
    $secure = Read-Host 'Password (not shown, not logged)' -AsSecureString
}
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
$web = $null
try {
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    # -SessionVariable keeps the refresh cookie, so the sign-out below ends this session.
    $login = Invoke-RestMethod -Method Post -Uri "$base/auth/login" -ContentType 'application/x-www-form-urlencoded' `
        -Body @{ username = $user; password = $plain } -TimeoutSec 30 -SessionVariable web
} catch {
    Say "STOPPED: sign-in refused (HTTP $(Get-Status $_)). No run or alert was created. (Like any failed sign-in, it is recorded in the audit log and counts toward the account's lockout limit.)"
    exit 1
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    $plain = $null
}
$headers = @{ Authorization = "Bearer $($login.access_token)" }

function Api([string]$Method, [string]$Path, $Body = $null) {
    if ($null -eq $Body) {
        return Invoke-RestMethod -Method $Method -Uri "$base$Path" -Headers $headers -TimeoutSec 120
    }
    return Invoke-RestMethod -Method $Method -Uri "$base$Path" -Headers $headers -TimeoutSec 120 `
        -ContentType 'application/json' -Body ($Body | ConvertTo-Json -Compress)
}

$uploaded = $false
try {
    $me = Api -Method 'GET' -Path '/auth/me'
    Say "Signed in as $($me.username) ($($me.role))"
    if ($me.role -ne 'analyst' -and $me.role -ne 'admin') { throw "the account '$($me.username)' is a $($me.role); an analyst or admin is needed" }
    $ready = Api -Method 'GET' -Path '/health/ready'
    if ($ready.status -ne 'ready') { throw "readiness is '$($ready.status)', not 'ready': nothing uploaded" }
    Say 'PASS: readiness is ready before the upload'

    # 1. Upload: multipart built by hand (Windows PowerShell 5.1 has no -Form). The
    # upload stream reads allow_duplicate before the file.
    $boundary = [Guid]::NewGuid().ToString('N')
    $enc = [System.Text.Encoding]::ASCII
    $head = "--$boundary`r`nContent-Disposition: form-data; name=`"allow_duplicate`"`r`n`r`ntrue`r`n" +
            "--$boundary`r`nContent-Disposition: form-data; name=`"file`"; filename=`"b5-smoke-sample.csv`"`r`n" +
            "Content-Type: text/csv`r`n`r`n"
    $tail = "`r`n--$boundary--`r`n"
    $stream = New-Object System.IO.MemoryStream
    $bytes = $enc.GetBytes($head); $stream.Write($bytes, 0, $bytes.Length)
    $bytes = [System.IO.File]::ReadAllBytes($sample); $stream.Write($bytes, 0, $bytes.Length)
    $bytes = $enc.GetBytes($tail); $stream.Write($bytes, 0, $bytes.Length)
    $accepted = Invoke-RestMethod -Method Post -Uri "$base/detections/runs" -Headers $headers -TimeoutSec 120 `
        -ContentType "multipart/form-data; boundary=$boundary" -Body $stream.ToArray()
    $uploaded = $true
    Say "Upload accepted: run $($accepted.id), $($accepted.rows_received) rows"

    # 2. Scoring
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    do {
        Start-Sleep -Seconds 2
        $run = Api -Method 'GET' -Path "/detections/runs/$($accepted.id)"
    } while ($run.status -ne 'completed' -and $run.status -ne 'failed' -and (Get-Date) -lt $deadline)
    if ($run.status -ne 'completed') { throw "the run is '$($run.status)' after $WaitSeconds s" }
    Say 'PASS: the run completed'
    Say ("Run: rows_scored={0} attack={1} suspicious={2} benign={3} rejected={4}" -f $run.rows_scored, $run.attack_count, $run.suspicious_count, $run.benign_count, $run.rows_rejected)
    Say ("Alerts: generated={0} count={1} overflow={2} eligible_flows={3}" -f $run.alerts_generated, $run.alert_count, $run.alert_overflow_count, $run.alert_eligible_flows)
    Expect 'alerts were generated for the run' ($run.alerts_generated -eq $true)
    $list = Api -Method 'GET' -Path "/detections/runs/$($accepted.id)/alerts"
    $alerts = @($list.items)
    $bands = @{ low = 0; medium = 0; high = 0 }
    $members = 0
    foreach ($a in $alerts) { $bands[[string]$a.band]++; $members += [int]$a.member_count }
    Say ("Alerts by band: low={0} medium={1} high={2}; member flows={3}" -f $bands.low, $bands.medium, $bands.high, $members)
    Expect 'the alert list matches the run' ($alerts.Count -eq [int]$run.alert_count)
    Expect 'alert members add up to the eligible flows' ($members -eq [int]$run.alert_eligible_flows)

    if ($alerts.Count -gt 0) {
        # 3. Workflow on the highest-ranked alert (the list is ordered by rank). Only
        # this new run's alert is touched.
        $alert = $alerts[0]
        Say "Working alert $($alert.id) (rank 1, band $($alert.band), $($alert.member_count) flows)"
        $page = Api -Method 'GET' -Path "/alerts/$($alert.id)/members?limit=100"
        Expect 'the alert lists its member flows' (@($page.items).Count -eq [int]$alert.member_count -or @($page.items).Count -eq 100)
        $version = [int]$alert.row_version
        $steps = @(
            @{ action = 'acknowledge' },
            @{ action = 'assign'; assignee_id = $me.id },
            @{ action = 'note'; note = 'Release 1.0 verification (scripts\verify_alert_workflow.ps1).' },
            @{ action = 'unassign' },
            @{ action = 'resolve'; disposition = 'inconclusive' },
            @{ action = 'reopen' },
            @{ action = 'resolve'; disposition = 'inconclusive' }
        )
        foreach ($step in $steps) {
            $body = $step.Clone(); $body.row_version = $version
            $out = Api -Method 'POST' -Path "/alerts/$($alert.id)/actions" -Body $body
            $version = [int]$out.alert.row_version
            Expect ("{0}: changed, status {1}" -f $step.action, $out.alert.status) ($out.changed -eq $true)
        }
        # A note with an out-of-date version must be refused. (A note changes no status,
        # so even a wrongly accepted request could not reopen the alert.)
        $stale = 0
        try {
            Api -Method 'POST' -Path "/alerts/$($alert.id)/actions" -Body @{ action = 'note'; note = 'stale-version check'; row_version = 1 } | Out-Null
        } catch {
            $stale = Get-Status $_
        }
        Expect 'a stale version is refused (409)' ($stale -eq 409)
        $events = Api -Method 'GET' -Path "/alerts/$($alert.id)/events"
        Say ("History: " + ((@($events.items) | ForEach-Object { $_.action }) -join ', '))
        Expect 'the history holds exactly the 7 actions' (@($events.items).Count -eq 7)
    }

    # 4. Export (read only on the server)
    $csv = Join-Path $WorkDir ("export-{0}.csv" -f $accepted.id)
    Invoke-WebRequest -UseBasicParsing -Uri "$base/detections/runs/$($accepted.id)/export.csv" -Headers $headers -OutFile $csv -TimeoutSec 120
    $exportRows = @(Get-Content -LiteralPath $csv).Count - 1
    Say "Export: $exportRows data rows -> $csv"
    Expect 'the export has one row per scored flow' ($exportRows -eq [int]$run.rows_scored)

    # 5. Audit (admins only)
    if ($me.role -eq 'admin') {
        $audit = Api -Method 'GET' -Path '/admin/audit?limit=100'
        $actions = @($audit.items | ForEach-Object { $_.action })
        foreach ($name in @('detection.upload', 'detection.run', 'detection.export', 'alert.acknowledge', 'alert.assign', 'alert.note', 'alert.unassign', 'alert.resolve', 'alert.reopen')) {
            Expect "audit log has $name" ($actions -contains $name)
        }
    } else {
        Say 'Audit log not checked (needs an admin account).'
    }
    $ready = Api -Method 'GET' -Path '/health/ready'
    Expect 'readiness is still ready' ($ready.status -eq 'ready')
} catch {
    Say "FAIL: $($_.Exception.Message) (HTTP $(Get-Status $_))"
    if (-not $uploaded) { Say 'Nothing was uploaded.' }
    $script:Failures++
} finally {
    # End this session: the refresh cookie in $web identifies it.
    try {
        Invoke-RestMethod -Method Post -Uri "$base/auth/logout" -Headers $headers -WebSession $web -TimeoutSec 10 | Out-Null
        Say 'Signed out (session ended).'
    } catch {
        Say "Sign-out failed (HTTP $(Get-Status $_)); the session expires on its own."
    }
    $headers = $null
}
if ($script:Failures -eq 0) { Say 'ALERT WORKFLOW: ALL CHECKS PASSED' } else { Say "ALERT WORKFLOW: $($script:Failures) CHECK(S) FAILED - see $Log" }
exit $script:Failures
