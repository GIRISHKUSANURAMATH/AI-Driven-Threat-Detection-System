# Is the server up, and is it ready? Read only.
#
#   powershell -ExecutionPolicy Bypass -File scripts\check_health.ps1             (liveness)
#   powershell -ExecutionPolicy Bypass -File scripts\check_health.ps1 -Readiness  (asks for an admin sign-in)
#
# The password is read as a secure string; it is never shown or logged, and the token
# is not printed. Signing in writes the usual session row and audit entry.
param([int]$Port = 8000, [switch]$Readiness)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')
$base = "http://127.0.0.1:$Port/api/v1"

$info = Get-ServerInfo
if ($null -ne $info) { Write-Host "Server process $($info.pid), started $($info.started_utc) UTC" }
if (-not (Test-Health $Port)) {
    Write-Host "DOWN: nothing answers at $base/health. Start it with scripts\start.ps1." -ForegroundColor Red
    exit 1
}
Write-Host "UP: $base/health answers."
if (-not $Readiness) { exit 0 }

$user = Read-Host 'Admin username'
$secure = Read-Host 'Password (not shown, not logged)' -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    $login = Invoke-RestMethod -Method Post -Uri "$base/auth/login" -ContentType 'application/x-www-form-urlencoded' -Body @{ username = $user; password = $plain } -TimeoutSec 30
} catch {
    Write-Host "Sign-in refused: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    $plain = $null
}
$headers = @{ Authorization = "Bearer $($login.access_token)" }
try {
    $ready = Invoke-RestMethod -Method Get -Uri "$base/health/ready" -Headers $headers -TimeoutSec 30
} catch {
    $ready = $null
    $response = $_.Exception.Response
    if ($null -ne $response) {
        $reader = New-Object System.IO.StreamReader($response.GetResponseStream())
        $ready = $reader.ReadToEnd() | ConvertFrom-Json
    }
}
try { Invoke-RestMethod -Method Post -Uri "$base/auth/logout" -Headers $headers -TimeoutSec 10 | Out-Null } catch { }
$headers = $null
if ($null -eq $ready) { Write-Host 'No readiness answer.' -ForegroundColor Red; exit 1 }
Write-Host ("status={0} database={1} model={2} storage={3} alert_policy={4}" -f $ready.status, $ready.database, $ready.model.status, $ready.storage, $ready.alert_policy)
if ($ready.storage_blocked.Count -gt 0 -or $ready.storage_pending.Count -gt 0) {
    Write-Host ("Writes stopped - blocked: {0}; pending: {1}. See docs\OPERATOR_GUIDE.md." -f ($ready.storage_blocked -join ','), ($ready.storage_pending -join ','))
}
if ($ready.status -eq 'ready') { Write-Host 'READY'; exit 0 }
Write-Host 'NOT READY' -ForegroundColor Red
exit 1
