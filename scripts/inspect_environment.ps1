# Read-only environment inspection for the AI-Driven Threat Detection System project.
# Changes nothing on the machine. Writes its findings to env_report.txt next to the project root.
$ErrorActionPreference = 'Continue'
$root   = Split-Path -Parent $PSScriptRoot
$report = Join-Path $root 'env_report.txt'
$lines  = New-Object System.Collections.Generic.List[string]
function Add([string]$s) { $lines.Add($s) | Out-Null; Write-Host $s }
function Section([string]$s) { Add ''; Add "=== $s ===" }
function Ver([string]$label, [string]$exe, [string[]]$cmdArgs) {
    $cmd = Get-Command $exe -ErrorAction SilentlyContinue
    if (-not $cmd) { Add ("{0}: NOT FOUND" -f $label); return }
    try   { $out = (& $exe @cmdArgs 2>&1 | Select-Object -First 1) } catch { $out = "error: $($_.Exception.Message)" }
    Add ("{0}: {1}  [{2}]" -f $label, $out, $cmd.Source)
}

Add "Environment report generated $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"

Section 'SYSTEM'
try {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    Add "OS: $($os.Caption) build $($os.BuildNumber) $($os.OSArchitecture)"
    Add "CPU: $($cpu.Name.Trim()) | cores $($cpu.NumberOfCores) | logical $($cpu.NumberOfLogicalProcessors)"
    Add ("RAM total GB: {0:N1} | free GB: {1:N1}" -f ($cs.TotalPhysicalMemory/1GB), ($os.FreePhysicalMemory*1KB/1GB))
    Get-CimInstance Win32_VideoController | ForEach-Object { Add "GPU: $($_.Name)" }
} catch { Add "System query failed: $($_.Exception.Message)" }
Add "PowerShell: $($PSVersionTable.PSVersion)"
Add "Execution policy (CurrentUser / LocalMachine): $(Get-ExecutionPolicy -Scope CurrentUser) / $(Get-ExecutionPolicy -Scope LocalMachine)"
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Add "Running elevated: $admin"

Section 'DISKS'
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
    Add ("{0} free GB: {1:N1} of {2:N1}" -f $_.DeviceID, ($_.FreeSpace/1GB), ($_.Size/1GB))
}

Section 'PYTHON'
Ver 'python' 'python' @('--version')
Ver 'py launcher' 'py' @('--version')
if (Get-Command py -ErrorAction SilentlyContinue) { Add 'py -0p:'; (& py -0p 2>&1) | ForEach-Object { Add "  $_" } }
Ver 'pip' 'pip' @('--version')
if (Get-Command python -ErrorAction SilentlyContinue) {
    Add ("python bits/venv: " + (& python -c "import struct,sys,venv;print(struct.calcsize('P')*8, sys.executable)" 2>&1))
}

Section 'NODE'
Ver 'node' 'node' @('--version')
Ver 'npm' 'npm.cmd' @('--version')

Section 'OTHER TOOLS'
Ver 'git (version check only)' 'git' @('--version')
Ver 'VS Code' 'code.cmd' @('--version')
Ver 'psql' 'psql' @('--version')
Ver 'docker' 'docker' @('--version')
$pg = Get-Service -Name 'postgresql*' -ErrorAction SilentlyContinue
if ($pg) { $pg | ForEach-Object { Add "PostgreSQL service: $($_.Name) [$($_.Status)]" } } else { Add 'PostgreSQL service: none found' }
$npcap = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
if ($npcap) { Add "Npcap service: $($npcap.Status)" } else { Add 'Npcap service: not installed (live capture would need it)' }

Section 'PORTS'
foreach ($p in 8000, 5173, 5432) {
    $c = Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) {
        $pn = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        Add "Port ${p}: IN USE by $pn (pid $($c.OwningProcess))"
    } else { Add "Port ${p}: free" }
}

Section 'PROJECT FOLDER'
Add "Root: $root"
Add "Contains .git: $(Test-Path (Join-Path $root '.git'))"
Add "Path length of root: $($root.Length)"

$lines | Set-Content -Path $report -Encoding UTF8
Write-Host ''
Write-Host "Report written to $report" -ForegroundColor Green
