# Runs the Round 1 controlled experiments (7 XGBoost fits) on the UNSW-NB15 files in data\raw.
# Writes only to a new folder reports\experiments\round1-<timestamp>\ :
#   plan.json, selection.json, results.json, results.md, experiment.log
#   (baseline_gate.json instead of the others if E0 does not reproduce the stored baseline).
# Does not save or activate any model and does not touch models\, the existing reports or logs\.
# Works offline. No admin rights.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$py   = Join-Path $root '.venv\Scripts\python.exe'
$env:PYTHONUTF8 = '1'

if (-not (Test-Path $py)) {
    Write-Host 'The virtual environment is missing. Run scripts\setup_ml.ps1 first.' -ForegroundColor Red
    exit 1
}
& $py -m threat_ml.experiments @args
$code = $LASTEXITCODE
Write-Host ''
if ($code -eq 0) {
    Write-Host 'EXPERIMENT ROUND OK - see the newest folder in reports\experiments' -ForegroundColor Green
} elseif ($code -eq 3) {
    Write-Host 'STOPPED AT THE BASELINE GATE - see baseline_gate.json in the newest folder in reports\experiments' -ForegroundColor Yellow
} else {
    Write-Host "The round did not complete (exit code $code)." -ForegroundColor Red
}
exit $code
