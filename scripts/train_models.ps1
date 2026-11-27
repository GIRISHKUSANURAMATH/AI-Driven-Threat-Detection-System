# Trains and evaluates the detection models on the UNSW-NB15 partition files in data\raw.
# Writes a CANDIDATE: models\<version>\ and reports\candidates\<version>\ (plus logs\train.log).
# The active model and its reports are not changed. Compare and promote with
#   .venv\Scripts\python.exe -m threat_ml.promote --version <version>   (docs\ML_EVALUATION.md)
# Works offline. No admin rights. Expect several minutes; close memory-heavy apps first.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$py   = Join-Path $root '.venv\Scripts\python.exe'
$env:PYTHONUTF8 = '1'

if (-not (Test-Path $py)) {
    Write-Host 'The virtual environment is missing. Run scripts\setup_ml.ps1 first.' -ForegroundColor Red
    exit 1
}
& $py -m threat_ml.train @args
$code = $LASTEXITCODE
if ($code -eq 0) {
    Write-Host ''
    Write-Host "TRAINING OK - a candidate was saved; see $(Join-Path $root 'reports\candidates')" -ForegroundColor Green
    Write-Host 'The active model is unchanged. Compare: .venv\Scripts\python.exe -m threat_ml.promote --version <version>'
} else {
    Write-Host ''
    Write-Host "Training did not complete (exit code $code). See $(Join-Path $root 'logs\train.log')" -ForegroundColor Red
}
exit $code
