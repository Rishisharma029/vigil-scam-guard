$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Ensuring Vigil ML model artifacts exist..."
Push-Location "$Root\backend"
if (-not (Test-Path "artifacts\vigil_models.joblib")) {
    python -m app.ml.train
}
Pop-Location

Write-Host "Ensuring frontend production bundle exists..."
Push-Location "$Root\frontend"
if (-not (Test-Path "dist\index.html")) {
    npm run build
}
Pop-Location

Write-Host "Starting Vigil on http://127.0.0.1:8000 ..."
Push-Location "$Root\backend"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
Pop-Location
