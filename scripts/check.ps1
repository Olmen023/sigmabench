# CI local: pruebas, tipos, lint y formato con las versiones fijadas en uv.lock (decision 32).
# Ejecuta los cuatro pasos aunque falle alguno y sale con codigo distinto de cero si falla alguno.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

$tests = @(Get-ChildItem -Path tests -Filter 'test_*.py' | Sort-Object Name |
    ForEach-Object { "tests/$($_.Name)" })
$steps = [System.Collections.Generic.List[object]]::new()
$steps.Add(@('pytest', '-q') + $tests)
$steps.Add(@('mypy'))
$steps.Add(@('ruff', 'check', '.'))
$steps.Add(@('ruff', 'format', '--check', '.'))

$failed = $false
foreach ($step in $steps) {
    Write-Host "==> uv run --frozen $($step -join ' ')"
    & uv run --frozen @step
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FALLO: $($step -join ' ')" -ForegroundColor Red
        $failed = $true
    }
}

if ($failed) {
    Write-Host 'check: hay fallos' -ForegroundColor Red
    exit 1
}
Write-Host 'check: todo en verde'
exit 0
