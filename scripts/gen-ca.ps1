$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$scanner = Join-Path $root "scanner-engine\scanner.exe"

if (-not (Test-Path $scanner)) {
    Write-Host "scanner.exe not found. Build scanner-engine first." -ForegroundColor Red
    exit 1
}

Push-Location (Join-Path $root "scanner-engine")
try {
    & $scanner -generate-ca
    if ($LASTEXITCODE -ne 0) {
        Write-Host "CA generation failed." -ForegroundColor Red
        exit $LASTEXITCODE
    }
} finally {
    Pop-Location
}

Write-Host ""
Write-Host "Next steps:" -ForegroundColor Cyan
Write-Host "  1. Restart scanner-engine so HTTPS MITM is enabled."
Write-Host "  2. Open Dashboard -> Passive Proxy -> Download CA certificate."
Write-Host "  3. Install the CA into the browser or system trust store."
