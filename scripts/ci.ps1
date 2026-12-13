param()

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

function Invoke-Step {
    param(
        [string]$Name,
        [scriptblock]$Action
    )
    Write-Host ""
    Write-Host "==> $Name" -ForegroundColor Cyan
    & $Action
    if ($LASTEXITCODE -ne 0) {
        throw "Step failed: $Name (exit $LASTEXITCODE)"
    }
}

if (-not $env:GOPROXY) {
    $env:GOPROXY = "https://goproxy.cn,direct"
}

Push-Location (Join-Path $root "scanner-engine")
try {
    Invoke-Step "gofmt check" {
        $unformatted = gofmt -l .
        if ($unformatted) {
            Write-Host "Unformatted files:" -ForegroundColor Red
            $unformatted | ForEach-Object { Write-Host "  $_" }
            throw "gofmt check failed"
        }
    }
    Invoke-Step "go vet" { go vet ./... }
    Invoke-Step "go test" { go test ./... }
    Invoke-Step "version consistency" {
        $expected = (Get-Content (Join-Path $root "VERSION") -Raw).Trim()
        $actual = (go run . -version).Trim()
        if ($actual -ne $expected) {
            throw "Version mismatch: VERSION=$expected engine=$actual"
        }
    }
} finally {
    Pop-Location
}

Push-Location (Join-Path $root "dashboard")
try {
    Invoke-Step "dashboard build" { npm run build }
} finally {
    Pop-Location
}

Write-Host ""
Write-Host "CI checks passed." -ForegroundColor Green
Write-Host "Tip: set SKX_TEST_PG_ADMIN_DSN to run PostgreSQL integration tests."
