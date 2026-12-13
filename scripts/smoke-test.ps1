param(
    [string]$BaseUrl = "http://127.0.0.1:8082",
    [string]$Username = $env:SKX_SMOKE_USERNAME,
    [string]$Password = $env:SKX_SMOKE_PASSWORD
)

$ErrorActionPreference = "Stop"
$failed = 0

function Write-Check {
    param(
        [string]$Name,
        [bool]$Ok,
        [string]$Detail
    )
    if ($Ok) {
        Write-Host "[PASS] $Name - $Detail" -ForegroundColor Green
    } else {
        Write-Host "[FAIL] $Name - $Detail" -ForegroundColor Red
        $script:failed += 1
    }
}

function Write-Skip {
    param(
        [string]$Name,
        [string]$Detail
    )
    Write-Host "[SKIP] $Name - $Detail" -ForegroundColor Yellow
}

try {
    $health = Invoke-RestMethod -Uri "$BaseUrl/health" -TimeoutSec 10
    Write-Check "health" ($health.status -eq "ok") "status=$($health.status)"
    if ($health.checks) {
        foreach ($name in $health.checks.PSObject.Properties.Name) {
            $check = $health.checks.$name
            Write-Check "health.$name" ([bool]$check.ok) "latency=$($check.latency_ms)ms $($check.detail)"
        }
    }
} catch {
    Write-Check "health" $false $_.Exception.Message
}

# 业务接口需要管理员会话；未提供凭据时仅校验健康检查，并明确标注跳过原因
$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$loginDetail = "未提供凭据（设置 SKX_SMOKE_USERNAME 与 SKX_SMOKE_PASSWORD 后重跑）"
$authenticated = $false
if ($Username -and $Password) {
    try {
        $body = @{ username = $Username; password = $Password } | ConvertTo-Json
        Invoke-RestMethod -Uri "$BaseUrl/api/auth/login" -Method Post -Body $body `
            -ContentType "application/json" -WebSession $session -TimeoutSec 10 | Out-Null
        $authenticated = $true
        $loginDetail = "已登录 $Username"
    } catch {
        $loginDetail = "登录失败：$($_.Exception.Message)"
    }
}

$checks = @(
    @{ Name = "templates"; Uri = "$BaseUrl/api/templates?page=1&page_size=1" },
    @{ Name = "proxy-status"; Uri = "$BaseUrl/api/proxy/status" },
    @{ Name = "scan-tasks"; Uri = "$BaseUrl/api/scan/tasks?page=1&page_size=1" },
    @{ Name = "reports"; Uri = "$BaseUrl/api/reports?page=1&page_size=1" }
)

foreach ($check in $checks) {
    if (-not $authenticated) {
        Write-Skip $check.Name $loginDetail
        continue
    }
    try {
        $result = Invoke-RestMethod -Uri $check.Uri -WebSession $session -TimeoutSec 15
        switch ($check.Name) {
            "templates" { Write-Check $check.Name ($result.total -gt 0) "total=$($result.total)" }
            "proxy-status" { Write-Check $check.Name ($result.listen_port -gt 0) "port=$($result.listen_port) mitm=$($result.mitm_enabled)" }
            default { Write-Check $check.Name ($null -ne $result.total) "total=$($result.total)" }
        }
    } catch {
        Write-Check $check.Name $false $_.Exception.Message
    }
}

Write-Host ""
if ($failed -gt 0) {
    Write-Host "Smoke test failed: $failed check(s)." -ForegroundColor Red
    exit 1
}
if (-not $authenticated) {
    Write-Host "Smoke test passed for health checks; protected API checks were skipped." -ForegroundColor Yellow
} else {
    Write-Host "Smoke test passed." -ForegroundColor Green
}
