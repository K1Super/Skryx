param(
    # 发布前门禁：缺少集成数据库时，自动在本机用户态拉起临时 PostgreSQL 集群。
    [switch]$RequireIntegration
)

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

# 定位本机 PostgreSQL 工具链：PATH -> Windows 服务安装路径 -> 常见安装目录。
function Find-PostgresBin {
    $initdb = Get-Command initdb -ErrorAction SilentlyContinue
    if ($initdb) {
        return Split-Path -Parent $initdb.Source
    }

    $service = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^postgresql' } | Select-Object -First 1
    if ($service -and $service.PathName -match '"([^"]*pg_ctl\.exe)"') {
        return Split-Path -Parent $Matches[1]
    }

    foreach ($rootDir in @('C:\Program Files\PostgreSQL', 'D:\Deps\PostgreSQL', 'D:\PostgreSQL')) {
        if (-not (Test-Path $rootDir)) { continue }
        $candidate = Get-ChildItem $rootDir -Directory |
            Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName 'bin\initdb.exe' } |
            Where-Object { Test-Path $_ } | Select-Object -First 1
        if ($candidate) { return Split-Path -Parent $candidate }
    }
    return $null
}

function Get-FreePort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try { return $listener.LocalEndpoint.Port } finally { $listener.Stop() }
}

# 在临时目录初始化一次性集群，仅监听回环随机端口，测试结束立即删除。
function Start-TempPostgres {
    param([string]$BinDir)

    $workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("skryx-ci-pg-" + [guid]::NewGuid().ToString('N'))
    $dataDir = Join-Path $workDir 'data'
    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
    $port = Get-FreePort

    # 使用 Start-Process 等待，避免 pg_ctl 派生的 postgres 继承管道句柄导致调用永久挂起。
    # initdb 要求数据目录为空，因此日志写在数据目录之外。
    $initOut = Join-Path $workDir 'initdb.out.log'
    $initErr = Join-Path $workDir 'initdb.err.log'
    $initArgs = '-D "{0}" -U postgres -A trust -E UTF8 --no-locale' -f $dataDir
    $init = Start-Process -FilePath (Join-Path $BinDir 'initdb.exe') `
        -ArgumentList $initArgs -Wait -PassThru -NoNewWindow `
        -RedirectStandardOutput $initOut -RedirectStandardError $initErr
    if ($init.ExitCode -ne 0) { throw "initdb failed (exit $($init.ExitCode)), logs in $workDir" }

    $serverLog = Join-Path $workDir 'server.log'
    $startArgs = '-D "{0}" -l "{1}" -o "-p {2} -h 127.0.0.1" -w start' -f $dataDir, $serverLog, $port
    # 不能用 -Wait：PowerShell 7 会等待整个进程树，而 postgres 是常驻子进程。
    $start = Start-Process -FilePath (Join-Path $BinDir 'pg_ctl.exe') `
        -ArgumentList $startArgs -PassThru -NoNewWindow
    if (-not $start.WaitForExit(60000)) {
        throw "pg_ctl start did not exit within 60s, log: $serverLog"
    }
    if ($start.ExitCode -ne 0) { throw "pg_ctl start failed (exit $($start.ExitCode)), log: $serverLog" }

    return [pscustomobject]@{
        BinDir  = $BinDir
        WorkDir = $workDir
        DataDir = $dataDir
        Port    = $port
        DSN     = "postgres://postgres@127.0.0.1:$port/postgres?sslmode=disable"
    }

    return [pscustomobject]@{
        BinDir  = $BinDir
        DataDir = $dataDir
        Port    = $port
        DSN     = "postgres://postgres@127.0.0.1:$port/postgres?sslmode=disable"
    }
}

function Stop-TempPostgres {
    param($Instance)
    if (-not $Instance) { return }
    $stopArgs = '-D "{0}" -m immediate -w stop' -f $Instance.DataDir
    $stop = Start-Process -FilePath (Join-Path $Instance.BinDir 'pg_ctl.exe') `
        -ArgumentList $stopArgs -PassThru -NoNewWindow
    if (-not $stop.WaitForExit(30000)) {
        Write-Warning "pg_ctl stop timed out, data dir kept: $($Instance.WorkDir)"
        return
    }
    Remove-Item -Recurse -Force $Instance.WorkDir -ErrorAction SilentlyContinue
}

if (-not $env:GOPROXY) {
    $env:GOPROXY = "https://goproxy.cn,direct"
}

$tempPg = $null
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
    Invoke-Step "go build" { go build ./... }

    # 服务托管与平台特定实现必须保持可编译：Linux systemd 与 macOS 回退路径。
    Invoke-Step "cross compile" {
        $previousGoos = $env:GOOS
        $previousGoarch = $env:GOARCH
        try {
            foreach ($target in @(@{ OS = 'linux'; Arch = 'amd64' }, @{ OS = 'darwin'; Arch = 'arm64' })) {
                $env:GOOS = $target.OS
                $env:GOARCH = $target.Arch
                go build ./...
                if ($LASTEXITCODE -ne 0) { throw ("cross build failed: " + $target.OS + "/" + $target.Arch) }
            }
        } finally {
            $env:GOOS = $previousGoos
            $env:GOARCH = $previousGoarch
        }
    }

    Invoke-Step "prepare integration database" {
        if ($env:SKX_TEST_PG_DSN) {
            Write-Host "Using provided SKX_TEST_PG_DSN"
            $script:dbPrepared = $true
            return
        }
        if (-not $RequireIntegration) {
            Write-Host "Integration tests will be skipped; set SKX_TEST_PG_DSN or pass -RequireIntegration"
            return
        }
        $bin = Find-PostgresBin
        if (-not $bin) {
            throw "PostgreSQL binaries not found; install PostgreSQL or provide SKX_TEST_PG_DSN"
        }
        $script:tempPg = Start-TempPostgres -BinDir $bin
        $env:SKX_TEST_PG_DSN = $script:tempPg.DSN
        Write-Host "Temporary PostgreSQL started on loopback port $($script:tempPg.Port)"
        $script:dbPrepared = $true
    }

    Invoke-Step "go test" { go test ./... -count=1 }
    Invoke-Step "integration gate" {
        if ($RequireIntegration -and -not $script:dbPrepared) {
            throw "Integration database is not prepared"
        }
    }
    Invoke-Step "version consistency" {
        $expected = (Get-Content (Join-Path $root "VERSION") -Raw).Trim()
        $actual = (go run . version).Trim()
        if ($actual -ne $expected) {
            throw "Version mismatch: VERSION=$expected engine=$actual"
        }
    }
} finally {
    Stop-TempPostgres $tempPg
    Pop-Location
}

Push-Location (Join-Path $root "dashboard")
try {
    if (-not (Test-Path "node_modules")) {
        Invoke-Step "dashboard deps" { npm ci }
    }
    # API 类型由 OpenAPI 生成，契约变更必须同步提交生成结果。
    Invoke-Step "dashboard openapi types" { npm run openapi:check }
    Invoke-Step "dashboard lint" { npm run lint }
    Invoke-Step "dashboard test" { npm test }
    Invoke-Step "dashboard build" { npm run build }
} finally {
    Pop-Location
}

Write-Host ""
Write-Host "CI checks passed." -ForegroundColor Green
Write-Host "Tip: run scripts/vulncheck.ps1 before release (requires network)."
if (-not $RequireIntegration) {
    Write-Host "Tip: pass -RequireIntegration to provision a temporary PostgreSQL and run integration tests."
}
