#Requires -Version 7.0
<#
.SYNOPSIS
  Skryx single-entry management CLI (Windows first, PowerShell 7+).

.DESCRIPTION
  Single-entry CLI for startup, supervision, build and cleanup.
  All process, environment and log management lives in this script.

.EXAMPLES
  scripts\skx.ps1 check
  scripts\skx.ps1 start
  scripts\skx.ps1 start -Only scanner -Rebuild
  scripts\skx.ps1 start -Dev
  scripts\skx.ps1 status
  scripts\skx.ps1 logs -Name scanner -Tail 100 -Follow
  scripts\skx.ps1 stop
  scripts\skx.ps1 build -Clean
  scripts\skx.ps1 clean -All
  scripts\skx.ps1 watch
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Position = 0)]
    [ValidateSet('check', 'init-db', 'start', 'stop', 'restart', 'status', 'logs', 'build', 'clean', 'watch', 'service', 'backup', 'restore', 'help')]
    [string]$Command = 'help',

    [ValidateSet('all', 'scanner', 'dashboard')]
    [string]$Only = 'all',

    [ValidateSet('install', 'uninstall', 'status')]
    [string]$ServiceAction = 'status',

    [ValidateSet('serve', 'shield', 'all')]
    [string]$Mode = 'all',

    [string]$BackupDir,
    [string]$BackupPath,

    [switch]$Dev,
    [switch]$Rebuild,
    [switch]$NoWatch,
    [switch]$Open,
    [switch]$InstallDeps,
    [switch]$Clean,
    [switch]$All,
    [switch]$Artifacts,
    [switch]$Logs,
    [switch]$Force,

    [ValidateSet('scanner', 'scanner-error', 'dashboard', 'dashboard-error', 'watch', 'watch-error', 'sqlmap')]
    [string]$Name = 'scanner',
    [int]$Tail = 80,
    [switch]$Follow
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = Split-Path -Parent $ScriptDir
$PidDir = Join-Path $Root '.pids'
$LogDir = Join-Path $Root 'logs'
$LogBackupDir = Join-Path $LogDir 'backup'
$EnvFile = Join-Path $Root '.env.local'
$Version = 'dev'
if (Test-Path -LiteralPath (Join-Path $Root 'VERSION')) {
    $Version = (Get-Content -LiteralPath (Join-Path $Root 'VERSION') -Raw).Trim()
}

# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------

function Read-EnvFile {
    $map = @{}
    if (-not (Test-Path -LiteralPath $EnvFile)) { return $map }
    foreach ($line in Get-Content -LiteralPath $EnvFile) {
        $trimmed = $line.Trim()
        if ($trimmed -eq '' -or $trimmed.StartsWith('#')) { continue }
        if ($trimmed.StartsWith('export ')) { $trimmed = $trimmed.Substring(7).Trim() }
        $index = $trimmed.IndexOf('=')
        if ($index -lt 1) { continue }
        $key = $trimmed.Substring(0, $index).Trim()
        if (-not $key) { continue }
        $value = $trimmed.Substring($index + 1).Trim()
        if ($value.Length -ge 2 -and (($value.StartsWith('"') -and $value.EndsWith('"')) -or ($value.StartsWith("'") -and $value.EndsWith("'")))) {
            $value = $value.Substring(1, $value.Length - 2)
        }
        $map[$key] = $value
    }
    return $map
}

$EnvMap = Read-EnvFile

function Get-Setting {
    param([string]$SettingName, [string]$Default)
    $processValue = [Environment]::GetEnvironmentVariable($SettingName)
    if ($processValue) { return $processValue }
    if ($EnvMap.ContainsKey($SettingName) -and $EnvMap[$SettingName]) { return $EnvMap[$SettingName] }
    return $Default
}

$ApiPort = [int](Get-Setting 'SCANNER_API_PORT' '8082')
$ProxyPort = [int](Get-Setting 'SCANNER_PROXY_PORT' '8083')
$DashboardPort = [int](Get-Setting 'DASHBOARD_PORT' '4000')
$SqlmapPort = [int](Get-Setting 'SQLMAP_API_PORT' '8775')
$BindHost = Get-Setting 'BIND_HOST' '127.0.0.1'
$UiPort = if ($Dev) { $DashboardPort } else { $ApiPort }
$PgHost = Get-Setting 'PG_HOST' 'localhost'
$PgPort = [int](Get-Setting 'PG_PORT' '5432')
$PgUser = Get-Setting 'PG_USER' 'postgres'
$PgDb = Get-Setting 'PG_DB' 'skryx'
$PgPassword = Get-Setting 'SKX_PG_PASSWORD' (Get-Setting 'PG_PASSWORD' '')

$GoMin = @{ Major = 1; Minor = 26 }
$NodeMin = @{ Major = 18; Minor = 0 }
$PythonMin = @{ Major = 3; Minor = 8 }

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

function Write-Info { param([string]$Message) Write-Host ("[INFO]  " + $Message) -ForegroundColor Cyan }
function Write-Ok { param([string]$Message) Write-Host ("[OK]    " + $Message) -ForegroundColor Green }
function Write-Warn { param([string]$Message) Write-Host ("[WARN]  " + $Message) -ForegroundColor Yellow }
function Write-Err { param([string]$Message) Write-Host ("[ERROR] " + $Message) -ForegroundColor Red }

function Ensure-Dirs {
    foreach ($dir in @($PidDir, $LogDir, $LogBackupDir)) {
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
        }
    }
}

# ---------------------------------------------------------------------------
# Process and port primitives
# ---------------------------------------------------------------------------

function Test-Port {
    param([int]$Port)
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $task = $client.ConnectAsync('127.0.0.1', $Port)
        if (-not $task.Wait(400)) { return $false }
        return $client.Connected
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

function Wait-Port {
    param([int]$Port, [int]$TimeoutSeconds)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Port $Port) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Wait-PortGone {
    param([int]$Port, [int]$TimeoutSeconds)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (-not (Test-Port $Port)) { return $true }
        Start-Sleep -Milliseconds 300
    }
    return -not (Test-Port $Port)
}

function Get-HealthStatus {
    param([int]$Port)
    try {
        $response = Invoke-WebRequest -Uri ("http://127.0.0.1:" + $Port + "/health") -TimeoutSec 5 -SkipHttpErrorCheck
        return [string]$response.StatusCode
    } catch {
        return 'FAIL'
    }
}

function Get-ToolVersion {
    param([string]$Executable, [string[]]$VersionArgs = @('--version'))
    if (-not (Get-Command $Executable -ErrorAction SilentlyContinue)) { return $null }
    try {
        $raw = (& $Executable @VersionArgs 2>&1 | Select-Object -First 1 | Out-String).Trim()
    } catch {
        return $null
    }
    if ($raw -match '(\d+)\.(\d+)') {
        return [pscustomobject]@{ Raw = $raw; Major = [int]$Matches[1]; Minor = [int]$Matches[2] }
    }
    return [pscustomobject]@{ Raw = $raw; Major = 0; Minor = 0 }
}

function Test-VersionAtLeast {
    param($Actual, $Minimum)
    if (-not $Actual) { return $false }
    if ($Actual.Major -gt $Minimum.Major) { return $true }
    if ($Actual.Major -lt $Minimum.Major) { return $false }
    return $Actual.Minor -ge $Minimum.Minor
}

# ---------------------------------------------------------------------------
# PID records: store pid, tag and start time to survive PID reuse
# ---------------------------------------------------------------------------

function Save-PidRecord {
    param([string]$Tag, [System.Diagnostics.Process]$Process)
    $record = [ordered]@{
        pid        = $Process.Id
        name       = $Tag
        started_at = $Process.StartTime.ToUniversalTime().ToString('o')
    }
    $record | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $PidDir ($Tag + '.pid')) -Encoding utf8
}

function Read-PidRecord {
    param([string]$Tag)
    $path = Join-Path $PidDir ($Tag + '.pid')
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $raw = (Get-Content -LiteralPath $path -Raw).Trim()
    if (-not $raw) { return $null }
    try {
        $parsed = $raw | ConvertFrom-Json
        if ($parsed -is [int] -or $parsed -is [long] -or $parsed -is [string]) {
            return [pscustomobject]@{ pid = [int]$parsed; name = $Tag; started_at = $null }
        }
        if ($parsed.pid) { return $parsed }
    } catch {
        # fall through to legacy plain-number parsing
    }
    if ($raw -match '(\d+)') {
        return [pscustomobject]@{ pid = [int]$Matches[1]; name = $Tag; started_at = $null }
    }
    return $null
}

function Test-RecordedProcess {
    param($Record)
    if (-not $Record -or -not $Record.pid) { return $false }
    $process = Get-Process -Id ([int]$Record.pid) -ErrorAction SilentlyContinue
    if (-not $process) { return $false }
    # Legacy PID files only contain a number; existence is the best available signal.
    if (-not $Record.started_at) { return $true }
    try {
        $actual = $process.StartTime.ToUniversalTime()
        # PowerShell 7 的 ConvertFrom-Json 会把 ISO 时间解析成 DateTime，直接 Parse 会按本地时区二次换算导致误判为过期
        $expected = if ($Record.started_at -is [datetime]) {
            $Record.started_at.ToUniversalTime()
        } else {
            [datetime]::Parse($Record.started_at).ToUniversalTime()
        }
        return [math]::Abs(($actual - $expected).TotalSeconds) -le 15
    } catch {
        return $false
    }
}

function Save-PidByPort {
    param([string]$Tag, [int]$Port)
    $owners = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty OwningProcess -Unique
    if (-not $owners) { return }
    $process = Get-Process -Id ($owners | Select-Object -First 1) -ErrorAction SilentlyContinue
    if ($process) { Save-PidRecord -Tag $Tag -Process $process }
}

function Stop-ManagedProcess {
    param([string]$Tag, [string]$Label, [switch]$KeepTree)
    $path = Join-Path $PidDir ($Tag + '.pid')
    $record = Read-PidRecord -Tag $Tag
    if (-not $record) {
        Write-Info ($Label + ' has no PID record')
        return
    }
    if (-not (Test-RecordedProcess -Record $record)) {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        Write-Info ($Label + ' is not running (stale PID record removed)')
        return
    }
    Write-Info ('Stopping ' + $Label + ' (PID ' + $record.pid + ') ...')
    if ($IsWindows) {
        if ($KeepTree) {
            Stop-Process -Id $record.pid -Force -ErrorAction SilentlyContinue
        } else {
            & taskkill /PID $record.pid /T /F | Out-Null
        }
    } else {
        Stop-Process -Id $record.pid -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    Write-Ok ($Label + ' stopped')
}

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

function Rotate-Log {
    param([string]$FileName)
    $path = Join-Path $LogDir $FileName
    if (-not (Test-Path -LiteralPath $path)) { return }
    $size = (Get-Item -LiteralPath $path).Length
    if ($size -lt 50MB) { return }
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $base = [System.IO.Path]::GetFileNameWithoutExtension($FileName)
    $ext = [System.IO.Path]::GetExtension($FileName)
    $target = Join-Path $LogBackupDir ($base + '_' + $stamp + $ext)
    Move-Item -LiteralPath $path -Destination $target -Force
    Write-Info ('Rotated ' + $FileName + ' to ' + $target)
}

function Start-ManagedConsole {
    param([string]$Tag, [string]$WorkingDirectory, [string]$CommandLine, [string[]]$Arguments, [string]$FileName)
    Rotate-Log $FileName
    Rotate-Log ([System.IO.Path]::GetFileNameWithoutExtension($FileName) + '-error.log')
    $stdout = Join-Path $LogDir $FileName
    $stderr = Join-Path $LogDir ([System.IO.Path]::GetFileNameWithoutExtension($FileName) + '-error.log')
    $process = Start-Process -FilePath $CommandLine -ArgumentList $Arguments -WorkingDirectory $WorkingDirectory `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -WindowStyle Hidden -PassThru
    Save-PidRecord -Tag $Tag -Process $process
    return $process
}

function Show-Log {
    param([string]$LogName, [int]$Lines, [switch]$Wait)
    $map = @{
        'scanner'         = 'scanner.log'
        'scanner-error'   = 'scanner-error.log'
        'dashboard'       = 'dashboard.log'
        'dashboard-error' = 'dashboard-error.log'
        'watch'           = 'watch.log'
        'watch-error'     = 'watch-error.log'
        'sqlmap'          = 'scanner.log'
    }
    $fileName = $map[$LogName]
    $path = Join-Path $LogDir $fileName
    if (-not (Test-Path -LiteralPath $path)) {
        throw ('Log file not found: ' + $path)
    }
    if ($Wait) {
        Write-Info ('Tailing ' + $path + ' (Ctrl+C to exit)')
        Get-Content -LiteralPath $path -Tail $Lines -Wait
    } else {
        Get-Content -LiteralPath $path -Tail $Lines
    }
}

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

function Build-Go {
    Write-Info 'Building Go control plane ...'
    $engineDir = Join-Path $Root 'scanner-engine'
    $exe = Join-Path $engineDir 'scanner.exe'
    $dashboardDist = Join-Path $Root 'dashboard\dist'
    if (-not (Test-Path -LiteralPath (Join-Path $dashboardDist 'index.html'))) {
        Build-Dashboard
    }
    $webuiDist = Join-Path $engineDir 'internal\webui\dist'
    if (Test-Path -LiteralPath $webuiDist) {
        Remove-Item -LiteralPath $webuiDist -Recurse -Force
    }
    New-Item -ItemType Directory -Path $webuiDist -Force | Out-Null
    Copy-Item -Path (Join-Path $dashboardDist '*') -Destination $webuiDist -Recurse -Force
    if ($Clean -and (Test-Path -LiteralPath $exe)) {
        Remove-Item -LiteralPath $exe -Force
    }
    $previousGoArch = $env:GOARCH
    try {
        $env:GOARCH = 'amd64'
        Push-Location $engineDir
        try {
            & go build -ldflags ('-X skryx/scanner/internal/version.Value=' + $Version) -o scanner.exe ./cmd/skryx
            if ($LASTEXITCODE -ne 0) { throw 'go build failed' }
        } finally {
            Pop-Location
        }
    } finally {
        if ($null -eq $previousGoArch) {
            Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
        } else {
            $env:GOARCH = $previousGoArch
        }
    }
    Write-Ok ('Scanner built: ' + $exe)
}

function Build-Dashboard {
    Write-Info 'Building React dashboard ...'
    $dashboardDir = Join-Path $Root 'dashboard'
    if (-not (Test-Path -LiteralPath (Join-Path $dashboardDir 'node_modules'))) {
        if (-not $InstallDeps) {
            throw 'dashboard dependencies missing; rerun with -InstallDeps to run npm ci'
        }
        Push-Location $dashboardDir
        try {
            & npm ci
            if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }
        } finally {
            Pop-Location
        }
    }
    Push-Location $dashboardDir
    try {
        if ($Clean -and (Test-Path -LiteralPath 'dist')) {
            Remove-Item -LiteralPath 'dist' -Recurse -Force
        }
        & npm run build
        if ($LASTEXITCODE -ne 0) { throw 'npm run build failed' }
    } finally {
        Pop-Location
    }
    Write-Ok 'Dashboard build complete'
}

# ---------------------------------------------------------------------------
# Service lifecycle
# ---------------------------------------------------------------------------

function Start-Postgres {
    if (Test-Port $PgPort) {
        Write-Ok ('PostgreSQL reachable on port ' + $PgPort)
        return
    }
    if (-not $IsWindows) {
        Write-Warn ('PostgreSQL is not listening on ' + $PgPort + '; start it with your service manager')
        return
    }
    $service = Get-Service -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^postgresql' } | Select-Object -First 1
    if (-not $service) {
        Write-Warn 'No PostgreSQL Windows service found; start PostgreSQL manually'
        return
    }
    if ($service.Status -ne 'Running') {
        Write-Info ('Starting Windows service ' + $service.Name + ' ...')
        try {
            Start-Service -Name $service.Name
        } catch {
            Write-Warn ('Failed to start ' + $service.Name + ': ' + $_.Exception.Message)
        }
    }
    if (-not (Wait-Port $PgPort 30)) {
        Write-Warn ('PostgreSQL did not become ready on port ' + $PgPort)
    } else {
        Write-Ok ('PostgreSQL ready on port ' + $PgPort)
    }
}

function Start-Scanner {
    if (Test-Port $ApiPort) {
        Write-Warn ('Port ' + $ApiPort + ' already in use; adopting existing scanner process')
        Save-PidByPort -Tag 'scanner' -Port $ApiPort
        return
    }
    $engineDir = Join-Path $Root 'scanner-engine'
    $exe = Join-Path $engineDir 'scanner.exe'
    if ($Rebuild -or -not (Test-Path -LiteralPath $exe)) {
        Build-Go
    }
    Write-Info 'Applying database migrations ...'
    Push-Location $engineDir
    try {
        & $exe migrate
        if ($LASTEXITCODE -ne 0) { throw 'database migration failed; run scripts\skx.ps1 init-db if the database is missing' }
    } finally {
        Pop-Location
    }
    Write-Info 'Launching control plane ...'
    $arguments = @('serve', '--bind-host', $BindHost, '--api-port', [string]$ApiPort, '--proxy-port', [string]$ProxyPort)
    [void](Start-ManagedConsole -Tag 'scanner' -WorkingDirectory $engineDir -CommandLine $exe -Arguments $arguments -FileName 'scanner.log')
}

function Start-Dashboard {
    if (-not $Dev) {
        Write-Info ('Dashboard is embedded in serve; access http://localhost:' + $ApiPort)
        return
    }
    if (Test-Port $DashboardPort) {
        Write-Warn ('Port ' + $DashboardPort + ' already in use; adopting existing dashboard process')
        Save-PidByPort -Tag 'dashboard' -Port $DashboardPort
        return
    }
    $dashboardDir = Join-Path $Root 'dashboard'
    if (-not (Test-Path -LiteralPath (Join-Path $dashboardDir 'node_modules'))) {
        throw 'dashboard dependencies missing; run: scripts\skx.ps1 build -InstallDeps'
    }
    Write-Info ('Launching dashboard dev server on port ' + $DashboardPort + ' ...')
    $commandLine = '/d /s /c "npm run dev -- --port ' + $DashboardPort + ' --strictPort"'
    Rotate-Log 'dashboard.log'
    $stdout = Join-Path $LogDir 'dashboard.log'
    $stderr = Join-Path $LogDir 'dashboard-error.log'
    $process = Start-Process -FilePath 'cmd.exe' -ArgumentList $commandLine -WorkingDirectory $dashboardDir `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -WindowStyle Hidden -PassThru
    Save-PidRecord -Tag 'dashboard' -Process $process
}

function Test-WatchRunning {
    $record = Read-PidRecord -Tag 'watch'
    return (Test-RecordedProcess -Record $record)
}

function Start-Watch {
    if (Test-WatchRunning) {
        Write-Info 'Watch process already running'
        return
    }
    Write-Info 'Launching watch process (auto-restart supervision) ...'
    Rotate-Log 'watch.log'
    $hostExe = (Get-Process -Id $PID).Path
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, 'watch')
    if ($Dev) { $arguments += '-Dev' }
    $stdout = Join-Path $LogDir 'watch.log'
    $stderr = Join-Path $LogDir 'watch-error.log'
    $process = Start-Process -FilePath $hostExe -ArgumentList $arguments -WorkingDirectory $Root `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -WindowStyle Hidden -PassThru
    Save-PidRecord -Tag 'watch' -Process $process
    Write-Ok 'Watch launched (checks every 30s)'
}

function Start-AppServices {
    if (-not $Dev -and $Only -eq 'dashboard') {
        Write-Warn 'Dashboard is embedded in serve; use -Only scanner or pass -Dev for the Vite dev server'
    }
    if ($Only -eq 'all' -or $Only -eq 'scanner') { Start-Scanner }
    if ($Dev -and ($Only -eq 'all' -or $Only -eq 'dashboard')) { Start-Dashboard }

    if ($Only -eq 'all' -or $Only -eq 'scanner') {
        if (-not (Wait-Port $ApiPort 60)) {
            Write-Err 'Scanner startup timeout; check logs: logs\scanner.log'
        } else {
            Write-Ok ('Scanner ready (API ' + $ApiPort + ', proxy ' + $ProxyPort + ')')
        }
    }
    if ($Dev -and ($Only -eq 'all' -or $Only -eq 'dashboard')) {
        if (-not (Wait-Port $DashboardPort 60)) {
            Write-Err 'Dashboard startup timeout; check logs: logs\dashboard.log'
        } else {
            Write-Ok ('Dashboard ready on port ' + $DashboardPort)
        }
    }
}

function Show-AccessInfo {
    $health = Get-HealthStatus -Port $ApiPort
    Write-Host ''
    Write-Host 'Access URLs:' -ForegroundColor Cyan
    Write-Host ('  Scanner API:      http://localhost:' + $ApiPort)
    Write-Host ('  Scanner Proxy:    http://localhost:' + $ProxyPort)
    Write-Host ('  Dashboard:        http://localhost:' + $UiPort)
    Write-Host ('  SQLMap API:       http://localhost:' + $SqlmapPort + ' (managed by scanner)')
    Write-Host ('  Health:           ' + $health)
    Write-Host ('  Logs:             ' + $LogDir)
    Write-Host ('  PIDs:             ' + $PidDir)
}

# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

function Invoke-Check {
    $failed = $false
    Write-Host 'Environment check' -ForegroundColor Cyan

    $go = Get-ToolVersion -Executable 'go' -VersionArgs @('version')
    if (Test-VersionAtLeast $go $GoMin) {
        Write-Ok ('Go ' + $go.Raw)
    } else {
        Write-Err ('Go ' + $GoMin.Major + '.' + $GoMin.Minor + '+ required; found: ' + ($(if ($go) { $go.Raw } else { 'not installed' })))
        $failed = $true
    }

    $node = Get-ToolVersion 'node'
    if (Test-VersionAtLeast $node $NodeMin) {
        Write-Ok ('Node.js ' + $node.Raw)
    } else {
        Write-Err ('Node.js ' + $NodeMin.Major + '.' + $NodeMin.Minor + '+ required; found: ' + ($(if ($node) { $node.Raw } else { 'not installed' })))
        $failed = $true
    }

    if (Get-Command npm -ErrorAction SilentlyContinue) {
        Write-Ok ('npm ' + ((& npm --version) | Out-String).Trim())
    } else {
        Write-Err 'npm not found'
        $failed = $true
    }

    $python = Get-ToolVersion 'python'
    if (Test-VersionAtLeast $python $PythonMin) {
        Write-Ok ('Python ' + $python.Raw + ' (sqlmap subprocess)')
    } else {
        Write-Warn 'Python 3.8+ not found; SQLMap features will be unavailable'
    }

    if (Test-Path -LiteralPath $EnvFile) {
        Write-Ok '.env.local present'
    } else {
        Write-Err '.env.local missing; copy .env.example and configure PG_PASSWORD'
        $failed = $true
    }
    if ($PgPassword) {
        Write-Ok 'PG_PASSWORD configured'
    } else {
        Write-Err 'PG_PASSWORD missing in .env.local or process environment'
        $failed = $true
    }

    if (Test-Port $PgPort) {
        Write-Ok ('PostgreSQL reachable on ' + $PgPort)
    } else {
        Write-Warn ('PostgreSQL not listening on ' + $PgPort)
    }

    $engineDir = Join-Path $Root 'scanner-engine'
    foreach ($tool in @('nuclei.exe', 'katana.exe')) {
        $path = Join-Path $engineDir ('bin\' + $tool)
        if (Test-Path -LiteralPath $path) {
            Write-Ok ('bin\' + $tool + ' present')
        } else {
            Write-Warn ('bin\' + $tool + ' missing; external scanning degraded')
        }
    }
    $templates = Join-Path $engineDir 'templates\custom'
    if (Test-Path -LiteralPath $templates) {
        Write-Ok 'templates\custom present'
    } else {
        Write-Warn 'templates\custom missing'
    }

    if (Test-Path -LiteralPath (Join-Path $Root 'dashboard\node_modules')) {
        Write-Ok 'dashboard node_modules present'
    } else {
        Write-Warn 'dashboard node_modules missing; run build -InstallDeps'
    }

    foreach ($port in @($ApiPort, $ProxyPort, $UiPort) | Select-Object -Unique) {
        if (Test-Port $port) {
            Write-Warn ('Port ' + $port + ' is currently in use')
        }
    }

    if ($failed) {
        throw 'Environment check failed'
    }
    Write-Ok 'Environment check passed'
}

function Invoke-InitDb {
    if (-not $PgPassword) { throw 'PG_PASSWORD is not configured' }
    if ($PgDb -notmatch '^[A-Za-z0-9_]+$') { throw ('Invalid database name: ' + $PgDb) }

    $psql = Get-Command psql -ErrorAction SilentlyContinue
    if (-not $psql) {
        $candidates = @('C:\Program Files\PostgreSQL', 'D:\Deps\PostgreSQL', 'D:\PostgreSQL')
        foreach ($base in $candidates) {
            if (-not (Test-Path -LiteralPath $base)) { continue }
            $found = Get-ChildItem -LiteralPath $base -Directory |
                Sort-Object Name -Descending |
                ForEach-Object { Join-Path $_.FullName 'bin\psql.exe' } |
                Where-Object { Test-Path -LiteralPath $_ } |
                Select-Object -First 1
            if ($found) { $psql = Get-Item -LiteralPath $found; break }
        }
    }
    if (-not $psql) { throw 'psql not found; install PostgreSQL client tools' }

    $previous = $env:PGPASSWORD
    try {
        $env:PGPASSWORD = $PgPassword
        $exists = (& $psql.Source -U $PgUser -h $PgHost -p $PgPort -d postgres -tAc ("SELECT 1 FROM pg_database WHERE datname='" + $PgDb + "'") | Out-String).Trim()
        if ($exists -eq '1') {
            Write-Ok ('Database ' + $PgDb + ' already exists')
        } else {
            & $psql.Source -U $PgUser -h $PgHost -p $PgPort -d postgres -c ('CREATE DATABASE "' + $PgDb + '"')
            if ($LASTEXITCODE -ne 0) { throw 'CREATE DATABASE failed' }
            Write-Ok ('Database ' + $PgDb + ' created')
        }
    } finally {
        if ($null -eq $previous) {
            Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
        } else {
            $env:PGPASSWORD = $previous
        }
    }
    Write-Info 'scanner schema and tables are applied automatically on engine start'
}

function Invoke-Start {
    Ensure-Dirs
    Write-Host ('Skryx ' + $Version + ' startup') -ForegroundColor Cyan
    Start-Postgres
    Start-AppServices
    if ($Only -eq 'all' -and -not $NoWatch) { Start-Watch }
    Show-AccessInfo
    if ($Open) {
        Start-Process ('http://localhost:' + $UiPort)
    }
}

function Invoke-Stop {
    Ensure-Dirs
    Stop-ManagedProcess -Tag 'watch' -Label 'Watch process' -KeepTree
    Stop-ManagedProcess -Tag 'dashboard' -Label 'Dashboard'
    Stop-ManagedProcess -Tag 'scanner' -Label 'Scanner engine'
    [void](Wait-PortGone $ApiPort 10)
    Write-Ok 'Application services stopped'
    Write-Info 'PostgreSQL is a system service and was not stopped'
}

function Invoke-Restart {
    Invoke-Stop
    Start-Sleep -Seconds 2
    Invoke-Start
}

function Invoke-Status {
    Write-Host 'Service status' -ForegroundColor Cyan
    $rows = @(
        @{ Name = 'PostgreSQL'; Port = $PgPort; Health = '-' },
        @{ Name = 'Scanner API'; Port = $ApiPort; Health = (Get-HealthStatus -Port $ApiPort) },
        @{ Name = 'Scanner proxy'; Port = $ProxyPort; Health = '-' },
        @{ Name = 'SQLMap API'; Port = $SqlmapPort; Health = '-' },
        @{ Name = 'Dashboard'; Port = $UiPort; Health = '-' }
    )
    foreach ($row in $rows) {
        $listen = if (Test-Port $row.Port) { 'YES' } else { 'NO' }
        Write-Host ('  {0,-16} {1,-6} listen={2,-4} health={3}' -f $row.Name, $row.Port, $listen, $row.Health)
    }
    Write-Host ''
    Write-Host ('  Watch process:   ' + $(if (Test-WatchRunning) { 'RUNNING' } else { 'STOPPED' }))
    $records = Get-ChildItem -LiteralPath $PidDir -Filter '*.pid' -ErrorAction SilentlyContinue
    if ($records) {
        foreach ($file in $records) {
            $record = Read-PidRecord -Tag ([System.IO.Path]::GetFileNameWithoutExtension($file.Name))
            if ($record) {
                $alive = if (Test-RecordedProcess -Record $record) { 'alive' } else { 'stale' }
                Write-Host ('  ' + $record.name + '.pid = ' + $record.pid + ' (' + $alive + ')')
            }
        }
    } else {
        Write-Host '  No PID records'
    }
}

function Invoke-Build {
    Ensure-Dirs
    if ($Only -eq 'all' -or $Only -eq 'dashboard') { Build-Dashboard }
    if ($Only -eq 'all' -or $Only -eq 'scanner') { Build-Go }
    Write-Ok ('Build finished (version ' + $Version + ')')
}

function Invoke-Clean {
    $cleanArtifacts = $Artifacts -or $All
    $cleanLogs = $Logs -or $All
    if (-not $cleanArtifacts -and -not $cleanLogs) {
        throw 'Specify -Artifacts, -Logs or -All'
    }
    $active = @($ApiPort, $UiPort) | Select-Object -Unique | Where-Object { Test-Port $_ }
    if ($All -and $active.Count -gt 0 -and -not $Force) {
        throw 'Services are still running; stop them first or pass -Force'
    }
    Ensure-Dirs
    if ($cleanArtifacts) {
        $exe = Join-Path $Root 'scanner-engine\scanner.exe'
        if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force }
        $dist = Join-Path $Root 'dashboard\dist'
        if (Test-Path -LiteralPath $dist) { Remove-Item -LiteralPath $dist -Recurse -Force }
        Write-Ok 'Build artifacts removed'
    }
    if ($cleanLogs) {
        $logs = Get-ChildItem -LiteralPath $LogDir -Filter '*.log' -File -ErrorAction SilentlyContinue
        if ($logs) {
            $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
            foreach ($file in $logs) {
                Move-Item -LiteralPath $file.FullName -Destination (Join-Path $LogBackupDir ($file.BaseName + '_' + $stamp + $file.Extension)) -Force
            }
            Write-Ok 'Logs archived to logs\backup'
        } else {
            Write-Info 'No log files to archive'
        }
    }
    if ($All) {
        $records = Get-ChildItem -LiteralPath $PidDir -Filter '*.pid' -File -ErrorAction SilentlyContinue
        foreach ($file in $records) { Remove-Item -LiteralPath $file.FullName -Force }
        Write-Ok 'PID records cleared'
    }
}

# ---------------------------------------------------------------------------
# System service / backup / restore
# ---------------------------------------------------------------------------

function Get-ScannerExe {
    $exe = Join-Path $Root 'scanner-engine\scanner.exe'
    if (-not (Test-Path -LiteralPath $exe)) {
        throw 'scanner.exe 不存在，请先执行 skx.ps1 build -Only scanner'
    }
    return $exe
}

function Invoke-Service {
    $exe = Get-ScannerExe
    if ($ServiceAction -eq 'status') {
        & $exe service status
        if ($LASTEXITCODE -ne 0) { throw '查询服务状态失败' }
        return
    }
    $modes = if ($Mode -eq 'all') { @('serve', 'shield') } else { @($Mode) }
    foreach ($mode in $modes) {
        if ($WhatIfPreference) {
            Write-Info ('[WhatIf] 将执行: scanner.exe service ' + $ServiceAction + ' ' + $mode)
            continue
        }
        & $exe service $ServiceAction $mode
        if ($LASTEXITCODE -ne 0) {
            throw ('服务操作失败: ' + $ServiceAction + ' ' + $mode + '（install/uninstall 需要管理员权限）')
        }
    }
    if (-not $WhatIfPreference) {
        Write-Ok ('服务操作完成: ' + $ServiceAction)
        if ($ServiceAction -eq 'install') {
            Write-Info '服务已注册为自动启动；日志写入 scanner-engine\logs\service-<mode>.log'
        }
    }
}

function Get-EvidenceDir {
    $value = Get-Setting 'EVIDENCE_DIR' './data/evidence'
    if ([System.IO.Path]::IsPathRooted($value)) { return [System.IO.Path]::GetFullPath($value) }
    return [System.IO.Path]::GetFullPath((Join-Path (Join-Path $Root 'scanner-engine') $value))
}

function Get-PostgresTool {
    param([string]$ToolName)
    $command = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    $service = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^postgresql' } | Select-Object -First 1
    if ($service -and $service.PathName -match '"([^"]*pg_ctl\.exe)"') {
        $candidate = Join-Path (Split-Path -Parent $Matches[1]) ($ToolName + '.exe')
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    foreach ($rootDir in @('C:\Program Files\PostgreSQL', 'D:\Deps\PostgreSQL', 'D:\PostgreSQL')) {
        if (-not (Test-Path -LiteralPath $rootDir)) { continue }
        $candidate = Get-ChildItem -LiteralPath $rootDir -Directory |
            Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName ('bin\' + $ToolName + '.exe') } |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if ($candidate) { return $candidate }
    }
    return $null
}

function Invoke-Backup {
    $targetRoot = if ($BackupDir) { $BackupDir } else { Join-Path $Root 'backups' }
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $target = Join-Path $targetRoot $stamp
    $evidenceDir = Get-EvidenceDir
    if ($WhatIfPreference) {
        Write-Info ('[WhatIf] 备份目录: ' + $target)
        Write-Info ('[WhatIf] 数据库: ' + $PgHost + ':' + $PgPort + '/' + $PgDb + ' -> database.dump')
        Write-Info ('[WhatIf] 证据目录: ' + $evidenceDir + ' -> evidence.zip')
        Write-Info '[WhatIf] 生成 snapshot.json 与 SHA256SUMS'
        return
    }
    $pgDump = Get-PostgresTool 'pg_dump'
    if (-not $pgDump) { throw '未找到 pg_dump，请安装 PostgreSQL 客户端工具或加入 PATH' }
    New-Item -ItemType Directory -Path $target -Force | Out-Null

    $env:PGPASSWORD = $PgPassword
    try {
        & $pgDump -h $PgHost -p $PgPort -U $PgUser -d $PgDb -Fc -f (Join-Path $target 'database.dump')
        if ($LASTEXITCODE -ne 0) { throw ('pg_dump 失败，退出码 ' + $LASTEXITCODE) }
    } finally {
        Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
    }

    if ((Test-Path -LiteralPath $evidenceDir) -and (Get-ChildItem -LiteralPath $evidenceDir -File -Recurse -ErrorAction SilentlyContinue)) {
        Compress-Archive -Path (Join-Path $evidenceDir '*') -DestinationPath (Join-Path $target 'evidence.zip') -Force
    } else {
        Write-Warn '证据目录不存在或为空，跳过证据打包'
    }

    $configFile = Join-Path $Root 'scanner-engine\config.yaml'
    if (Test-Path -LiteralPath $configFile) {
        Copy-Item -LiteralPath $configFile -Destination (Join-Path $target 'config.yaml')
    }
    $versionFile = Join-Path $Root 'VERSION'
    if (Test-Path -LiteralPath $versionFile) {
        Copy-Item -LiteralPath $versionFile -Destination (Join-Path $target 'VERSION')
    }

    # 只记录脱敏摘要，不复制 .env.local、私钥与令牌。
    [ordered]@{
        version         = $Version
        created_at      = (Get-Date).ToString('o')
        database        = [ordered]@{ host = $PgHost; port = $PgPort; user = $PgUser; dbname = $PgDb }
        evidence_dir    = $evidenceDir
        shield_http     = Get-Setting 'SHIELD_HTTP_ADDR' '127.0.0.1:8088'
        shield_https    = Get-Setting 'SHIELD_HTTPS_ADDR' '127.0.0.1:8443'
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $target 'snapshot.json') -Encoding utf8

    $manifest = Get-ChildItem -LiteralPath $target -File |
        Where-Object { $_.Name -ne 'SHA256SUMS' } |
        Sort-Object Name |
        ForEach-Object { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower() + '  ' + $_.Name }
    $manifest | Set-Content -LiteralPath (Join-Path $target 'SHA256SUMS') -Encoding ascii

    Write-Ok ('备份完成: ' + $target)
    Write-Warn '备份包含数据库与证据正文，必须存放在加密卷；私钥与令牌请单独安全备份'
}

function Test-BackupManifest {
    param([string]$Source)
    $manifestPath = Join-Path $Source 'SHA256SUMS'
    if (-not (Test-Path -LiteralPath $manifestPath)) { throw '备份缺少 SHA256SUMS，拒绝恢复' }
    foreach ($line in Get-Content -LiteralPath $manifestPath) {
        if ($line -notmatch '^([0-9a-f]{64})\s+(.+)$') { throw ('清单行格式不合法: ' + $line) }
        $expected = $Matches[1]
        $name = $Matches[2]
        $file = Join-Path $Source $name
        if (-not (Test-Path -LiteralPath $file)) { throw ('备份文件缺失: ' + $name) }
        $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $expected) { throw ('哈希校验失败: ' + $name) }
    }
    Write-Ok '备份清单校验通过'
}

function Invoke-Restore {
    if (-not $BackupPath) { throw '请用 -BackupPath 指定备份目录' }
    if (-not $Force) { throw '恢复会覆盖数据库与证据目录，必须显式传入 -Force' }
    $source = (Resolve-Path -LiteralPath $BackupPath).Path
    $dumpFile = Join-Path $source 'database.dump'
    if (-not (Test-Path -LiteralPath $dumpFile)) { throw '备份缺少 database.dump' }

    if ($WhatIfPreference) {
        Write-Info ('[WhatIf] 校验清单: ' + (Join-Path $source 'SHA256SUMS'))
        Write-Info ('[WhatIf] pg_restore --clean 到 ' + $PgHost + ':' + $PgPort + '/' + $PgDb)
        Write-Info ('[WhatIf] 解压 evidence.zip 到 ' + (Get-EvidenceDir))
        return
    }

    Test-BackupManifest -Source $source

    $runningServices = Get-Service -Name 'SkryxServe', 'SkryxShield' -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -eq 'Running' }
    if ($runningServices) {
        throw ('请先停止服务: ' + (($runningServices | ForEach-Object { $_.Name }) -join ', '))
    }
    $shieldAddr = Get-Setting 'SHIELD_HTTP_ADDR' '127.0.0.1:8088'
    $shieldPort = 8088
    if ($shieldAddr -match ':(\d+)$') { $shieldPort = [int]$Matches[1] }
    foreach ($port in @($ApiPort, $shieldPort)) {
        if (Test-Port $port) { throw ('端口 ' + $port + ' 仍在监听，请先停止 serve/shield') }
    }

    $pgRestore = Get-PostgresTool 'pg_restore'
    if (-not $pgRestore) { throw '未找到 pg_restore，请安装 PostgreSQL 客户端工具或加入 PATH' }
    $env:PGPASSWORD = $PgPassword
    try {
        & $pgRestore -h $PgHost -p $PgPort -U $PgUser -d $PgDb --clean --if-exists --no-owner $dumpFile
        if ($LASTEXITCODE -ne 0) { throw ('pg_restore 失败，退出码 ' + $LASTEXITCODE) }
    } finally {
        Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
    }

    $evidenceZip = Join-Path $source 'evidence.zip'
    if (Test-Path -LiteralPath $evidenceZip) {
        $evidenceDir = Get-EvidenceDir
        New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null
        Expand-Archive -LiteralPath $evidenceZip -DestinationPath $evidenceDir -Force
        Write-Ok ('证据已恢复到 ' + $evidenceDir)
    } else {
        Write-Warn '备份不含 evidence.zip，跳过证据恢复'
    }

    Write-Ok '恢复完成；请先用 skx.ps1 check 与 scanner.exe migrate 校验后再启动服务'
    Write-Info 'config.yaml 未覆盖，参考备份目录中的副本人工核对'
}

function Invoke-Watch {
    Ensure-Dirs
    Save-PidRecord -Tag 'watch' -Process (Get-Process -Id $PID)
    Write-Host ('Skryx Watch ' + $Version + ' started (interval 30s)') -ForegroundColor Cyan
    Write-Host ('  Scanner port ' + $ApiPort + ', dashboard port ' + $UiPort)
    while ($true) {
        $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        if (-not (Test-Port $ApiPort)) {
            Write-Warn ('[' + $stamp + '] Scanner is down; restarting')
            try { Start-Scanner } catch { Write-Err ('Scanner restart failed: ' + $_.Exception.Message) }
        }
        if ($Dev -and -not (Test-Port $DashboardPort)) {
            Write-Warn ('[' + $stamp + '] Dashboard is down; restarting')
            try { Start-Dashboard } catch { Write-Err ('Dashboard restart failed: ' + $_.Exception.Message) }
        }
        if (-not (Test-Port $PgPort)) {
            Write-Warn ('[' + $stamp + '] PostgreSQL is down (system service, manual action required)')
        }
        Start-Sleep -Seconds 30
    }
}

function Show-Help {
    Write-Host 'Skryx management CLI' -ForegroundColor Cyan
    Write-Host ''
    Write-Host '  skx.ps1 check                          Verify tools, env and ports'
    Write-Host '  skx.ps1 init-db                        Create the PostgreSQL database'
    Write-Host '  skx.ps1 start [-Only all|scanner|dashboard] [-Dev] [-Rebuild] [-NoWatch] [-Open]'
    Write-Host '  skx.ps1 stop                           Stop watch, dashboard and scanner'
    Write-Host '  skx.ps1 restart                        Stop then start all services'
    Write-Host '  skx.ps1 status                         Show ports, health and PID records'
    Write-Host '  skx.ps1 logs -Name scanner|dashboard|watch [-Tail 80] [-Follow]'
    Write-Host '  skx.ps1 build [-Only ...] [-Clean] [-InstallDeps]'
    Write-Host '  skx.ps1 clean -Artifacts|-Logs|-All [-Force]'
    Write-Host '  skx.ps1 watch                          Run the auto-restart supervisor'
    Write-Host '  skx.ps1 service -ServiceAction install|uninstall|status [-Mode serve|shield|all]'
    Write-Host '  skx.ps1 backup [-BackupDir <dir>]      Dump database, evidence and config snapshot'
    Write-Host '  skx.ps1 restore -BackupPath <dir> -Force [-WhatIf]'
    Write-Host ''
    Write-Host 'Notes:'
    Write-Host '  - The dashboard is embedded in serve; use -Dev for the Vite dev server.'
    Write-Host '  - Pass -Dev to start the dashboard dev server instead.'
    Write-Host '  - The production dashboard is served by serve on the API port.'
    Write-Host '  - This script is the only supported entry point for service management.'
}

# ---------------------------------------------------------------------------
# Entry
# ---------------------------------------------------------------------------

$mutating = @('start', 'stop', 'restart', 'build', 'clean', 'init-db', 'service', 'backup', 'restore')
$mutex = $null
try {
    if ($mutating -contains $Command) {
        $mutex = [System.Threading.Mutex]::new($false, 'Skryx.Management')
        if (-not $mutex.WaitOne(0)) {
            throw 'Another skx command is already running'
        }
    }

    switch ($Command) {
        'check' { Invoke-Check }
        'init-db' { Invoke-InitDb }
        'start' { Invoke-Start }
        'stop' { Invoke-Stop }
        'restart' { Invoke-Restart }
        'status' { Invoke-Status }
        'logs' { Show-Log -LogName $Name -Lines $Tail -Wait:$Follow }
        'build' { Invoke-Build }
        'clean' { Invoke-Clean }
        'watch' { Invoke-Watch }
        'service' { Invoke-Service }
        'backup' { Invoke-Backup }
        'restore' { Invoke-Restore }
        default { Show-Help }
    }
} catch {
    Write-Err $_.Exception.Message
    exit 1
} finally {
    if ($mutex) {
        try { $mutex.ReleaseMutex() } catch { }
        $mutex.Dispose()
    }
}
