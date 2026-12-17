#Requires -Version 7.0
<#
.SYNOPSIS
  对 Go 模块执行 govulncheck；未安装时通过 go run 获取官方工具。
.DESCRIPTION
  发布前必须执行。漏洞库需要网络访问；离线环境请提前安装 govulncheck。
.EXAMPLE
  scripts\vulncheck.ps1
#>
[CmdletBinding()]
param(
    [string]$Pattern = './...'
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
if (-not $env:GOPROXY) { $env:GOPROXY = 'https://goproxy.cn,direct' }

Push-Location (Join-Path $Root 'scanner-engine')
try {
    $installed = Get-Command govulncheck -ErrorAction SilentlyContinue
    if ($installed) {
        Write-Host ('[INFO]  使用 ' + $installed.Source)
        & govulncheck $Pattern
    } else {
        Write-Host '[INFO]  未安装 govulncheck，使用 go run 临时获取'
        & go run golang.org/x/vuln/cmd/govulncheck@latest $Pattern
    }
    if ($LASTEXITCODE -ne 0) { throw 'govulncheck 发现漏洞或执行失败' }
    Write-Host '[OK]    govulncheck 通过' -ForegroundColor Green
} finally {
    Pop-Location
}
