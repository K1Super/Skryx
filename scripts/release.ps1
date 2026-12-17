#Requires -Version 7.0
<#
.SYNOPSIS
  构建可分发发布包：二进制、配置样例、部署文档、许可证与 SHA-256 清单。
.EXAMPLE
  scripts\release.ps1
  scripts\release.ps1 -SkipBuild -OutDir D:\release
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Version = (Get-Content -LiteralPath (Join-Path $Root 'VERSION') -Raw).Trim()
if (-not $OutDir) { $OutDir = Join-Path $Root 'dist\release' }
$packageName = 'skryx-' + $Version + '-win-x64'
$packageDir = Join-Path $OutDir $packageName

if (-not $SkipBuild) {
    & (Join-Path $PSScriptRoot 'skx.ps1') build
    if ($LASTEXITCODE -ne 0) { throw '构建失败' }
}

$exe = Join-Path $Root 'scanner-engine\scanner.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw 'scanner.exe 不存在，请先构建' }

if (Test-Path -LiteralPath $packageDir) { Remove-Item -LiteralPath $packageDir -Recurse -Force }
New-Item -ItemType Directory -Path $packageDir -Force | Out-Null

Copy-Item -LiteralPath $exe -Destination (Join-Path $packageDir 'scanner.exe')
Copy-Item -LiteralPath (Join-Path $Root 'scanner-engine\config.yaml') -Destination (Join-Path $packageDir 'config.yaml')
Copy-Item -LiteralPath (Join-Path $Root '.env.example') -Destination (Join-Path $packageDir '.env.example')
Copy-Item -LiteralPath (Join-Path $Root 'VERSION') -Destination (Join-Path $packageDir 'VERSION')
Copy-Item -LiteralPath (Join-Path $Root 'README.md') -Destination (Join-Path $packageDir 'README.md')
Copy-Item -LiteralPath (Join-Path $Root 'NOTICE') -Destination (Join-Path $packageDir 'NOTICE')

New-Item -ItemType Directory -Path (Join-Path $packageDir 'LICENSES') -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $Root 'LICENSES\THIRD_PARTY.md') -Destination (Join-Path $packageDir 'LICENSES\THIRD_PARTY.md')

New-Item -ItemType Directory -Path (Join-Path $packageDir 'docs') -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $Root 'docs\deployment.md') -Destination (Join-Path $packageDir 'docs\deployment.md')

New-Item -ItemType Directory -Path (Join-Path $packageDir 'deploy\systemd') -Force | Out-Null
Copy-Item -Path (Join-Path $Root 'deploy\systemd\*.service') -Destination (Join-Path $packageDir 'deploy\systemd')

New-Item -ItemType Directory -Path (Join-Path $packageDir 'scripts') -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $Root 'scripts\skx.ps1') -Destination (Join-Path $packageDir 'scripts\skx.ps1')
Copy-Item -LiteralPath (Join-Path $Root 'scripts\install-systemd.sh') -Destination (Join-Path $packageDir 'scripts\install-systemd.sh')

$files = Get-ChildItem -LiteralPath $packageDir -File -Recurse | Sort-Object FullName
$manifest = foreach ($file in $files) {
    $relative = [System.IO.Path]::GetRelativePath($packageDir, $file.FullName).Replace('\', '/')
    (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLower() + '  ' + $relative
}
$manifest | Set-Content -LiteralPath (Join-Path $packageDir 'SHA256SUMS.txt') -Encoding ascii

$zip = Join-Path $OutDir ($packageName + '.zip')
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path $packageDir -DestinationPath $zip -CompressionLevel Optimal
$zipHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLower()

Write-Host ('[OK]    发布包: ' + $zip) -ForegroundColor Green
Write-Host ('[OK]    包内文件: ' + $files.Count + '，SHA-256: ' + $zipHash)
Write-Host '[INFO]  发布包不包含数据库口令、管理令牌、TLS 私钥或 MITM CA 私钥'
