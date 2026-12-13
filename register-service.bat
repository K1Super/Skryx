@echo off
chcp 65001 >nul 2>&1
:: ==========================================
:: Skryx 服务自启动注册脚本
:: 将各服务注册为Windows计划任务，实现开机自启
:: 实现服务开机自启，等价于 restart: unless-stopped
::
:: SQLMap 集成说明：
::   - sqlmapapi.py 由 scanner-engine 作为子进程自动拉起（端口 8775）
::   - 不需要单独注册 SQLMap 计划任务
::   - scanner-engine 启动时会自动生成 BasicAuth 凭据并通过反向代理暴露
::   - 仅需 scanner-engine 计划任务即可保证 SQLMap API 可用
:: ==========================================

setlocal enabledelayedexpansion
set "PROJECT_ROOT=%~dp0"
set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"
set "APP_VERSION=dev"
if exist "%PROJECT_ROOT%\VERSION" set /p APP_VERSION=<"%PROJECT_ROOT%\VERSION"

echo ==========================================
echo   Skryx 服务自启动注册 v!APP_VERSION!
echo ==========================================
echo.

:: 检查管理员权限
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [错误] 需要管理员权限运行
    echo 请右键"以管理员身份运行"
    pause
    exit /b 1
)

:: 创建启动脚本目录
set "SCRIPT_DIR=%PROJECT_ROOT%\scripts"
if not exist "%SCRIPT_DIR%" mkdir "%SCRIPT_DIR%"

:: ==========================================
:: 生成各服务启动脚本
:: ==========================================

:: 1. PostgreSQL 启动脚本（系统服务方式）
echo [*] 生成 PostgreSQL 启动配置...
(
    echo @echo off
    echo net start postgresql-x64-15 2>nul
    echo exit /b 0
) > "%SCRIPT_DIR%\start_postgres.bat"

:: 2. Go扫描引擎启动脚本
::    scanner-engine 会自动拉起 sqlmapapi.py 子进程（端口 8775）
::    无需为 SQLMap 单独注册计划任务
echo [*] 生成扫描引擎启动脚本（含 SQLMap 子进程自动拉起）...
(
    echo @echo off
    echo cd /d "%PROJECT_ROOT%\scanner-engine"
    echo scanner.exe --bind-host=127.0.0.1 --api-port=8082 --proxy-port=8083
) > "%SCRIPT_DIR%\start_scanner.bat"

:: 3. React管理后台启动脚本
echo [*] 生成管理后台启动脚本...
(
    echo @echo off
    echo cd /d "%PROJECT_ROOT%\dashboard"
    echo npm run dev -- --port 4000 --host
) > "%SCRIPT_DIR%\start_dashboard.bat"

:: ==========================================
:: 注册Windows计划任务（开机自启）
:: ==========================================

echo.
echo [*] 注册计划任务...

:: 注册扫描引擎自启
schtasks /create /tn "Skryx-Scanner" /tr "\"%SCRIPT_DIR%\start_scanner.bat\"" /sc onlogon /rl highest /f 2>nul
if %errorlevel%==0 (echo     [OK] 扫描引擎 自启任务已注册) else (echo     [WARN] 扫描引擎 任务注册失败)

:: 注册管理后台自启
schtasks /create /tn "Skryx-Dashboard" /tr "\"%SCRIPT_DIR%\start_dashboard.bat\"" /sc onlogon /rl highest /f 2>nul
if %errorlevel%==0 (echo     [OK] 管理后台 自启任务已注册) else (echo     [WARN] 管理后台 任务注册失败)

echo.
echo ==========================================
echo   注册完成!
echo ==========================================
echo.
echo 已注册的计划任务:
echo   - Skryx-Scanner  (启动时自动拉起 SQLMap API 端口 8775)
echo   - Skryx-Dashboard
echo.
echo 端口清单:
echo   Scanner API:      http://localhost:8082/api
echo   Scanner Proxy:    http://localhost:8083
echo   SQLMap API:       http://localhost:8775  (scanner-engine 子进程)
echo   SQLMap Status:    http://localhost:8082/api/sqlmap/status
echo   Dashboard:        http://localhost:4000
echo.
echo 管理命令:
echo   查看任务: schtasks /query /tn "Skryx-*"
echo   立即运行: schtasks /run /tn "Skryx-Scanner"
echo   删除任务: schtasks /delete /tn "Skryx-Scanner" /f
echo.
pause
