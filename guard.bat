@echo off
chcp 936 >nul 2>&1
:: Skryx Guard Process (Auto-Restart Monitor)
:: Periodically checks service ports and restarts crashed services.
:: Note: SQLMap API (8775) is a subprocess of scanner-engine and is
::       monitored here for observability only - do NOT auto-restart it
::       directly; restarting scanner-engine will respawn the subprocess.
setlocal enabledelayedexpansion

:: ---- Version: single source of truth is the repository VERSION file ----
set "APP_VERSION=dev"
if exist "%~dp0VERSION" set /p APP_VERSION=<"%~dp0VERSION"

:: ---------- ANSI colors (Win10+ terminals) ----------
for /f %%a in ('echo prompt $E ^| cmd') do set "ESC=%%a"
set "C_RESET=!ESC![0m"
set "C_TIME=!ESC![90m"
set "C_INFO=!ESC![36m"
set "C_OK=!ESC![32m"
set "C_WARN=!ESC![33m"
set "C_ERR=!ESC![31m"
set "C_HEAD=!ESC![1;36m"

:: ---------- Configuration ----------
set "PROJECT_ROOT=%~dp0"
set "PROJECT_ROOT=!PROJECT_ROOT:~0,-1!"
set "LOG_DIR=!PROJECT_ROOT!\logs"
set "GUARD_LOG=!LOG_DIR!\guard.log"
set "PID_DIR=!PROJECT_ROOT!\.pids"
set "ENV_FILE=!PROJECT_ROOT!\.env.local"

call :load_env_file

if not exist "!LOG_DIR!" mkdir "!LOG_DIR!"
if not exist "!PID_DIR!" mkdir "!PID_DIR!"

set "CHECK_INTERVAL=30"

:: ---------- Ports ----------
if not defined SCANNER_API_PORT set "SCANNER_API_PORT=8082"
if not defined SCANNER_PROXY_PORT set "SCANNER_PROXY_PORT=8083"
if not defined SQLMAP_API_PORT set "SQLMAP_API_PORT=8775"
if not defined DASHBOARD_PORT set "DASHBOARD_PORT=4000"
if not defined PG_PORT set "PG_PORT=5432"
if not defined BIND_HOST set "BIND_HOST=127.0.0.1"

title Skryx-Guard
color 0A

set "CHECK_COUNT=0"
set "RESTART_COUNT=0"

echo  ============================================================
echo            Skryx Guard v!APP_VERSION! (Auto-Restart Monitor)
echo  ============================================================
echo   Check interval :  !CHECK_INTERVAL! s
echo   Log file       :  !GUARD_LOG!
echo   Monitored ports:
echo     Scanner API      !SCANNER_API_PORT!     Dashboard        !DASHBOARD_PORT!
echo     SQLMap API       !SQLMAP_API_PORT!  (subprocess of scanner; warn only)
echo     PostgreSQL       !PG_PORT!  (warn only, system service)
echo  ============================================================
echo.
echo   Guard is running. Keep this window open. Press Ctrl+C to stop.
echo.

:guard_loop
set /a CHECK_COUNT+=1
set "CHECK_TIME=%date% %time%"

echo  ------------------------------------------------------------
echo  [!CHECK_TIME!] Check #!CHECK_COUNT!  (total restarts: !RESTART_COUNT!)
echo  ------------------------------------------------------------

set "LOOP_RESTART=0"

:: ---- Scanner API (port 8082) - scanner also brings up proxy 8083 ----
:: Note: scanner-engine also auto-launches the sqlmapapi subprocess (port 8775).
if exist "!PROJECT_ROOT!\scanner-engine\scanner.exe" (
    call :check_service "Scanner API" !SCANNER_API_PORT! "scanner" "cd /d !PROJECT_ROOT!\scanner-engine && scanner.exe --bind-host=!BIND_HOST! --api-port=!SCANNER_API_PORT! --proxy-port=!SCANNER_PROXY_PORT! >> !LOG_DIR!\scanner.log 2>&1"
) else (
    call :check_service "Scanner API" !SCANNER_API_PORT! "scanner" "cd /d !PROJECT_ROOT!\scanner-engine && go run main.go --bind-host=!BIND_HOST! --api-port=!SCANNER_API_PORT! --proxy-port=!SCANNER_PROXY_PORT! >> !LOG_DIR!\scanner.log 2>&1"
)

:: ---- SQLMap API (port 8775) - subprocess of scanner-engine, warn only ----
:: Do NOT auto-restart here. If down, scanner-engine will respawn it on next start.
:: If scanner-engine is also down, the scanner check above will restart scanner-engine,
:: which will then bring SQLMap back up automatically.
call :is_port_listening !SQLMAP_API_PORT!
if !errorlevel! equ 0 (
    echo   [!C_OK!OK!C_RESET!]   SQLMap API     port !SQLMAP_API_PORT!  running
) else (
    echo   [!C_WARN!WARN!C_RESET!] SQLMap API     port !SQLMAP_API_PORT!  not running ^(subprocess of scanner-engine; will respawn on scanner restart^)
    echo [!CHECK_TIME!] [WARN] SQLMap API not running on port !SQLMAP_API_PORT! >> "!GUARD_LOG!"
)

:: ---- Dashboard (port 4000) ----
call :check_service "Dashboard" !DASHBOARD_PORT! "dashboard" "cd /d !PROJECT_ROOT!\dashboard && npm run dev -- --port !DASHBOARD_PORT! >> !LOG_DIR!\dashboard.log 2>&1"

:: ---- PostgreSQL (port 5432) - system service, warn only ----
call :is_port_listening !PG_PORT!
if !errorlevel! neq 0 (
    echo   [!C_WARN!WARN!C_RESET!] PostgreSQL     port !PG_PORT!  not running (system service, restart manually)
    echo [!CHECK_TIME!] [WARN] PostgreSQL not running >> "!GUARD_LOG!"
)

:: ---- Summary ----
if "!LOOP_RESTART!"=="0" (
    echo   [!C_OK!OK!C_RESET!]   All services running normally
    echo [!CHECK_TIME!] All services normal >> "!GUARD_LOG!"
) else (
    echo   [!C_WARN!WARN!C_RESET!] This check restarted !LOOP_RESTART! service(s)
)

echo.
echo   Next check in !CHECK_INTERVAL! s...
echo.

timeout /t !CHECK_INTERVAL! /nobreak >nul
goto guard_loop


:: ==========================================
:: Check single service: restart if not listening
:: Args: %~1=name %~2=port %~3=window-tag %~4=start-command
:: ==========================================
:check_service
set "SVC_NAME=%~1"
set "SVC_PORT=%~2"
set "SVC_TAG=%~3"
set "SVC_CMD=%~4"

call :is_port_listening !SVC_PORT!
if !errorlevel! equ 0 (
    echo   [!C_OK!OK!C_RESET!]   !SVC_NAME!  port !SVC_PORT!  running
) else (
    echo   [!C_WARN!WARN!C_RESET!] !SVC_NAME!  port !SVC_PORT!  not running, restarting...
    echo [!CHECK_TIME!] [WARN] !SVC_NAME! not running, restarting >> "!GUARD_LOG!"
    start "Skryx-!SVC_TAG!" /min cmd /c "!SVC_CMD!"
    echo [!CHECK_TIME!] [OK] !SVC_NAME! restart command sent >> "!GUARD_LOG!"
    set /a LOOP_RESTART+=1
    set /a RESTART_COUNT+=1
)
goto :eof

:: ---- Port listening check (errorlevel: 0=listening, 1=not) ----
:is_port_listening
set "PPL_PORT=%~1"
netstat -ano | findstr ":!PPL_PORT! " | findstr "LISTENING" >nul 2>&1
goto :eof

:: ---------- Load KEY=VALUE pairs from .env.local without overriding existing env ----------
:load_env_file
if not exist "!ENV_FILE!" goto :eof
for /f "usebackq eol=# tokens=1,* delims==" %%A in ("!ENV_FILE!") do (
    set "ENV_KEY=%%A"
    set "ENV_VAL=%%B"
    for /f "tokens=* delims= " %%K in ("!ENV_KEY!") do set "ENV_KEY=%%K"
    if not "!ENV_KEY!"=="" if not defined !ENV_KEY! set "!ENV_KEY!=!ENV_VAL!"
)
goto :eof
