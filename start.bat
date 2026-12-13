@echo off
chcp 936 >nul 2>&1
setlocal enabledelayedexpansion

:: ---- Version: single source of truth is the repository VERSION file ----
set "APP_VERSION=dev"
if exist "%~dp0VERSION" set /p APP_VERSION=<"%~dp0VERSION"

:: ==========================================================
:: Skryx Native Deployment Management Script (Windows)
:: Version: injected from VERSION
:: Features: env check / db init / full & single-service start-stop /
::           restart / status / logs / build / cleanup /
::           health probe / log rotation / SQLMap subprocess
:: Encoding: ASCII (chcp 936 compatible)
:: Design: menu layer separated from pure business subroutines;
::         subroutines return via goto :eof so they can be chained
::         by restart / batch scenarios.
:: ==========================================================

title Skryx Native Deployment Manager v!APP_VERSION!

:: ---------- ANSI colors (Win10+ terminals) ----------
for /f %%a in ('echo prompt $E ^| cmd') do set "ESC=%%a"
set "C_RESET=!ESC![0m"
set "C_TIME=!ESC![90m"
set "C_INFO=!ESC![36m"
set "C_OK=!ESC![32m"
set "C_WARN=!ESC![33m"
set "C_ERR=!ESC![31m"
set "C_HEAD=!ESC![1;36m"

:: ==========================================================
:: 1. Centralized global configuration
:: ==========================================================

:: ---- Paths ----
set "PROJECT_ROOT=%~dp0"
set "PROJECT_ROOT=!PROJECT_ROOT:~0,-1!"
set "PID_DIR=!PROJECT_ROOT!\.pids"
set "LOG_DIR=!PROJECT_ROOT!\logs"
set "LOG_BACKUP_DIR=!LOG_DIR!\backup"
set "ENV_FILE=!PROJECT_ROOT!\.env.local"

:: ---- Load shared environment file (single source for scripts and scanner) ----
call :load_env_file

:: ---- App ports (defaults; .env.local overrides) ----
if not defined SCANNER_API_PORT set "SCANNER_API_PORT=8082"
if not defined SCANNER_PROXY_PORT set "SCANNER_PROXY_PORT=8083"
if not defined SQLMAP_API_PORT set "SQLMAP_API_PORT=8775"
if not defined DASHBOARD_PORT set "DASHBOARD_PORT=4000"

:: ---- Database ----
if not defined PG_HOST set "PG_HOST=localhost"
if not defined PG_PORT set "PG_PORT=5432"
if not defined PG_DB set "PG_DB=skryx"
if not defined PG_USER set "PG_USER=postgres"
if not defined BIND_HOST set "BIND_HOST=127.0.0.1"

:: ---- Service names (configurable for different install versions) ----
set "PG_SERVICE_NAME=postgresql-x64-15"

:: ---- Health check URLs ----
set "SCANNER_HEALTH_URL=http://localhost:!SCANNER_API_PORT!/health"
set "DASHBOARD_HEALTH_URL=http://localhost:!DASHBOARD_PORT!"

:: ---- Wait / timeout (seconds) ----
set "DB_READY_TIMEOUT=30"
set "APP_READY_TIMEOUT=60"
set "STOP_WAIT=3"

:: ---- Log rotation threshold (bytes, default 50MB) ----
set "LOG_MAX_SIZE=52428800"

:: ---- Minimum dependency versions (major.minor) ----
set "GO_MIN_MAJOR=1"
set "GO_MIN_MINOR=21"
set "NODE_MIN_MAJOR=18"
set "NODE_MIN_MINOR=0"
set "PYTHON_MIN_MAJOR=3"
set "PYTHON_MIN_MINOR=8"

:: ---- Auto-detect Python binary (for SQLMap subprocess) ----
:: sqlmapapi.py is launched by scanner-engine as a subprocess; Python 3.8+ required.
set "PYTHON_BIN="
for %%P in (python python3 py) do (
    where %%P >nul 2>&1
    if !errorlevel! equ 0 if not defined PYTHON_BIN (
        for /f "delims=" %%p in ('where %%P') do ( if not defined PYTHON_BIN set "PYTHON_BIN=%%p" )
    )
)

:: ---- Secrets: loaded from .env.local or process environment ----
if defined SKX_PG_PASSWORD (set "PG_PASSWORD=!SKX_PG_PASSWORD!")
if not defined PG_PASSWORD (
    echo !C_WARN![WARN]!C_RESET! PG_PASSWORD is not set. Add it to .env.local before starting services.
)

:: ---- Runtime flags ----
set "ADMIN_REQUIRED=1"

:: ==========================================================
:: 2. Init directories
:: ==========================================================
if not exist "!PID_DIR!" mkdir "!PID_DIR!"
if not exist "!LOG_DIR!" mkdir "!LOG_DIR!"
if not exist "!LOG_BACKUP_DIR!" mkdir "!LOG_BACKUP_DIR!"

:: ==========================================================
:: 3. Admin privilege self-check + auto-elevation
:: ==========================================================
if "!ADMIN_REQUIRED!"=="1" (
    net session >nul 2>&1
    if !errorlevel! neq 0 (
        echo !C_WARN![WARN]!C_RESET! Not running as administrator. Some DB service operations may fail.
        echo !C_TIME!    Tip: right-click start.bat -^> Run as administrator for full functionality.!C_RESET!
        echo !C_TIME!    Attempting auto-elevation ^(a UAC prompt may appear^)...!C_RESET!
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs -WorkingDirectory '!PROJECT_ROOT!'" 2>nul
        if !errorlevel! equ 0 exit /b 0
        echo !C_ERR![ERROR]!C_RESET! Auto-elevation failed or was cancelled. Continuing in current context.
        echo !C_TIME!    Non-admin mode: env check / logs / status / build still work. DB start-stop may need admin.!C_RESET!
        timeout /t 3 /nobreak >nul
    )
)

:: ==========================================================
:: 4. Main menu
:: ==========================================================
:main_menu
cls
echo.
echo  !C_HEAD!============================================================!C_RESET!
echo  !C_HEAD!              Skryx Native Deployment Manager v!APP_VERSION!!C_RESET!
echo  !C_HEAD!============================================================!C_RESET!
echo.
echo   [1]  Check Environment   -  Verify tools and minimum versions
echo   [2]  Init Databases      -  PostgreSQL schema setup
echo   [3]  Start All Services  -  One-click (deps serial, apps parallel)
echo   [4]  Stop All Services   -  Graceful stop, force fallback
echo   [5]  Restart All         -  Stop -^> wait -^> start
echo   [6]  Single Service      -  Start/stop/restart one service
echo   [7]  Service Status      -  Port listening + health probe
echo   [8]  View Logs           -  Tail log files in real time
echo   [9]  Build Project       -  Clean build or incremental build
echo   [10] Clean Environment   -  Remove build artifacts / logs / temp
echo   [0]  Exit
echo.
echo  !C_HEAD!============================================================!C_RESET!
set "choice="
set /p choice=Enter option number:

if "!choice!"=="1" goto menu_check_env
if "!choice!"=="2" goto menu_init_db
if "!choice!"=="3" goto menu_start_all
if "!choice!"=="4" goto menu_stop_all
if "!choice!"=="5" goto menu_restart_all
if "!choice!"=="6" goto single_service_menu
if "!choice!"=="7" goto menu_status
if "!choice!"=="8" goto menu_logs
if "!choice!"=="9" goto menu_build
if "!choice!"=="10" goto menu_clean
if "!choice!"=="0" goto script_exit

echo !C_ERR![ERROR]!C_RESET! Invalid option "!choice!". Please enter a number between 0 and 10.
timeout /t 2 /nobreak >nul
goto main_menu

:script_exit
echo !C_INFO![INFO]!C_RESET! Clearing sensitive environment variables...
set "PG_PASSWORD="
echo !C_OK![OK]!C_RESET! Exited. Thank you.
exit /b 0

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

:: ==========================================================
:: 5. Menu wrappers (call pure subroutines, handle pause/return)
:: ==========================================================
:menu_check_env
cls
call :do_check_env
echo.
pause
goto main_menu

:menu_init_db
cls
call :do_init_db
echo.
pause
goto main_menu

:menu_start_all
cls
call :do_start_all
echo.
call :ask_open_browser
pause
goto main_menu

:menu_stop_all
cls
call :do_stop_all
echo.
pause
goto main_menu

:menu_restart_all
cls
call :do_restart_all
echo.
pause
goto main_menu

:menu_status
cls
call :do_status
echo.
pause
goto main_menu

:menu_logs
cls
call :do_view_logs
goto main_menu

:menu_build
cls
call :do_build
echo.
pause
goto main_menu

:menu_clean
cls
call :do_clean
echo.
pause
goto main_menu

:: ==========================================================
:: 6. Single-service submenu
:: ==========================================================
:single_service_menu
cls
echo.
echo  !C_HEAD!------------------- Single Service -------------------!C_RESET!
echo.
echo   [1] Scanner Engine  (API !SCANNER_API_PORT! / proxy !SCANNER_PROXY_PORT!)
echo   [2] Dashboard       (React,       !DASHBOARD_PORT!)
echo   [3] SQLMap API      (Python subproc, !SQLMAP_API_PORT!)
echo   [0] Back to main menu
echo.
set "svc="
set /p svc=Select service:

set "svc_tag="
if "!svc!"=="1" set "svc_tag=scanner"
if "!svc!"=="2" set "svc_tag=dashboard"
if "!svc!"=="3" set "svc_tag=sqlmap"
if "!svc!"=="0" goto main_menu

if not defined svc_tag (
    echo !C_ERR![ERROR]!C_RESET! Invalid selection.
    timeout /t 2 /nobreak >nul
    goto single_service_menu
)

echo.
echo   [1] Start   [2] Stop   [3] Restart   [0] Back
set "act="
set /p act=Select action:
if "!act!"=="1" call :do_single_start "!svc_tag!"
if "!act!"=="2" call :do_single_stop "!svc_tag!"
if "!act!"=="3" (
    call :do_single_stop "!svc_tag!"
    timeout /t !STOP_WAIT! /nobreak >nul
    call :do_single_start "!svc_tag!"
)
if "!act!"=="0" goto single_service_menu
if not "!act!"=="1" if not "!act!"=="2" if not "!act!"=="3" (
    echo !C_ERR![ERROR]!C_RESET! Invalid action.
)
echo.
pause
goto single_service_menu

:: ==========================================================
:: 7. Pure business subroutines (return via goto :eof)
:: ==========================================================

:: ---------- Environment check ----------
:do_check_env
echo  !C_HEAD!==================== Environment Check ====================!C_RESET!
echo.
set "env_ok=true"

call :log_info "Checking Go !GO_MIN_MAJOR!.!GO_MIN_MINOR!+ ..."
call :detect_go_version
if defined GO_VER_OK (
    call :log_ok "Go !GO_VER_STR! (meets minimum)"
) else if defined GO_VER_STR (
    call :log_err "Go !GO_VER_STR! below minimum !GO_MIN_MAJOR!.!GO_MIN_MINOR!"
    set "env_ok=false"
) else (
    call :log_err "Go not installed or not in PATH"
    set "env_ok=false"
)

call :log_info "Checking Node.js !NODE_MIN_MAJOR!.!NODE_MIN_MINOR!+ ..."
call :detect_node_version
if defined NODE_VER_OK (
    call :log_ok "Node.js !NODE_VER_STR! (meets minimum)"
) else if defined NODE_VER_STR (
    call :log_err "Node.js !NODE_VER_STR! below minimum !NODE_MIN_MAJOR!.!NODE_MIN_MINOR!"
    set "env_ok=false"
) else (
    call :log_err "Node.js not installed or not in PATH"
    set "env_ok=false"
)

call :log_info "Checking npm ..."
call npm --version >nul 2>&1
if !errorlevel! equ 0 ( call :log_ok "npm ready" ) else ( call :log_err "npm not installed" & set "env_ok=false" )

call :log_info "Checking Python !PYTHON_MIN_MAJOR!.!PYTHON_MIN_MINOR!+ (for SQLMap subprocess) ..."
call :detect_python_version
if defined PYTHON_VER_OK (
    call :log_ok "Python !PYTHON_VER_STR! (meets minimum, sqlmapapi ready)"
) else if defined PYTHON_VER_STR (
    call :log_err "Python !PYTHON_VER_STR! below minimum !PYTHON_MIN_MAJOR!.!PYTHON_MIN_MINOR! (sqlmapapi will fail to start)"
    set "env_ok=false"
) else (
    call :log_err "Python not installed or not in PATH (sqlmapapi will fail to start)"
    set "env_ok=false"
)

call :log_info "Checking PostgreSQL client (psql) ..."
where psql >nul 2>&1
if !errorlevel! equ 0 ( call :log_ok "psql ready" ) else ( call :log_warn "psql not in PATH; confirm DB is installed" )

call :log_info "Checking curl (used by health probes) ..."
where curl >nul 2>&1
if !errorlevel! equ 0 ( call :log_ok "curl ready" ) else ( call :log_warn "curl not in PATH; health probes will degrade to port checks" )

echo.
if "!env_ok!"=="true" (
    call :log_ok "All environment checks passed"
) else (
    call :log_err "Environment check failed; fix issues per hints above"
    echo !C_TIME!    Tips: 1^) check PATH  2^) reinstall the tool  3^) upgrade to minimum version or newer!C_RESET!
)
goto :eof

:: ---------- Init databases ----------
:do_init_db
echo  !C_HEAD!==================== Initialize Databases ====================!C_RESET!
echo.

call :log_info "Initializing PostgreSQL ..."
set "PGPASSWORD=!PG_PASSWORD!"
psql -U !PG_USER! -h localhost -p !PG_PORT! -c "CREATE DATABASE !PG_DB!;" >nul 2>&1
if !errorlevel! equ 0 (
    call :log_ok "Database !PG_DB! created"
) else (
    call :log_info "Database !PG_DB! already exists or creation skipped"
)
echo !C_TIME!    Tip: scanner-engine creates the scanner schema and tables on startup.!C_RESET!
set "PGPASSWORD="
goto :eof

:: ---------- Start all services (deps serial, apps parallel) ----------
:do_start_all
echo  !C_HEAD!==================== Start All Services ====================!C_RESET!
echo.
echo !C_TIME![!time!] Phase 1/3: start DB dependencies (serial)!C_RESET!
echo.

call :do_start_db

echo.
echo !C_TIME![!time!] Phase 2/3: launch app services (parallel)!C_RESET!
echo.

:: Apps have no inter-dependencies; launch in background, then wait together
call :launch_scanner
call :launch_dashboard

echo.
echo !C_TIME![!time!] Phase 3/3: wait for apps to be ready!C_RESET!
echo.

call :wait_scanner_ready
call :wait_dashboard_ready

:: Retry pass: relaunch any services that failed to start on first attempt
call :retry_failed_apps

echo.
echo  !C_HEAD!============================================================!C_RESET!
echo  !C_OK!Startup finished. Access URLs:!C_RESET!
echo  !C_HEAD!============================================================!C_RESET!
echo   Scanner API:      http://localhost:!SCANNER_API_PORT!/api
echo   Scanner Proxy:    http://localhost:!SCANNER_PROXY_PORT!
echo   Dashboard:        http://localhost:!DASHBOARD_PORT!
echo   SQLMap API:       http://localhost:!SQLMAP_API_PORT! (managed by scanner-engine)
echo   SQLMap Status:    http://localhost:!SCANNER_API_PORT!/api/sqlmap/status
echo   PostgreSQL:       localhost:!PG_PORT!
echo.
echo   Log dir: !LOG_DIR!
echo   PID dir: !PID_DIR!

:: Auto-launch guard process for continuous supervision
call :launch_guard
goto :eof

:: ---------- Start DB dependencies ----------
:do_start_db
call :log_info "[1/1] Checking PostgreSQL ..."
pg_isready -h localhost -p !PG_PORT! >nul 2>&1
if !errorlevel! neq 0 (
    sc query type= service state= all ^| findstr /i "postgresql" >nul 2>&1
    if !errorlevel! equ 0 (
        sc query "!PG_SERVICE_NAME!" >nul 2>&1
        if !errorlevel! equ 0 (
            call :log_info "Starting PostgreSQL service !PG_SERVICE_NAME! ..."
            net start "!PG_SERVICE_NAME!" >nul 2>&1
        ) else (
            call :log_warn "Configured PG_SERVICE_NAME=!PG_SERVICE_NAME! not found; auto-detecting ..."
            call :autodetect_pg_service
            if defined PG_SERVICE_DETECTED (
                call :log_info "Using detected service: !PG_SERVICE_DETECTED!"
                net start "!PG_SERVICE_DETECTED!" >nul 2>&1
                set "PG_SERVICE_NAME=!PG_SERVICE_DETECTED!"
            ) else (
                call :log_err "No PostgreSQL system service found; please start it manually"
                echo !C_TIME!    Tip: set PG_SERVICE_NAME at top of script to the real service name!C_RESET!
            )
        )
    ) else (
        call :log_warn "No PostgreSQL system service found; confirm it is installed"
    )
    call :wait_port_ready "PostgreSQL" !PG_PORT! !DB_READY_TIMEOUT!
)
pg_isready -h localhost -p !PG_PORT! >nul 2>&1
if !errorlevel! equ 0 (
    call :log_ok "PostgreSQL ready (port !PG_PORT!)"
) else (
    call :log_err "PostgreSQL failed to start"
)
goto :eof

:: ---------- App launchers (paths have no spaces; no inner quotes needed) ----------
:launch_scanner
call :log_info "Launching Go scanner engine ..."
call :is_pid_alive_file "scanner"
if !errorlevel! equ 0 (
    call :log_info "Scanner engine already running; skip"
    goto :eof
)
call :is_port_listening !SCANNER_API_PORT!
if !errorlevel! equ 0 (
    call :log_warn "Port !SCANNER_API_PORT! already in use; adopting existing process"
    call :save_pid_by_port !SCANNER_API_PORT! "scanner"
    goto :eof
)
call :rotate_log "!LOG_DIR!\scanner.log"
if exist "!PROJECT_ROOT!\scanner-engine\scanner.exe" (
    start "Skryx-Scanner" /min cmd /c "cd /d !PROJECT_ROOT!\scanner-engine && scanner.exe --bind-host=!BIND_HOST! --api-port=!SCANNER_API_PORT! --proxy-port=!SCANNER_PROXY_PORT! > !LOG_DIR!\scanner.log 2>&1"
) else (
    call :log_info "scanner.exe not found; running via go run ..."
    start "Skryx-Scanner" /min cmd /c "cd /d !PROJECT_ROOT!\scanner-engine && go run main.go --bind-host=!BIND_HOST! --api-port=!SCANNER_API_PORT! --proxy-port=!SCANNER_PROXY_PORT! > !LOG_DIR!\scanner.log 2>&1"
)
goto :eof

:launch_dashboard
call :log_info "Launching React dashboard ..."
call :is_pid_alive_file "dashboard"
if !errorlevel! equ 0 (
    call :log_info "Dashboard already running; skip"
    goto :eof
)
call :is_port_listening !DASHBOARD_PORT!
if !errorlevel! equ 0 (
    call :log_warn "Port !DASHBOARD_PORT! already in use; adopting existing process"
    call :save_pid_by_port !DASHBOARD_PORT! "dashboard"
    goto :eof
)
if not exist "!PROJECT_ROOT!\dashboard\node_modules" (
    call :log_warn "Dashboard deps not installed; run npm install first"
    goto :eof
)
call :rotate_log "!LOG_DIR!\dashboard.log"
start "Skryx-Dashboard" /min cmd /c "cd /d !PROJECT_ROOT!\dashboard && npm run dev -- --port !DASHBOARD_PORT! > !LOG_DIR!\dashboard.log 2>&1"
goto :eof

:: ---------- Wait for app readiness (port + health) ----------
:wait_scanner_ready
call :wait_port_ready "Scanner API" !SCANNER_API_PORT! !APP_READY_TIMEOUT!
if !errorlevel! equ 0 (
    call :save_pid_by_port !SCANNER_API_PORT! "scanner"
    call :health_check "!SCANNER_HEALTH_URL!"
    if !errorlevel! equ 0 ( call :log_ok "Scanner ready (API !SCANNER_API_PORT!, health ok)" ) else ( call :log_ok "Scanner ready (port !SCANNER_API_PORT!)" )
) else ( call :log_err "Scanner startup timeout; check log: !LOG_DIR!\scanner.log" )
goto :eof

:wait_dashboard_ready
call :wait_port_ready "Dashboard" !DASHBOARD_PORT! !APP_READY_TIMEOUT!
if !errorlevel! equ 0 (
    call :save_pid_by_port !DASHBOARD_PORT! "dashboard"
    call :log_ok "Dashboard ready (port !DASHBOARD_PORT!)"
) else ( call :log_err "Dashboard startup timeout; check log: !LOG_DIR!\dashboard.log" )
goto :eof

:: ---------- Retry pass: relaunch services that failed to start ----------
:retry_failed_apps
set "RAA_ROUND=0"
:retry_failed_apps_loop
set "RAA_FAILED=0"
set /a RAA_ROUND+=1

call :is_port_listening !SCANNER_API_PORT!
if !errorlevel! neq 0 (
    set "RAA_FAILED=1"
    call :log_warn "Retry round !RAA_ROUND!: Scanner not ready, relaunching ..."
    call :launch_scanner
    call :wait_scanner_ready
)

call :is_port_listening !DASHBOARD_PORT!
if !errorlevel! neq 0 (
    set "RAA_FAILED=1"
    call :log_warn "Retry round !RAA_ROUND!: Dashboard not ready, relaunching ..."
    call :launch_dashboard
    call :wait_dashboard_ready
)

if "!RAA_FAILED!"=="1" if !RAA_ROUND! lss 2 goto :retry_failed_apps_loop

if "!RAA_FAILED!"=="1" (
    call :log_warn "Some services still not ready after !RAA_ROUND! retry round(s); guard will keep trying"
) else (
    call :log_ok "All app services ready (round !RAA_ROUND!)"
)
goto :eof

:: ---------- Auto-launch guard process for continuous supervision ----------
:launch_guard
:: Check if guard is already running (by window title)
tasklist /fi "WINDOWTITLE eq Skryx-Guard" 2>nul | findstr /i "cmd" >nul 2>&1
if !errorlevel! equ 0 (
    call :log_info "Guard process already running; skip"
    goto :eof
)
if not exist "!PROJECT_ROOT!\guard.bat" (
    call :log_warn "guard.bat not found; skip auto-guard"
    goto :eof
)
call :log_info "Launching guard process (auto-restart supervision) ..."
start "Skryx-Guard" /min cmd /c "!PROJECT_ROOT!\guard.bat"
call :log_ok "Guard launched (checks every 30s, auto-restarts crashed services)"
echo !C_TIME!    Tip: guard.bat runs in a minimized window. Close it to stop supervision.!C_RESET!
goto :eof

:: ---------- Single service start ----------
:do_single_start
set "SS_TAG=%~1"
if "!SS_TAG!"=="scanner" ( call :launch_scanner & call :wait_scanner_ready )
if "!SS_TAG!"=="dashboard" ( call :launch_dashboard & call :wait_dashboard_ready )
if "!SS_TAG!"=="sqlmap" ( call :do_start_sqlmap_single )
goto :eof

:: ---------- Single service stop ----------
:do_single_stop
set "SS_TAG=%~1"
if "!SS_TAG!"=="scanner" call :stop_by_pidfile "scanner" "Scanner engine"
if "!SS_TAG!"=="dashboard" call :stop_by_pidfile "dashboard" "Dashboard"
if "!SS_TAG!"=="sqlmap" call :do_stop_sqlmap_single
goto :eof

:: ---------- SQLMap API standalone start (manual) ----------
:: Note: scanner-engine auto-starts sqlmapapi as a subprocess on its own.
::       This subroutine is for manual/standalone launches (e.g. debugging).
:do_start_sqlmap_single
call :is_port_listening !SQLMAP_API_PORT!
if !errorlevel! equ 0 (
    call :log_ok "SQLMap API already running (port !SQLMAP_API_PORT!)"
    goto :eof
)
if not defined PYTHON_BIN (
    call :log_err "Python not found; cannot start sqlmapapi.py"
    goto :eof
)
set "SQLMAP_ROOT=!PROJECT_ROOT!\scanner-engine\sqlmap"
if not exist "!SQLMAP_ROOT!\sqlmapapi.py" (
    call :log_err "sqlmapapi.py not found at !SQLMAP_ROOT!"
    goto :eof
)
call :log_info "Starting sqlmapapi.py on port !SQLMAP_API_PORT! (no auth, debug only) ..."
call :rotate_log "!LOG_DIR!\sqlmap.log"
start "Skryx-SQLMap" /min cmd /c "!PYTHON_BIN! !SQLMAP_ROOT!\sqlmapapi.py -s -H 127.0.0.1 -p !SQLMAP_API_PORT! > !LOG_DIR!\sqlmap.log 2>&1"
call :wait_port_ready "SQLMap API" !SQLMAP_API_PORT! !APP_READY_TIMEOUT!
if !errorlevel! equ 0 (
    call :save_pid_by_port !SQLMAP_API_PORT! "sqlmap"
    call :log_ok "SQLMap API ready (port !SQLMAP_API_PORT!, log: !LOG_DIR!\sqlmap.log)"
) else (
    call :log_err "SQLMap API failed to start; check log: !LOG_DIR!\sqlmap.log"
)
goto :eof

:: ---------- SQLMap API standalone stop ----------
:: Note: this only kills standalone SQLMap processes (window title Skryx-SQLMap).
::       It will NOT affect the subprocess managed by scanner-engine.
:do_stop_sqlmap_single
call :is_port_listening !SQLMAP_API_PORT!
if !errorlevel! neq 0 (
    call :log_info "SQLMap API not running standalone (port !SQLMAP_API_PORT! not listening)"
    if exist "!PID_DIR!\sqlmap.pid" del /q "!PID_DIR!\sqlmap.pid"
    goto :eof
)
call :log_info "Stopping standalone SQLMap API ..."
:: Try PID file first; fall back to window title (Skryx-SQLMap)
if exist "!PID_DIR!\sqlmap.pid" (
    call :stop_by_pidfile "sqlmap" "SQLMap API"
) else (
    taskkill /fi "WINDOWTITLE eq Skryx-SQLMap" /f /t >nul 2>&1
)
call :wait_port_gone !SQLMAP_API_PORT! 5
call :is_port_listening !SQLMAP_API_PORT!
if !errorlevel! neq 0 (
    call :log_ok "SQLMap API stopped"
    if exist "!PID_DIR!\sqlmap.pid" del /q "!PID_DIR!\sqlmap.pid"
) else (
    call :log_warn "SQLMap API still listening; it may be managed by scanner-engine (stop scanner to release)"
)
goto :eof

:: ---------- Stop all services ----------
:do_stop_all
echo  !C_HEAD!==================== Stop All Services ====================!C_RESET!
echo.
call :stop_guard
call :log_info "Stopping app services (graceful first) ..."
call :stop_by_pidfile "dashboard" "Dashboard"
call :stop_by_pidfile "scanner" "Scanner engine"
call :do_stop_sqlmap_single
echo.
call :log_ok "App services stopped"
call :log_info "PostgreSQL is a system service; not stopped (run: net stop !PG_SERVICE_NAME! if needed)"
goto :eof

:: ---------- Restart all services ----------
:do_restart_all
echo  !C_HEAD!==================== Restart All Services ====================!C_RESET!
echo.
call :do_stop_all
call :log_info "Waiting for services to fully exit ..."
timeout /t !STOP_WAIT! /nobreak >nul
call :do_start_all
goto :eof

:: ---------- Stop guard process (before stopping services) ----------
:stop_guard
tasklist /fi "WINDOWTITLE eq Skryx-Guard" 2>nul | findstr /i "cmd" >nul 2>&1
if !errorlevel! equ 0 (
    call :log_info "Stopping guard process ..."
    taskkill /fi "WINDOWTITLE eq Skryx-Guard" /f /t >nul 2>&1
    call :log_ok "Guard process stopped"
) else (
    call :log_info "Guard process not running"
)
goto :eof

:: ---------- Service status ----------
:do_status
echo  !C_HEAD!==================== Service Status ====================!C_RESET!
echo.
echo  Service                Port     Listen     Health
echo  ------------------------------------------------------------
call :report_status "PostgreSQL" !PG_PORT! -
call :report_status "Scanner API" !SCANNER_API_PORT! "!SCANNER_HEALTH_URL!"
call :report_status "Scanner proxy" !SCANNER_PROXY_PORT! -
call :report_status "SQLMap API" !SQLMAP_API_PORT! -
call :report_status "Dashboard" !DASHBOARD_PORT! -
echo  ------------------------------------------------------------
echo.
:: Guard process status
tasklist /fi "WINDOWTITLE eq Skryx-Guard" 2>nul | findstr /i "cmd" >nul 2>&1
if !errorlevel! equ 0 (
    echo   Guard process:     !C_OK!RUNNING!C_RESET!  (auto-restart active, checks every 30s)
) else (
    echo   Guard process:     !C_TIME!STOPPED!C_RESET!  (no auto-restart)
)
echo.
echo  PID records:
if exist "!PID_DIR!" (
    for %%F in ("!PID_DIR!\*.pid") do (
        set "pidval="
        set /p pidval=<"%%F"
        echo   %%~nF = !pidval!
    )
) else (
    echo   ^(no PID files^)
)
goto :eof

:: ---------- View logs ----------
:do_view_logs
echo  !C_HEAD!==================== Real-time Logs ====================!C_RESET!
echo.
echo   [1] Scanner log          [2] Dashboard log
echo   [3] SQLMap log           [0] Back
echo.
set "logchoice="
set /p logchoice=Select:

set "logfile="
if "!logchoice!"=="1" set "logfile=!LOG_DIR!\scanner.log"
if "!logchoice!"=="2" set "logfile=!LOG_DIR!\dashboard.log"
if "!logchoice!"=="3" set "logfile=!LOG_DIR!\sqlmap.log"
if "!logchoice!"=="0" goto :eof

if not defined logfile (
    call :log_err "Invalid selection"
    timeout /t 2 /nobreak >nul
    goto :eof
)
if not exist "!logfile!" (
    call :log_err "Log file not found: !logfile!"
    timeout /t 2 /nobreak >nul
    goto :eof
)
echo.
echo !C_INFO![INFO]!C_RESET! Tailing !logfile! (Ctrl+C to exit) ...
echo.
powershell -NoProfile -Command "Get-Content -Path '!logfile!' -Wait -Tail 50"
goto :eof

:: ---------- Build project (clean/incremental) ----------
:do_build
echo  !C_HEAD!==================== Build Project ====================!C_RESET!
echo.
echo   [1] Full clean build (go build / npm build)
echo   [2] Incremental build (faster, for daily debugging)
echo   [0] Back
echo.
set "buildmode="
set /p buildmode=Select build mode:
if "!buildmode!"=="0" goto :eof
if not "!buildmode!"=="1" if not "!buildmode!"=="2" (
    call :log_err "Invalid selection"
    goto :eof
)

call :log_info "[1/2] Building Go scanner engine ..."
pushd "!PROJECT_ROOT!\scanner-engine" >nul 2>&1
set "GOARCH=amd64"
go build -ldflags "-X skryx/scanner/internal/version.Value=!APP_VERSION!" -o scanner.exe .
if !errorlevel! equ 0 ( call :log_ok "Scanner build complete" ) else ( call :log_err "Scanner build failed" & echo !C_TIME!    Tips: run go mod tidy / check GOPROXY!C_RESET! )
set "GOARCH="
popd >nul 2>&1

call :log_info "[2/2] Building React dashboard ..."
pushd "!PROJECT_ROOT!\dashboard" >nul 2>&1
call npm install
call npm run build
if !errorlevel! equ 0 ( call :log_ok "Dashboard build complete" ) else ( call :log_err "Dashboard build failed" & echo !C_TIME!    Tips: remove node_modules and reinstall / check node version!C_RESET! )
popd >nul 2>&1

call :log_ok "Build flow finished"
goto :eof

:: ---------- Clean environment ----------
:do_clean
echo  !C_HEAD!==================== Clean Environment ====================!C_RESET!
echo.
echo   [1] Clean build artifacts
echo   [2] Clean log files (archive backup)
echo   [3] Full clean (artifacts + logs + PIDs)
echo   [0] Back
echo.
set "cleanchoice="
set /p cleanchoice=Select:
if "!cleanchoice!"=="0" goto :eof
if not "!cleanchoice!"=="1" if not "!cleanchoice!"=="2" if not "!cleanchoice!"=="3" (
    call :log_err "Invalid selection"
    goto :eof
)
if "!cleanchoice!"=="1" goto :clean_build
if "!cleanchoice!"=="2" goto :clean_logs
if "!cleanchoice!"=="3" goto :clean_all
goto :eof

:clean_build
call :log_info "Cleaning build artifacts ..."
if exist "!PROJECT_ROOT!\scanner-engine\scanner.exe" del /q "!PROJECT_ROOT!\scanner-engine\scanner.exe"
if exist "!PROJECT_ROOT!\dashboard\dist" rmdir /s /q "!PROJECT_ROOT!\dashboard\dist"
call :log_ok "Build artifacts cleaned"
goto :eof

:clean_logs
call :log_info "Archiving log files ..."
if exist "!LOG_DIR!\*.log" (
    move /y "!LOG_DIR!\*.log" "!LOG_BACKUP_DIR!" >nul 2>&1
    call :log_ok "Logs archived to !LOG_BACKUP_DIR!"
) else (
    call :log_info "No log files"
)
goto :eof

:clean_all
call :clean_build
call :clean_logs
if exist "!PID_DIR!\*.pid" del /q "!PID_DIR!\*.pid"
call :log_ok "Full clean complete"
goto :eof

:: ==========================================================
:: 8. Common utility functions
:: ==========================================================

:: ---- Colored log output ----
:log_info
echo !C_TIME![!time!]!C_RESET! !C_INFO![INFO]!C_RESET! %~1
goto :eof

:log_ok
echo !C_TIME![!time!]!C_RESET! !C_OK![OK]!C_RESET!   %~1
goto :eof

:log_warn
echo !C_TIME![!time!]!C_RESET! !C_WARN![WARN]!C_RESET! %~1
goto :eof

:log_err
echo !C_TIME![!time!]!C_RESET! !C_ERR![ERROR]!C_RESET! %~1
goto :eof

:: ---- Port listening check (errorlevel: 0=listening, 1=not) ----
:is_port_listening
set "PPL_PORT=%~1"
netstat -ano | findstr ":!PPL_PORT! " | findstr "LISTENING" >nul 2>&1
goto :eof

:: ---- Port pre-check (warn before starting) ----
:precheck_port_conflict
set "PPC_PORT=%~1"
set "PPC_NAME=%~2"
netstat -ano | findstr ":!PPC_PORT! " | findstr "LISTENING" >nul 2>&1
if !errorlevel! equ 0 (
    call :log_warn "!PPC_NAME! port !PPC_PORT! already in use; startup may fail"
    echo !C_TIME!    Tip: run 'netstat -ano ^| findstr :!PPC_PORT!' to find the owner!C_RESET!
)
goto :eof

:: ---- Wait for port ready (poll, timeout returns errorlevel=1) ----
:wait_port_ready
set "WPR_NAME=%~1"
set "WPR_PORT=%~2"
set "WPR_TIMEOUT=%~3"
set "WPR_ELAPSED=0"
:wait_port_ready_loop
call :is_port_listening !WPR_PORT!
if !errorlevel! equ 0 goto :wait_port_ready_ok
set /a WPR_ELAPSED+=1
if !WPR_ELAPSED! geq !WPR_TIMEOUT! goto :wait_port_ready_fail
timeout /t 1 /nobreak >nul
goto :wait_port_ready_loop
:wait_port_ready_ok
exit /b 0
:wait_port_ready_fail
exit /b 1

:: ---- Wait for port released ----
:wait_port_gone
set "WPG_PORT=%~1"
set "WPG_TIMEOUT=%~2"
set "WPG_ELAPSED=0"
:wait_port_gone_loop
call :is_port_listening !WPG_PORT!
if !errorlevel! neq 0 goto :wait_port_gone_ok
set /a WPG_ELAPSED+=1
if !WPG_ELAPSED! geq !WPG_TIMEOUT! goto :wait_port_gone_fail
timeout /t 1 /nobreak >nul
goto :wait_port_gone_loop
:wait_port_gone_ok
exit /b 0
:wait_port_gone_fail
exit /b 1

:: ---- Save PID (by port) to pidfile ----
:save_pid_by_port
set "SBP_PORT=%~1"
set "SBP_TAG=%~2"
set "SBP_PID="
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":!SBP_PORT! " ^| findstr "LISTENING"') do (
    if not defined SBP_PID set "SBP_PID=%%a"
)
if defined SBP_PID (
    >"!PID_DIR!\!SBP_TAG!.pid" echo !SBP_PID!
)
goto :eof

:: ---- Is pidfile process alive? (errorlevel: 0=alive) ----
:is_pid_alive_file
set "PAF_TAG=%~1"
set "PAF_PID="
if exist "!PID_DIR!\!PAF_TAG!.pid" set /p PAF_PID=<"!PID_DIR!\!PAF_TAG!.pid"
if not defined PAF_PID exit /b 1
tasklist /fi "PID eq !PAF_PID!" 2>nul | findstr "!PAF_PID!" >nul 2>&1
goto :eof

:: ---- Stop process via pidfile (force, include child tree) ----
:stop_by_pidfile
set "SBP_TAG=%~1"
set "SBP_NAME=%~2"
set "SBP_PID="
if exist "!PID_DIR!\!SBP_TAG!.pid" set /p SBP_PID=<"!PID_DIR!\!SBP_TAG!.pid"
if not defined SBP_PID (
    call :log_info "!SBP_NAME! has no PID record; trying window-title stop ..."
    taskkill /fi "WINDOWTITLE eq Skryx-*!SBP_TAG!*" /f /t >nul 2>&1
    goto :eof
)
tasklist /fi "PID eq !SBP_PID!" 2>nul | findstr "!SBP_PID!" >nul 2>&1
if !errorlevel! neq 0 (
    call :log_info "!SBP_NAME! process already exited (PID !SBP_PID!)"
    del /q "!PID_DIR!\!SBP_TAG!.pid" >nul 2>&1
    goto :eof
)
call :log_info "Stopping !SBP_NAME! (PID !SBP_PID!) ..."
taskkill /f /t /pid !SBP_PID! >nul 2>&1
if !errorlevel! equ 0 (
    call :log_ok "!SBP_NAME! stopped"
    del /q "!PID_DIR!\!SBP_TAG!.pid" >nul 2>&1
) else (
    call :log_err "!SBP_NAME! stop failed; you may need to kill PID !SBP_PID! manually"
)
goto :eof

:: ---- Health check (HTTP, errorlevel: 0=ok) ----
:health_check
set "HC_URL=%~1"
where curl >nul 2>&1
if !errorlevel! neq 0 exit /b 1
set "HC_CODE="
for /f "delims=" %%c in ('curl -s -o nul -w "%%{http_code}" --max-time 5 "!HC_URL!" 2^>nul') do set "HC_CODE=%%c"
if "!HC_CODE!"=="" exit /b 1
if "!HC_CODE!"=="000" exit /b 1
:: 2xx / 3xx / 401 / 404 all count as "service responded" (init done)
if !HC_CODE! geq 200 if !HC_CODE! lss 500 exit /b 0
exit /b 1

:: ---- Status report row ----
:report_status
set "RS_NAME=%~1"
set "RS_PORT=%~2"
set "RS_URL=%~3"
call :is_port_listening !RS_PORT!
if !errorlevel! equ 0 (
    set "RS_LISTEN=!C_OK!YES!C_RESET!"
) else (
    set "RS_LISTEN=!C_ERR!NO!C_RESET!"
)
set "RS_HEALTH=!C_TIME!--!C_RESET!"
if not "!RS_URL!"=="-" (
    call :health_check "!RS_URL!"
    if !errorlevel! equ 0 ( set "RS_HEALTH=!C_OK!OK!C_RESET!" ) else ( set "RS_HEALTH=!C_WARN!FAIL!C_RESET!" )
)
echo   !RS_NAME!                    !RS_PORT!      !RS_LISTEN!      !RS_HEALTH!
goto :eof

:: ---- Log rotation (archive if over threshold) ----
:rotate_log
set "RL_FILE=%~1"
if not exist "!RL_FILE!" goto :eof
set "RL_SIZE=0"
for %%F in ("!RL_FILE!") do set "RL_SIZE=%%~zF"
if !RL_SIZE! lss !LOG_MAX_SIZE! goto :eof
set "RL_STAMP=%date:~0,4%%date:~5,2%%date:~8,2%_%time:~0,2%%time:~3,2%%time:~6,2%"
set "RL_STAMP=!RL_STAMP: =0!"
call :log_info "Log !RL_FILE! too large (!RL_SIZE! bytes); archiving ..."
move /y "!RL_FILE!" "!LOG_BACKUP_DIR!\%~n1_!RL_STAMP!%~x1" >nul 2>&1
goto :eof

:: ---- Auto-detect PostgreSQL service name ----
:autodetect_pg_service
set "PG_SERVICE_DETECTED="
for /f "tokens=2" %%s in ('sc query state^= all ^| findstr /i "SERVICE_NAME postgresql"') do (
    if not defined PG_SERVICE_DETECTED set "PG_SERVICE_DETECTED=%%s"
)
goto :eof

:: ---- Go version detection ----
:detect_go_version
set "GO_VER_STR="
set "GO_VER_OK="
go version >nul 2>&1
if !errorlevel! neq 0 goto :eof
for /f "delims=" %%a in ('go version 2^>^&1') do set "GO_VER_STR=%%a"
for /f "tokens=3" %%a in ("!GO_VER_STR!") do set "GO_VER_TOKEN=%%a"
:: GO_VER_TOKEN looks like go1.21.0
set "GO_VER_NUM=!GO_VER_TOKEN:go=!"
call :parse_version "!GO_VER_NUM!"
set "GV_MAJ=!VER_MAJOR!"
set "GV_MIN=!VER_MINOR!"
call :ver_ge !GV_MAJ! !GV_MIN! !GO_MIN_MAJOR! !GO_MIN_MINOR!
if !errorlevel! equ 0 set "GO_VER_OK=1"
goto :eof

:: ---- Node version detection ----
:detect_node_version
set "NODE_VER_STR="
set "NODE_VER_OK="
node --version >nul 2>&1
if !errorlevel! neq 0 goto :eof
for /f "delims=" %%a in ('node --version 2^>^&1') do set "NODE_VER_STR=%%a"
:: looks like v18.16.0
set "NODE_VER_NUM=!NODE_VER_STR:v=!"
call :parse_version "!NODE_VER_NUM!"
set "NV_MAJ=!VER_MAJOR!"
set "NV_MIN=!VER_MINOR!"
call :ver_ge !NV_MAJ! !NV_MIN! !NODE_MIN_MAJOR! !NODE_MIN_MINOR!
if !errorlevel! equ 0 set "NODE_VER_OK=1"
goto :eof

:: ---- Python version detection (for SQLMap subprocess) ----
:detect_python_version
set "PYTHON_VER_STR="
set "PYTHON_VER_OK="
if not defined PYTHON_BIN (
    :: Re-probe in case the env section ran before this subroutine
    for %%P in (python python3 py) do (
        where %%P >nul 2>&1
        if !errorlevel! equ 0 if not defined PYTHON_BIN (
            for /f "delims=" %%p in ('where %%P') do ( if not defined PYTHON_BIN set "PYTHON_BIN=%%p" )
        )
    )
)
if not defined PYTHON_BIN goto :eof
:: Probe: "python --version" outputs "Python 3.11.5" to stdout
for /f "delims=" %%a in ('"!PYTHON_BIN!" --version 2^>^&1') do (
    if not defined PYTHON_VER_STR set "PYTHON_VER_STR=%%a"
)
if not defined PYTHON_VER_STR goto :eof
:: Strip non-digits, expect 3.11.5 -> take first two numeric tokens
set "PYTHON_VER_NUM=!PYTHON_VER_STR:Python=!"
set "PYTHON_VER_NUM=!PYTHON_VER_NUM: =!"
call :parse_version "!PYTHON_VER_NUM!"
set "PV_MAJ=!VER_MAJOR!"
set "PV_MIN=!VER_MINOR!"
call :ver_ge !PV_MAJ! !PV_MIN! !PYTHON_MIN_MAJOR! !PYTHON_MIN_MINOR!
if !errorlevel! equ 0 set "PYTHON_VER_OK=1"
goto :eof

:: ---- Version compare: (maj1,min1) >= (maj2,min2) -> errorlevel 0 ----
:ver_ge
set "VG_MAJ=%~1"
set "VG_MIN=%~2"
set "VG_MIN_MAJ=%~3"
set "VG_MIN_MIN=%~4"
if !VG_MAJ! gtr !VG_MIN_MAJ! exit /b 0
if !VG_MAJ! lss !VG_MIN_MAJ! exit /b 1
if !VG_MIN! geq !VG_MIN_MIN! exit /b 0
exit /b 1

:: ---- Parse version string -> VER_MAJOR / VER_MINOR (digits only) ----
:: Safe digit extraction: uses non-digit chars as delimiters so the first
:: token is the leading numeric run. Never corrupts the variable.
:parse_version
set "PV_IN=%~1"
set "VER_MAJOR=0"
set "VER_MINOR=0"
for /f "tokens=1,2 delims=." %%x in ("!PV_IN!") do (
    for /f "tokens=1 delims=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_+-/ " %%d in ("%%x") do set "VER_MAJOR=%%d"
    for /f "tokens=1 delims=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_+-/ " %%d in ("%%y") do set "VER_MINOR=%%d"
)
if "!VER_MAJOR!"=="" set "VER_MAJOR=0"
if "!VER_MINOR!"=="" set "VER_MINOR=0"
goto :eof

:: ---- Ask to open browser after startup ----
:ask_open_browser
echo.
set "openbrowser="
set /p openbrowser=Open browser to Dashboard? (Y/N):
if /i "!openbrowser!"=="Y" (
    start "" "http://localhost:!DASHBOARD_PORT!"
    call :log_ok "Browser opened"
)
goto :eof
