@echo off
cd /d "%~dp0dashboard"
call npm run dev -- --port 4000 --host

