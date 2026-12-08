@echo off
setlocal enabledelayedexpansion
REM ============================================================
REM  BaiZe v0.3.58 - swap production binary (with full frontend)
REM  MUST run as Administrator: right-click -> Run as administrator
REM  Pure ASCII + CRLF on purpose. Do NOT re-save as UTF-8/LF.
REM ============================================================

set "ROOT=%~dp0"
cd /d "%ROOT%"

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Administrator required. Right-click this file and choose "Run as administrator".
    pause
    exit /b 1
)

echo [1/6] Stopping BAIZE service...
baizesvc.exe stop
timeout /t 3 /nobreak >nul

echo [2/6] Checking port 8787...
netstat -ano | findstr ":8787 .*LISTENING" >nul
if not errorlevel 1 (
    echo [ERROR] Port 8787 still in use. Kill the process manually and retry.
    pause
    exit /b 1
)

echo [3/6] Backing up old binary...
if not exist "baize.exe.pre-swap-backup" (
    copy /Y "baize.exe" "baize.exe.pre-swap-backup" >nul
    echo       Backup created: baize.exe.pre-swap-backup
) else (
    echo       Backup already exists, skipping
)

echo [4/6] Installing new binary...
if not exist "dist\windows\baize-v0.3.58.exe" (
    echo [ERROR] Missing dist\windows\baize-v0.3.58.exe
    pause
    exit /b 1
)
copy /Y "dist\windows\baize-v0.3.58.exe" "baize.exe" >nul
if errorlevel 1 (
    echo [ERROR] Copy failed - old exe may be locked
    pause
    exit /b 1
)
echo       New binary installed

echo [5/6] Starting BAIZE service...
baizesvc.exe start
timeout /t 10 /nobreak >nul

echo [6/6] Self-check...
curl -s -m 5 -o nul -w "       /api/health HTTP=%%{http_code}\n" "http://127.0.0.1:8787/api/health"
curl -s -m 5 -o nul -w "       /          HTTP=%%{http_code}\n" "http://127.0.0.1:8787/"
curl -s -m 5 -o nul -w "       /setup     HTTP=%%{http_code}\n" "http://127.0.0.1:8787/setup"

echo.
echo Done. If / and /setup both return 200, the frontend is back.
echo Rollback: stop service, rename baize.exe.pre-swap-backup to baize.exe, start service.
pause
