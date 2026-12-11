@echo off
setlocal enabledelayedexpansion
REM ============================================================
REM  BaiZe - rollback to pre-swap binary
REM  MUST run as Administrator.
REM  Restores baize.exe.pre-swap-backup (the 12-09 working build).
REM ============================================================

set "ROOT=%~dp0"
cd /d "%ROOT%"

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Administrator required. Right-click -^> Run as administrator.
    pause
    exit /b 1
)

if not exist "baize.exe.pre-swap-backup" (
    echo [ERROR] No backup file found. Nothing to roll back to.
    pause
    exit /b 1
)

echo [1/4] Stopping BAIZE service...
baizesvc.exe stop >nul 2>&1
timeout /t 3 /nobreak >nul

echo [2/4] Restoring backup...
copy /Y "baize.exe.pre-swap-backup" "baize.exe" >nul
if errorlevel 1 (
    echo [ERROR] Restore failed.
    pause
    exit /b 1
)

echo [3/4] Starting BAIZE service...
baizesvc.exe start
timeout /t 10 /nobreak >nul

echo [4/4] Self-check...
curl -s -m 6 -o nul -w "       /api/health HTTP=%%{http_code}\n" "http://127.0.0.1:8787/api/health"

echo.
echo Rollback done. Backup SHA256:
certutil -hashfile baize.exe SHA256 | findstr /v "hash" | findstr /v "CertUtil"
echo Expected: 53200510d85ef417adfb9eb8ea7aafb6958623427d89780b1bc59739820571a9
pause
