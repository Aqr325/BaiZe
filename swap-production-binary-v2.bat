@echo off
setlocal enabledelayedexpansion
REM ============================================================
REM  BaiZe v0.3.58 - robust production swap (v2)
REM  MUST run as Administrator.
REM  Pure ASCII + CRLF on purpose.
REM  Fixes v1: tolerate already-stopped service, no port-check
REM  false-positive from TIME_WAIT, explicit step results.
REM ============================================================

set "ROOT=%~dp0"
cd /d "%ROOT%"

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Administrator required. Right-click -^> Run as administrator.
    pause
    exit /b 1
)

echo [1/6] Stopping BAIZE service ^(ok if already stopped^)...
baizesvc.exe stop >nul 2>&1
timeout /t 3 /nobreak >nul
echo       stop issued.

echo [2/6] Backing up old binary and installing new one...
if exist "baize.exe" (
  if not exist "baize.exe.pre-swap-backup" (
    copy /Y "baize.exe" "baize.exe.pre-swap-backup" >nul
    echo       Backup created: baize.exe.pre-swap-backup
  )
)
if not exist "dist\windows\baize-v0.3.58.exe" (
    echo [ERROR] Missing dist\windows\baize-v0.3.58.exe
    pause
    exit /b 1
)
copy /Y "dist\windows\baize-v0.3.58.exe" "baize.exe" >nul
if errorlevel 1 (
    echo [ERROR] Copy failed - old exe may be locked. Service not restarted.
    echo       Manually kill baize.exe in Task Manager then retry.
    pause
    exit /b 1
)
echo       new binary installed.

echo [3/6] Verify installed hash...
for /f "tokens=1" %%H in ('certutil -hashfile baize.exe SHA256 ^| findstr /v "hash" ^| findstr /v "CertUtil"') do set "NEWHASH=%%H"
echo       installed SHA256: !NEWHASH!
set "EXPECTED=unknown"
for /f "tokens=1" %%E in (dist\windows\baize-v0.3.58.exe.sha256) do set "EXPECTED=%%E"
echo       expected SHA256 : !EXPECTED!
if /i not "!NEWHASH!"=="!EXPECTED!" (
    echo [WARN] installed hash does NOT match dist manifest - investigate before use.
)

echo [4/6] Starting BAIZE service...
baizesvc.exe start
timeout /t 12 /nobreak >nul

echo [5/6] Process check...
tasklist | findstr /i "baize.exe" >nul
if errorlevel 1 (
    echo [WARN] baize.exe not visible yet, waiting 8s more...
    timeout /t 8 /nobreak >nul
)

echo [6/6] Self-check...
curl -s -m 6 -o nul -w "       /api/health HTTP=%%{http_code}\n" "http://127.0.0.1:8787/api/health"
curl -s -m 6 -o nul -w "       /          HTTP=%%{http_code}\n" "http://127.0.0.1:8787/"
curl -s -m 6 -o nul -w "       /setup     HTTP=%%{http_code}\n" "http://127.0.0.1:8787/setup"

echo.
echo Done. Health=200 means swap succeeded.
echo If health=000, service failed to start - check baizesvc.log.
echo Rollback: run swap-rollback.bat as admin.
pause
