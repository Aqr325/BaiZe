@echo off
setlocal enabledelayedexpansion
REM ============================================================
REM  BaiZe v0.3.60 production swap (Windows)
REM  MUST run as Administrator (right-click -> Run as administrator)
REM  Pure ASCII on purpose. Path: D:/workbuddy workspace\...\ARTEX
REM ============================================================
net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Please right-click this file and choose "Run as administrator".
    pause
    exit /b 1
)
cd /d "%~dp0"

echo [1/6] Stopping BAIZE service...
baizesvc.exe stop >nul 2>&1
timeout /t 4 /nobreak >nul

echo [2/6] Backing up current baize.exe -^> baize.exe.pre-swap-backup
if exist baize.exe copy /Y baize.exe baize.exe.pre-swap-backup >nul

echo [3/6] Installing v0.3.60...
if not exist "dist\windows\baize-v0.3.60.exe" (
    echo [ERROR] Missing dist\windows\baize-v0.3.60.exe
    pause & exit /b 1
)
copy /Y "dist\windows\baize-v0.3.60.exe" baize.exe >nul
if errorlevel 1 (
    echo [ERROR] Copy failed - old exe may be locked. Kill baize.exe in Task Manager, retry.
    pause & exit /b 1
)

echo [4/6] Verify installed SHA256...
for /f "tokens=1" %%H in ('certutil -hashfile baize.exe SHA256 ^| findstr /v "hash" ^| findstr /v "CertUtil"') do set "NEWHASH=%%H"
echo       installed SHA256: !NEWHASH!
set "EXPECT=83decc2bac71a1f1b88ce224c52a458807fc6f88aacc8996fdeaca24ac3402bb"
echo       expected  SHA256: !EXPECT!
if /i not "!NEWHASH!"=="!EXPECT!" (
    echo [WARN] installed hash does NOT match manifest - investigate before use.
    pause & exit /b 1
)

echo [5/6] Starting BAIZE service...
baizesvc.exe start
timeout /t 14 /nobreak >nul

echo [6/6] Self-check...
curl -s -m 8 -o nul -w "       /api/health HTTP=%%{http_code}\n" "http://127.0.0.1:8787/api/health"
curl -s -m 8 -o nul -w "       /          HTTP=%%{http_code}\n" "http://127.0.0.1:8787/"

echo.
echo Done. Health=200 means swap succeeded.
echo Rollback: swap-rollback.bat (restores baize.exe.pre-swap-backup).
pause
