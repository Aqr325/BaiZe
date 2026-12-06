@echo off
rem ============================================================
rem  Baize backend RESTART with hard verification (v2)
rem
rem  v1 bug: it used "|| Write-Host" inside a PowerShell -Command
rem  string. Windows PowerShell 5.1 does not support the ||
rem  operator, so the WHOLE string failed to parse and Stop-Service
rem  never ran. The service stayed Running and the script still
rem  logged "ok" -- a false success.
rem
rem  v2 uses cmd primitives only (net stop / net start / tasklist),
rem  captures every stage's output to the log, verifies the process
rem  actually disappears after stop, and requires the new PID to
rem  differ from the old one. Any failure prints FAIL.
rem
rem  Double-click and click Yes on the UAC prompt.
rem ============================================================
setlocal enabledelayedexpansion
chcp 65001 >nul
set "LOG=%~dp0restart-baize-now2.log"
set "URL=http://127.0.0.1:8787"

net session >nul 2>&1
if errorlevel 1 (
    echo [restart-v2] admin required, requesting UAC...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

echo. >> "%LOG%"
echo [restart-v2] ======== %date% %time% ======== >> "%LOG%"

rem ---------- capture OLD PID ----------
set "OLD="
for /f "tokens=2 delims=:" %%a in ('tasklist /fi "imagename eq baize.exe" /fo list 2^>nul ^| find "PID"') do set "OLD=%%a"
set "OLD=%OLD: =%"
echo [1/6] OLD baize.exe PID = %OLD% >> "%LOG%"

rem ---------- STOP ----------
net stop BAIZE > "%LOG%.stop" 2>&1
type "%LOG%.stop" >> "%LOG%"
sc query BAIZE | findstr "STATE" >> "%LOG%" 2>&1

rem ---------- verify processes are GONE ----------
set "n=0"
:wait_gone
tasklist /fi "imagename eq baize.exe" /fo list 2>nul | find "baize.exe" >nul 2>&1
if errorlevel 1 goto stopped
tasklist /fi "imagename eq baizesvc.exe" /fo list 2>nul | find "baizesvc.exe" >nul 2>&1
if not errorlevel 1 (
    set /a n+=1
    if !n! geq 20 (
        echo [1/6] FAIL: processes still alive after 20s >> "%LOG%"
        goto report_fail
    )
    timeout /t 1 /nobreak >nul
    goto wait_gone
)
goto stopped

:stopped
echo [2/6] stopped, waited !n!s >> "%LOG%"

rem ---------- START ----------
net start BAIZE > "%LOG%.start" 2>&1
type "%LOG%.start" >> "%LOG%"

rem ---------- wait for NEW baize.exe ----------
set "m=0"
:wait_new
tasklist /fi "imagename eq baize.exe" /fo list 2>nul | find "baize.exe" >nul 2>&1
if errorlevel 1 (
    set /a m+=1
    if !m! geq 20 (
        echo [3/6] FAIL: baize.exe did not come back after 20s >> "%LOG%"
        goto report_fail
    )
    timeout /t 1 /nobreak >nul
    goto wait_new
)

set "NEW="
for /f "tokens=2 delims=:" %%a in ('tasklist /fi "imagename eq baize.exe" /fo list 2^>nul ^| find "PID"') do set "NEW=%%a"
set "NEW=%NEW: =%"
echo [4/6] NEW baize.exe PID = %NEW% >> "%LOG%"

if "%NEW%"=="" (
    echo [4/6] FAIL: no PID readable >> "%LOG%"
    goto report_fail
)
if "%NEW%"=="%OLD%" (
    echo [4/6] FAIL: PID unchanged [PID %NEW%] - service was NOT restarted >> "%LOG%"
    goto report_fail
)

rem ---------- verify HTTP ----------
set "code=000"
for /f %%i in ('curl -s -o nul -w "%%{http_code}" "%URL%" 2^>nul') do set "code=%%i"
echo [5/6] HTTP %URL% = %code% >> "%LOG%"
if not "%code%"=="200" (
    echo [5/6] FAIL: backend not answering 200 >> "%LOG%"
    goto report_fail
)

echo [6/6] RESTART OK: %OLD% -^> %NEW% >> "%LOG%"
echo.
echo ============================================================
echo   SUCCESS - baize.exe restarted: %OLD% -^> %NEW%
echo   Backend + embedded frontend: %URL%  (HTTP %code%)
echo   Dev frontend still up:      http://127.0.0.1:3000
echo ============================================================
echo.
pause
endlocal
exit /b 0

:report_fail
echo.
echo ============================================================
echo   FAILED - see %LOG% for the exact stage and error text.
echo ============================================================
echo.
pause
endlocal
exit /b 1