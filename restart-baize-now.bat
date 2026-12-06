@echo off
rem ============================================================
rem  Baize backend restart (elevation required)
rem
rem  baize.exe runs as LOCAL SYSTEM, so a non-admin process cannot
rem  kill it. Stopping/starting the BAIZE Windows service therefore
rem  requires UAC. Double-click this file and click Yes on the UAC
rem  prompt, or right-click and choose "Run as administrator".
rem
rem  Note: the project's pre-existing restart-baize.bat/.ps1 is a
rem  service MIGRATION script (ARTEX -> BAIZE) and never stops
rem  BAIZE, so it does not restart the backend. Use this one.
rem ============================================================
setlocal enabledelayedexpansion
chcp 65001 >nul
set "LOG=%~dp0restart-baize-now.log"

rem --- elevation self-check (net session only succeeds as admin) ---
net session >nul 2>&1
if errorlevel 1 (
    echo [restart] Administrator rights required - requesting UAC...
    echo           If no UAC dialog appears, close this window and
    echo           right-click this file -^> "Run as administrator".
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

echo. >> "%LOG%"
echo [restart] ==== %date% %time% ==== >> "%LOG%"

echo [1/4] Stopping BAIZE service...
powershell.exe -NoProfile -Command "Stop-Service -Name BAIZE -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2"
>> "%LOG%" echo [1/4] stopped

echo [2/4] Killing any leftover baize.exe child process...
taskkill /f /im baize.exe >> "%LOG%" 2>&1
timeout /t 2 /nobreak >nul
>> "%LOG%" echo [2/4] cleaned

echo [3/4] Starting BAIZE service...
powershell.exe -NoProfile -Command "Start-Service -Name BAIZE -ErrorAction SilentlyContinue"
timeout /t 3 /nobreak >nul
>> "%LOG%" echo [3/4] started

echo [4/4] Verifying service and process...
powershell.exe -NoProfile -Command "$s=(Get-Service BAIZE -ErrorAction SilentlyContinue).Status; $p=Get-CimInstance Win32_Process -Filter 'Name=''baize.exe''' -ErrorAction SilentlyContinue; $i=($p | Select-Object -First 1).ProcessId; $msg='[4/4] service='+$s+' pid='+$i; Write-Host ($msg.TrimStart('[')); Add-Content -Path '%LOG%' -Value $msg"

echo.
echo ============================================================
echo   Result above. Success = SERVICE=Running and a non-empty PID.
echo   Frontend URLs:
echo     http://127.0.0.1:8787   production (UI embedded in binary)
echo     http://127.0.0.1:3000   Next.js dev server (proxies /api)
echo ============================================================
echo.
pause
endlocal