@echo off
rem ============================================================================
rem  BaiZe one-key installer (Windows) - launcher
rem
rem  Double-click this file. It asks for administrator rights, then runs
rem  install.ps1 which locates the binary, prepares PostgreSQL, writes
rem  config.json (never overwriting an existing one), starts the server and
rem  health-checks it.
rem
rem  Extra options are passed straight through to install.ps1:
rem    install.bat -Autostart
rem    install.bat -SkipDb
rem    install.bat -Binary "C:\path\to\baize.exe"
rem
rem  Pure ASCII + CRLF on purpose. Do NOT re-save as UTF-8/LF.
rem ============================================================================
setlocal

cd /d "%~dp0"

net session >nul 2>&1
if errorlevel 1 (
    echo [i] Requesting administrator privileges...
    echo     Please click "Yes" in the UAC dialog.
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"%~dp0install.ps1\"','%*'"
    if errorlevel 1 (
        echo [x] Elevation failed. Right-click this file -^> "Run as administrator".
        pause
        exit /b 1
    )
    exit /b 0
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
echo.
echo [i] Installer finished. Exit code: %ERRORLEVEL%
pause
exit /b %ERRORLEVEL%