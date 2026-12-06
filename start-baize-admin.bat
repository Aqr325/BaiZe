@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "LOG=%~dp0start-baize.log"

echo [START %DATE% %TIME%] started >> "%LOG%"

whoami /groups | findstr /c:"S-1-16-12288" >nul 2>&1
if %errorlevel% equ 0 goto :admin

powershell -NoProfile -Command "try { Start-Process -FilePath '%~f0' -Verb RunAs -ErrorAction Stop; 'elevation-request-issued' } catch { 'ELEVATE-FAILED: ' + $_.Exception.Message; pause }" >> "%LOG%" 2>&1
exit /b

:admin
echo [START %DATE% %TIME%] running as admin >> "%LOG%"
echo [START] starting BAIZE service...
sc.exe start BAIZE >> "%LOG%" 2>&1
ping -n 4 127.0.0.1 >nul
echo [START] query:
sc.exe query BAIZE >> "%LOG%" 2>&1
echo [START %DATE% %TIME%] done >> "%LOG%"
echo.
echo Done. Check start-baize.log for details.
pause
endlocal
