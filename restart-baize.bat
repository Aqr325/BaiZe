@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "LOG=%~dp0restart-baize.log"

rem Record every step so failures are diagnosable even if the window flashes away.
echo [BAT %DATE% %TIME%] launcher started >> "%LOG%"

rem --- Admin check via High integrity SID (dependency-free) ---
whoami /groups | findstr /c:"S-1-16-12288" >nul 2>&1
if %errorlevel% equ 0 goto :admin

rem --- Not elevated: request UAC elevation ---
echo [BAT %DATE% %TIME%] not elevated, requesting UAC >> "%LOG%"
echo ============================================
echo  BaiZe migration needs administrator privileges.
echo  Requesting elevation... (click Yes on the UAC prompt)
echo  If NO UAC dialog appears, close this window, then
echo  RIGHT-CLICK this file and choose "Run as administrator".
echo ============================================
echo.
powershell -NoProfile -Command "try { Start-Process -FilePath '%~f0' -Verb RunAs -ErrorAction Stop; 'elevation-request-issued' } catch { 'ELEVATE-FAILED: ' + $_.Exception.Message; pause }" >> "%LOG%" 2>&1
echo [BAT %DATE% %TIME%] launcher window exiting >> "%LOG%"
exit /b

:admin
echo [BAT %DATE% %TIME%] running as admin, invoking ps1 >> "%LOG%"
rem ps1 writes all progress to stdout; bat captures it into the same LOG via redirect.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0restart-baize.ps1" >> "%LOG%" 2>&1
echo [BAT %DATE% %TIME%] ps1 finished, exit code %errorlevel% >> "%LOG%"
echo.
echo Done. Check restart-baize.log for details.
echo.
pause
endlocal
