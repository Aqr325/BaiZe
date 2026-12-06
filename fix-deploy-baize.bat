@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "LOG=%~dp0fix-deploy-baize.log"

echo [FIXDEPLOY %DATE% %TIME%] started >> "%LOG%"

whoami /groups | findstr /c:"S-1-16-12288" >nul 2>&1
if %errorlevel% equ 0 goto :admin

echo ============================================
echo  BaiZe fix deploy: stop service, kill stale exe, replace, restart.
echo  Requesting elevation... (click Yes on the UAC prompt)
echo ============================================
echo.
powershell -NoProfile -Command "try { Start-Process -FilePath '%~f0' -Verb RunAs -ErrorAction Stop; 'elevation-request-issued' } catch { 'ELEVATE-FAILED: ' + $_.Exception.Message; pause }" >> "%LOG%" 2>&1
echo [FIXDEPLOY %DATE% %TIME%] launcher exiting >> "%LOG%"
exit /b

:admin
echo [FIXDEPLOY %DATE% %TIME%] running as admin >> "%LOG%"

echo [FIXDEPLOY] stopping BAIZE service...
sc.exe stop BAIZE >> "%LOG%" 2>&1
ping -n 4 127.0.0.1 >nul

echo [FIXDEPLOY] killing stale baize.exe / baizesvc.exe...
taskkill /F /IM baize.exe >> "%LOG%" 2>&1
taskkill /F /IM baizesvc.exe >> "%LOG%" 2>&1
ping -n 3 127.0.0.1 >nul

echo [FIXDEPLOY] replacing baize.exe...
if exist "%~dp0baize.new.exe" (
  copy /y "%~dp0baize.new.exe" "%~dp0baize.exe" >> "%LOG%" 2>&1
  echo replace-ok >> "%LOG%"
) else (
  echo replace-skip: baize.new.exe missing >> "%LOG%"
)

echo [FIXDEPLOY] starting BAIZE service...
sc.exe start BAIZE >> "%LOG%" 2>&1
ping -n 4 127.0.0.1 >nul
sc.exe query BAIZE >> "%LOG%" 2>&1

echo [FIXDEPLOY %DATE% %TIME%] done >> "%LOG%"
echo.
echo Done. Check fix-deploy-baize.log for details.
echo.
pause
endlocal
