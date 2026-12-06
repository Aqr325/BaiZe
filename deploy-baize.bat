@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "LOG=%~dp0deploy-baize.log"

echo [DEPLOY %DATE% %TIME%] started >> "%LOG%"

whoami /groups | findstr /c:"S-1-16-12288" >nul 2>&1
if %errorlevel% equ 0 goto :admin

echo ============================================
echo  BaiZe deploy: replace baize.exe with new build.
echo  Requesting elevation... (click Yes on the UAC prompt)
echo ============================================
echo.
powershell -NoProfile -Command "try { Start-Process -FilePath '%~f0' -Verb RunAs -ErrorAction Stop; 'elevation-request-issued' } catch { 'ELEVATE-FAILED: ' + $_.Exception.Message; pause }" >> "%LOG%" 2>&1
echo [DEPLOY %DATE% %TIME%] launcher exiting >> "%LOG%"
exit /b

:admin
echo [DEPLOY %DATE% %TIME%] running as admin >> "%LOG%"

echo [DEPLOY] stopping BAIZE service...
echo stop-baize >> "%LOG%"
powershell -NoProfile -Command "Stop-Service BAIZE -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 3" >> "%LOG%" 2>&1

echo [DEPLOY] replacing baize.exe...
if exist "%~dp0baize.new.exe" (
  copy /y "%~dp0baize.new.exe" "%~dp0baize.exe" >> "%LOG%" 2>&1
  echo replace-ok >> "%LOG%"
) else (
  echo replace-skip: baize.new.exe missing >> "%LOG%"
)

echo [DEPLOY] starting BAIZE service...
powershell -NoProfile -Command "Start-Service BAIZE -ErrorAction SilentlyContinue; Start-Sleep -Seconds 3" >> "%LOG%" 2>&1
powershell -NoProfile -Command "Get-Service BAIZE -ErrorAction SilentlyContinue | Select-Object Name,Status | Format-Table -AutoSize" >> "%LOG%" 2>&1

echo [DEPLOY %DATE% %TIME%] done >> "%LOG%"
echo.
echo Done. Check deploy-baize.log for details.
echo.
pause
endlocal
