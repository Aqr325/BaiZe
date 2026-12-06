@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"
set "LOG=%~dp0deploy-baize-1124.log"

rem ===== admin check: high-integrity SID S-1-16-12288 =====
whoami /groups | findstr /c:"S-1-16-12288" >nul 2>&1
if !errorlevel! equ 0 goto :admin

rem ===== not admin: request elevation, keep window open =====
echo.
echo  [!] 当前不是管理员权限，正在请求 UAC 提权...
echo      请在弹出的【用户账户控制】对话框中点【是】。
echo.
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
echo.
echo  [提示] 已发出提权请求。
echo         1. 如果上方出现了 UAC 对话框，点【是】，新窗口会自动完成部署。
echo         2. 如果没有出现 UAC 对话框，请关闭本窗口，
echo            右键本文件 - 以管理员身份运行。
echo         3. 若仍不行，打开【管理员 PowerShell】运行：
echo            powershell -ExecutionPolicy Bypass -File "%~f0"
echo.
echo  按任意键关闭本窗口...
pause >nul
exit /b

:admin
echo [DEPLOY-1124 %DATE% %TIME%] admin started >> "%LOG%"
echo  [!] 已获得管理员权限，开始部署...
echo.

rem stop service + kill any leftover child process
sc.exe stop BAIZE >> "%LOG%" 2>&1
taskkill /f /im baize.exe >> "%LOG%" 2>&1
timeout /t 3 /nobreak >nul

if exist "%~dp0baize.new.exe" (
  copy /y "%~dp0baize.new.exe" "%~dp0baize.exe" >> "%LOG%" 2>&1
  if !errorlevel! equ 0 (
    echo   [OK] baize.exe 已替换
    echo replace-ok >> "%LOG%"
  ) else (
    echo   [FAIL] baize.exe 替换失败，可能被占用
    echo replace-FAIL >> "%LOG%"
  )
) else (
  echo   [WARN] baize.new.exe 不存在，跳过替换
  echo replace-skip: baize.new.exe missing >> "%LOG%"
)

sc.exe start BAIZE >> "%LOG%" 2>&1
timeout /t 3 /nobreak >nul
sc.exe query BAIZE >> "%LOG%" 2>&1

echo [DEPLOY-1124 SUCCESS %DATE% %TIME%] >> "%LOG%"
echo.
echo  ===== 部署完成，详见 deploy-baize-1124.log =====
echo  按任意键关闭本窗口...
pause >nul
endlocal
