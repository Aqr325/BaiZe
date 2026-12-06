@echo off
rem  打开白泽控制台 —— 从你的桌面会话启动真实浏览器
rem  不走系统默认浏览器：本机默认浏览器注册表为空，start URL 会静默回落到
rem  WorkBuddy 内置浏览器，而它在隔离网络里连不上本机端口。直接全路径启动 Chrome。
setlocal
set "URL=http://127.0.0.1:8787"
set "CHROME=C:\Program Files\Google\Chrome\Application\chrome.exe"
set "EDGE=C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
if exist "%CHROME%" (
    start "" "%CHROME%" --no-first-run --no-default-browser-check "%URL%"
    goto :done
)
if exist "%EDGE%" (
    start "" "%EDGE%" --no-first-run --no-default-browser-check "%URL%"
    goto :done
)
start "" "%URL%"
:done
endlocal
exit /b 0
