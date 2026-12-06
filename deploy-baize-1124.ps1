# 白泽部署收尾脚本（1124）：纯 copy + start，无 taskkill、无 pause。
# 非管理员时自行请求 UAC 提权后重入；完成写 DEPLOY-1124 SUCCESS 标志。
$ErrorActionPreference = 'Continue'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$dir = Resolve-Path $dir
$exe = Join-Path $dir 'baize.exe'
$new = Join-Path $dir 'baize.new.exe'
$log = Join-Path $dir 'deploy-baize-1124.log'

function Write-Log($msg) {
  $line = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
  Add-Content -Path $log -Value $line -Encoding UTF8
  Write-Host $line
}

# 已提权则直接执行；否则请求 UAC 后退出（提权进程会再次运行本脚本）。
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
  ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Log 'not-admin; requesting elevation'
  Start-Process powershell.exe -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$MyInvocation.MyCommand.Path)
  Write-Log 'elevation-requested; launcher exiting'
  exit
}

Write-Log 'admin: starting deploy'
if (-not (Test-Path $new)) { Write-Log "FAIL: $new missing"; exit 1 }

Stop-Service BAIZE -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3

$copyOk = $false
if (Copy-Item -Path $new -Destination $exe -Force -ErrorAction SilentlyContinue) { $copyOk = $true }
if (-not $copyOk) {
  # 文件锁：再停一次、多等两秒后重试一次。
  Stop-Service BAIZE -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 4
  if (Copy-Item -Path $new -Destination $exe -Force -ErrorAction SilentlyContinue) { $copyOk = $true }
}
if ($copyOk) { Write-Log ('replace-ok -> {0} B' -f (Get-Item $exe).Length) } else { Write-Log 'replace-FAIL' }

Start-Service BAIZE -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3
$svc = Get-Service BAIZE
Write-Log ('service-status=' + $svc.Status)

if ($copyOk -and $svc.Status -eq 'Running') { Write-Log 'DEPLOY-1124 SUCCESS' } else { Write-Log 'DEPLOY-1124 INCOMPLETE' }