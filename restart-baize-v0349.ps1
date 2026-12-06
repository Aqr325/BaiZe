$ErrorActionPreference = 'Stop'
$root = "D:\workbuddy workspace\2026-11-19-18-01-36\ARTEX"
$log = Join-Path $root "restart-baize-v0349.log"

function Log($msg) {
  $msg | Out-File -FilePath $log -Append -Encoding utf8
}

"START $(Get-Date -Format o)" | Out-File -FilePath $log -Encoding utf8
try {
  $svc = Get-Service BAIZE -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status -eq 'Running') {
    Stop-Service BAIZE -Force -ErrorAction Stop
    Log "stopped BAIZE (was Running)"
  } elseif ($svc) {
    Log "BAIZE already $($svc.Status) (skip stop)"
  } else {
    Log "BAIZE service not found (skip stop)"
  }
  Start-Sleep -Seconds 3

  $new = Join-Path $root "baize.new.exe"
  if (Test-Path $new) {
    Copy-Item $new (Join-Path $root "baize.exe") -Force -ErrorAction Stop
    Log "replaced baize.exe with baize.new.exe"
  } else {
    Log "WARN: baize.new.exe missing, keeping existing baize.exe"
  }

  Start-Service BAIZE -ErrorAction Stop
  Log "started BAIZE"
} catch {
  Log "ERR: $($_.Exception.Message)"
}
Start-Sleep -Seconds 6
$svc = Get-Service BAIZE -ErrorAction SilentlyContinue
if ($svc) { Log "svc status: $($svc.Status)" }
Log "END $(Get-Date -Format o)"
