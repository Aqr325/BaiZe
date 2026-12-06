$ErrorActionPreference = 'Stop'
$root = "D:\workbuddy workspace\2026-11-19-18-01-36\ARTEX"

# NOTE: This script does NOT write restart-baize.log itself.
# restart-baize.bat captures its stdout/stderr via `>> "%LOG%" 2>&1`,
# avoiding the file-handle lock conflict that previously made every
# internal Out-File fail with "file in use by another process".

"START $(Get-Date -Format o)"

# --- 1. Stop old ARTEX service (if present) ---
$old = Get-Service ARTEX -ErrorAction SilentlyContinue
if ($old) {
  try {
    Stop-Service ARTEX -Force -ErrorAction Stop
    "stop old ARTEX: ok"
  } catch {
    "stop old ARTEX: ERR $($_.Exception.Message)"
  }
  Start-Sleep -Seconds 2
} else {
  "stop old ARTEX: not found (skip)"
}

# --- 2. Stage new main binary (baize.new.exe -> baize.exe) ---
try {
  if (Test-Path (Join-Path $root "baize.new.exe")) {
    Copy-Item (Join-Path $root "baize.new.exe") (Join-Path $root "baize.exe") -Force -ErrorAction Stop
    "copy baize.new.exe -> baize.exe: ok"
  } else {
    "copy: baize.new.exe missing, using existing baize.exe"
  }
} catch {
  "copy: ERR $($_.Exception.Message)"
}

# --- 3. Register new BAIZE service (only if not yet registered) ---
$new = Get-Service BAIZE -ErrorAction SilentlyContinue
if (-not $new) {
  try {
    Push-Location $root
    & ".\baizesvc.exe" install 2>&1 | ForEach-Object { "install output: $_" }
    if ($LASTEXITCODE -ne 0) { throw "baizesvc install exited with code $LASTEXITCODE" }
    Pop-Location
    "install BAIZE: ok"
  } catch {
    Pop-Location
    "install BAIZE: ERR $($_.Exception.Message)"
    # Rollback: try to restore old service to avoid no-service state.
    if ($old) { Start-Service ARTEX -ErrorAction SilentlyContinue }
    "rollback: tried to restore ARTEX service"
    throw "install failed, aborting migration"
  }
} else {
  "install BAIZE: already registered (skip)"
}

# --- 4. Delete old ARTEX service (after BAIZE registered) ---
if ($old) {
  try {
    & sc.exe delete ARTEX 2>&1 | ForEach-Object { "delete output: $_" }
    if ($LASTEXITCODE -ne 0) { throw "sc delete ARTEX exited with code $LASTEXITCODE" }
    "delete old ARTEX: ok"
  } catch {
    "delete old ARTEX: ERR $($_.Exception.Message)"
  }
}

# --- 5. Start BAIZE service ---
try {
  Start-Service BAIZE -ErrorAction Stop
  "start BAIZE: ok"
} catch {
  "start BAIZE: ERR $($_.Exception.Message)"
}
Start-Sleep -Seconds 3

$svc = Get-Service BAIZE -ErrorAction SilentlyContinue
if ($svc) { "svc status: $($svc.Status)" } else { "svc: not found" }
"END $(Get-Date -Format o)"
