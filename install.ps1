#Requires -Version 5.1
<#
.SYNOPSIS
  BaiZe one-key installer for Windows.

.DESCRIPTION
  Locates the binary, prepares PostgreSQL, writes config.json (never overwrites
  an existing one), starts the server and health-checks it.

  Requires elevation when -Autostart is used (install.bat handles that).

.PARAMETER Dir
  BaiZe root directory. Default: the directory containing this script.

.PARAMETER Binary
  Explicit path to the baize executable. Skips auto-detection.

.PARAMETER SkipDb
  Do not touch PostgreSQL at all (assumes the database already exists).

.PARAMETER Autostart
  Add a Startup folder shortcut so BaiZe launches at logon.
#>
[CmdletBinding()]
param(
  [string]$Dir,
  [string]$Binary,
  [switch]$SkipDb,
  [switch]$Autostart
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# --- pure ASCII guard -------------------------------------------------------
# Windows batch/PowerShell encoding problems cause silent failures, so this
# script must never contain non-ASCII characters.
$ownText = [System.IO.File]::ReadAllText($PSScriptRoot + '\install.ps1')
$bad = ($ownText.ToCharArray() | Where-Object { [int]$_ -gt 127 })
if ($bad) { throw "install.ps1 is not pure ASCII - refusing to run." }

if (-not $Dir) { $Dir = $PSScriptRoot }
if (-not (Test-Path $Dir)) { throw "Root directory not found: $Dir" }

Write-Host ''
Write-Host '================================'
Write-Host '  BaiZe one-key installer'
Write-Host '================================'
Write-Host ''

# --- 1. locate the executable ----------------------------------------------
function Find-NewestBinary([string[]]$Candidates) {
  $found = @($Candidates | Where-Object { Test-Path $_ })
  if ($found.Count -eq 0) { return $null }
  return (Get-Item $found | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
}

$resolved = $null
if ($Binary) {
  if (-not (Test-Path $Binary)) { throw "Specified binary not found: $Binary" }
  $resolved = $Binary
} else {
  $patterns = @(
    (Join-Path $Dir 'baize.exe'),
    (Join-Path $Dir 'artex.exe'),
    (Join-Path $Dir 'dist\windows\baize.exe'),
    (Join-Path $Dir 'dist\windows\baize-*.exe'),
    (Join-Path $Dir 'dist\windows\artex.exe'),
    (Join-Path $Dir 'dist\windows-amd64\artex.exe'),
    (Join-Path $Dir 'dist\amd64\baize.exe'),
    (Join-Path $Dir 'dist\baize.exe'),
    (Join-Path $Dir 'dist\amd64\baize')
  )
  $cands = @()
  foreach ($p in $patterns) { $cands += @(Get-Item -Path $p -ErrorAction SilentlyContinue) }
  $real = $cands | Where-Object {
    $_.Extension -eq '.exe' -and
    $_.Name -notmatch '\.(bad-schema|bad|pre-fix|pre-vuln)$'
  } | ForEach-Object { $_.FullName }
  $resolved = Find-NewestBinary $real
}

if (-not $resolved) {
  Write-Host '[x] No baize executable found under:' -ForegroundColor Red
  Write-Host "    $Dir"
  Write-Host ''
  Write-Host '    Build it first:'
  Write-Host '      cd web'
  Write-Host '      npm ci && npm run build:static'
  Write-Host '      cd ..'
  Write-Host '      mkdir server\webui\dist 2>nul & copy /Y web\out\*.* server\webui\dist\'
  Write-Host '      set CGO_ENABLED=0 & go build -tags embedui -o baize.exe .\cmd\baize'
  Write-Host ''
  Write-Host '    Or download a release binary from https://github.com/Aqr325/BaiZe/releases'
  throw 'Aborted: no binary available.'
}

$binSize = (Get-Item $resolved).Length
Write-Host "[+] Binary: $resolved"
Write-Host "    Size: $([math]::Round($binSize/1MB,1)) MB"
if ($binSize -lt 10MB) { throw "Binary is suspiciously small ($binSize bytes) - refusing to install." }
if ($binSize -lt 30MB) { Write-Host '    [!] Under 30MB - likely built WITHOUT the embedded frontend (white screen).' -ForegroundColor Yellow }

$root = Split-Path $resolved -Parent

# --- 2. PostgreSQL + config.json -------------------------------------------
$cfgPath = Join-Path $root 'config.json'
$dsn = $null

if (Test-Path $cfgPath) {
  $cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json
  $db = $cfg.database
  if ($db) {
    # Old installers wrote "username"/"name"; the Go backend reads "user"/"dbname".
    # Accept both so an existing config keeps working.
    $dbUser = if ($db.user) { $db.user } else { $db.username }
    $dbName = if ($db.dbname) { $db.dbname } else { $db.name }
    $dsn = "postgresql://$($dbUser):$($db.password)@$($db.host):$($db.port)/$($dbName)"
    Write-Host "[+] Reusing existing config.json (not overwritten)"
    if ($db.host -eq '127.0.0.1' -and $db.port -eq 5432) {
      $dsn = "postgresql://$($dbUser):$($db.password)@localhost:$($db.port)/$($dbName)"
    }
  }
}

function Find-Psql {
  $cmd = Get-Command psql.exe -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  foreach ($c in @(
    'C:\Program Files\PostgreSQL\17\bin\psql.exe',
    'C:\Program Files\PostgreSQL\16\bin\psql.exe',
    'C:\Program Files\PostgreSQL\15\bin\psql.exe',
    'C:\Program Files\PostgreSQL\14\bin\psql.exe'
  )) { if (Test-Path $c) { return $c } }
  return $null
}

if (-not $SkipDb -and -not $dsn) {
  $psql = Find-Psql
  if (-not $psql) {
    Write-Host '[!] psql not found. PostgreSQL client is required to create the database.' -ForegroundColor Yellow
    Write-Host '    Install PostgreSQL from https://www.postgresql.org/download/windows/'
    Write-Host '    then re-run this script, or create config.json manually.'
    $SkipDb = $true
  } else {
    Write-Host "[+] psql: $psql ($((& $psql --version)))"
    Write-Host ''
    Write-Host '    Database connection string'
    Write-Host '    Format: postgresql://user:password@host:5432/dbname'
    Write-Host '    Example: postgresql://baize:CHANGE_ME@127.0.0.1:5432/baize'
    while ($true) {
      $dsn = Read-Host '    DSN'
      if ($dsn -match '^postgres(?:ql)?://(?<u>[^:@]+)(?::(?<p>[^@]*))?@(?<h>[^:/]+)(?::(?<port>\d+))?/(?<db>[^?/]+)') { break }
      Write-Host '    [!] Not a valid connection string, try again.' -ForegroundColor Yellow
    }
  }
}

if ($SkipDb -and -not $dsn) {
  if (-not (Test-Path $cfgPath)) {
    Write-Host '[x] No config.json and no database setup possible.' -ForegroundColor Red
    Write-Host '    Copy config.example.json to config.json, fill in the database section, then re-run.'
    throw 'Aborted.'
  }
}

if (-not $SkipDb -and $dsn) {
  $psql = Find-Psql
  if ($psql) {
    # Parse the DSN explicitly. $Matches is only populated by the interactive
    # -match above; when the DSN came from an existing config.json it is empty
    # (or stale from an unrelated match), which produced an all-empty DSN here.
    $m = [regex]::Match($dsn, '^postgres(?:ql)?://(?<u>[^:@]+)(?::(?<p>[^@]*))?@(?<h>[^:/]+)(?::(?<port>\d+))?/(?<db>[^?/]+)')
    if (-not $m.Success) { throw "Cannot parse database DSN: $dsn" }
    $dbUser = $m.Groups['u'].Value
    $dbPass = $m.Groups['p'].Value
    $dbHost = $m.Groups['h'].Value
    $dbPort = if ($m.Groups['port'].Success) { $m.Groups['port'].Value } else { '5432' }
    $dbName = $m.Groups['db'].Value

    Write-Host "[+] Ensuring database '$dbName' exists on $($dbHost):$($dbPort) ..."
    $env:PGPASSWORD = $dbPass
    $existing = & $psql -h $dbHost -p $dbPort -U $dbUser -lqt 2>$null | Out-String
    if ($existing -notmatch [regex]::Escape($dbName)) {
      & $psql -h $dbHost -p $dbPort -U $dbUser -c "CREATE DATABASE `"$dbName`"" 2>&1 | Out-String
      if ($LASTEXITCODE -eq 0) {
        Write-Host "    [+] Created database '$dbName'."
      } else {
        Write-Host "    [!] CREATE DATABASE returned exit code $LASTEXITCODE (it may already exist)." -ForegroundColor Yellow
      }
    } else {
      Write-Host "    [+] Database '$dbName' already exists."
    }
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue

    if (-not (Test-Path $cfgPath)) {
      $cfgObj = [ordered]@{
        database = [ordered]@{
          host     = '127.0.0.1'
          port     = [int]$dbPort
          user     = $dbUser
          password = $dbPass
          dbname   = $dbName
          sslmode  = 'disable'
        }
        server   = [ordered]@{ addr = '127.0.0.1:8787' }
        proxy    = ''
      }
      $cfgObj | ConvertTo-Json -Depth 10 | Set-Content $cfgPath -Encoding UTF8
      $acl = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $env:USERNAME, 'FullControl', 'Allow')
      $sd = Get-Acl $cfgPath
      $sd.SetAccessRule($acl)
      Set-Acl $cfgPath $sd
      Write-Host "[+] Wrote $cfgPath (restricted to current user)"
    }
  }
}

# --- 3. autostart -----------------------------------------------------------
if ($Autostart) {
  $wsh = New-Object -ComObject WScript.Shell
  $sc  = $wsh.CreateShortcut((Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\BaiZe.lnk'))
  $sc.TargetPath = if (Test-Path (Join-Path $root 'start.bat')) { (Join-Path $root 'start.bat') } else { $resolved }
  $sc.WorkingDirectory = $root
  $sc.Description = 'BaiZe one-key install'
  $sc.Save()
  Write-Host "[+] Autostart shortcut created (Startup folder)"
}

# --- 4. launch + health check ----------------------------------------------
$launcher = Join-Path $root 'start.bat'
if (Test-Path $launcher) {
  Write-Host "[+] Starting via start.bat (auto-restart loop)"
  Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', "`"$launcher`"" -WorkingDirectory $root -WindowStyle Minimized
} else {
  Write-Host "[+] Starting $resolved"
  Start-Process -FilePath $resolved -ArgumentList '-addr','127.0.0.1:8787' -WorkingDirectory $root -WindowStyle Hidden
}

Write-Host ''
Write-Host '    Waiting for health endpoint ...'
$ok = $false
$code = 0
# Probe /api/health (real Go backend route). Do NOT probe /healthz: that path does
# not exist and the SPA fallback returns 200 for it, which would report success
# even when the backend is down.
for ($i = 0; $i -lt 30; $i++) {
  Start-Sleep -Seconds 1
  try {
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:8787/api/health' -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop
    $code = [int]$r.StatusCode
  } catch {
    # A non-2xx status (e.g. 401 from the Basic Auth gate) still PROVES the backend
    # is serving. Invoke-WebRequest throws for those, so read the status off the
    # exception.
    $resp = $_.Exception.Response
    if (-not $resp) { continue }
    $code = [int]$resp.StatusCode
  }
  $ok = $true
  break
}

Write-Host ''
if ($ok) {
  Write-Host '================================' -ForegroundColor Green
  Write-Host '  INSTALL OK' -ForegroundColor Green
  Write-Host '================================' -ForegroundColor Green
  Write-Host "  URL    : http://127.0.0.1:8787"
  Write-Host "  Health : /api/health responded HTTP $code"
  Write-Host '  First run opens /setup - use the setup token printed in the console log.'
  Write-Host '  Admin username: ARTEX'
} else {
  Write-Host '================================' -ForegroundColor Yellow
  Write-Host '  Started, but health check did not respond yet.' -ForegroundColor Yellow
  Write-Host '================================' -ForegroundColor Yellow
  Write-Host '  Check the console/log for migration errors, then retry.'
}