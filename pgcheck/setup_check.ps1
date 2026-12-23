# обкатка pc_setup.py: свежая папка, повтор, испорченный архив
$ErrorActionPreference = 'Stop'
$root = 'D:\fi_setup'; $pkg = 'D:\fi_pkg'
New-Item -ItemType Directory $root, $pkg | Out-Null
python -m venv "$root\.venv"
& "$root\.venv\Scripts\python.exe" -m pip install -q --only-binary=:all: psycopg==3.3.10 psycopg-binary==3.3.10 tzdata==2026.6 fastapi httpx websockets alembic pytest
Compress-Archive -Path pgcheck\stub\* -DestinationPath "$pkg\app.zip"
(Get-FileHash "$pkg\app.zip" -Algorithm SHA256).Hash.ToLower() + '  app.zip' | Set-Content -Encoding ascii "$pkg\app.zip.sha256"
Copy-Item pgcheck\pc_setup.py $pkg
$py = "$root\.venv\Scripts\python.exe"
function Run($name, $want) {
  $out = & $py -I "$pkg\pc_setup.py" --root $root 2>&1 | Out-String
  $ok = $LASTEXITCODE -eq $want
  Write-Host ($(if ($ok) {'OK   '} else {'FAIL '}) + "pc_setup: $name, код $LASTEXITCODE")
  Write-Host $out
  if (-not $ok) { $script:bad = 1 }
}
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Run 'первый запуск' 0
Run 'повтор пропускает готовое' 0
function Pack($text) {
  Set-Content -Encoding ascii pgcheck\stub\version.txt $text
  Compress-Archive -Force -Path pgcheck\stub\* -DestinationPath "$pkg\app.zip"
  (Get-FileHash "$pkg\app.zip" -Algorithm SHA256).Hash.ToLower() + '  app.zip' | Set-Content -Encoding ascii "$pkg\app.zip.sha256"
}
foreach ($mode in 'nopid', 'pid') {
  & $py -X utf8 pgcheck\leftover.py "$root\postgresql-18.7\bin" "$root\test_tmp" $mode 2>&1 | Out-String | Write-Host
  Pack "после $mode"
  $t = Get-Date
  Run "новая версия, осталась временная база ($mode)" 0
  $left = @(Get-CimInstance Win32_Process -Filter "Name='postgres.exe'").Count
  $olds = @(Get-ChildItem $root -Directory -Filter 'app_old_*').Count
  $ok = $left -eq 0 -and -not (Test-Path "$root\test_tmp") -and (Get-Content "$root\app\version.txt") -eq (Get-Content pgcheck\stub\version.txt)
  Write-Host ($(if ($ok) {'OK   '} else {'FAIL '}) + "после $mode`: процессов postgres $left, прошлых версий $olds, секунд $([int]((Get-Date) - $t).TotalSeconds)")
  if (-not $ok) { $script:bad = 1 }
}
# новая версия встала на место, но не запускается: должна вернуться прошлая и продолжить запись
$before = Get-Content "$root\app\version.txt"
Remove-Item "$root\run\calls.txt"
Pack 'broken'
Run 'новая версия не запускается: возвращается прошлая' 1
Start-Sleep 5
$live = (Test-NetConnection 127.0.0.1 -Port 54330 -WarningAction SilentlyContinue).TcpTestSucceeded
$calls = (Get-Content "$root\run\calls.txt") -join ' '
$ok = $live -and (Get-Content "$root\app\version.txt") -eq $before -and (Get-Content "$root\app.part\version.txt") -eq 'broken' -and $calls -eq 'dbstart backup migrate dbstop dbstop'
Write-Host ($(if ($ok) {'OK   '} else {'FAIL '}) + "возврат: работает $live, версия '$(Get-Content "$root\app\version.txt")', команды базы: $calls")
if (-not $ok) { $script:bad = 1 }
Pack 'fixed'
Run 'исправленная версия ставится после возврата' 0
Add-Content "$pkg\app.zip" 'x'
Run 'испорченный архив: стоп' 1
Get-Process python, pythonw -ErrorAction SilentlyContinue | Select-Object Name, Id, Path | Out-String | Write-Host
exit [int]$script:bad
