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
Add-Content "$pkg\app.zip" 'x'
Run 'испорченный архив: стоп' 1
Get-Process python, pythonw -ErrorAction SilentlyContinue | Select-Object Name, Id, Path | Out-String | Write-Host
exit [int]$script:bad
