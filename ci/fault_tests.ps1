# Сбой на каждом критическом шаге: блок шага в отдельной папке, одна внедрённая неисправность.
# Ожидается исключение (СТОП) и ни одной новой строки «ШАГ N: OK». НЕ часть инструкции.
S "---- Сбои на каждом шаге"
if (-not (Get-Command WT -ErrorAction SilentlyContinue) -or -not $global:MAIN_OK) { S 'FT SKIP: основной прогон не дошёл до конца'; return }
$CP = 'D:\crypto_platform'
function Fresh($name) {
  $d = "D:\wt\ft_$name"; Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d | Out-Null
  Copy-Item "$CP\requirements-py314.lock", "$CP\package.json", "$CP\package-lock.json", "$CP\verify_locks.py" $d
  return $d
}
function InDir($d, $i) { Push-Location $d; try { Invoke-Expression $global:blocks[$i] } finally { Pop-Location } }

$d = Fresh 1; Add-Content "$d\package.json" ' '
WT 'F1 шаг 1: изменён package.json (1 пробел) -> СТОП на хеше' { InDir $d 1 } $true 'хеш package.json' 'FT'
$d = Fresh 1b; New-Item -ItemType Directory "$d\node_modules" | Out-Null
WT 'F1b шаг 1: папка не чистая (node_modules) -> СТОП' { InDir $d 1 } $true 'node_modules' 'FT'
$d = Fresh 2; (Get-Content -Raw "$d\package-lock.json").Replace('https://registry.npmjs.org/react/-/react-', 'https://evil.invalid/react/-/react-') | Set-Content -NoNewline "$d\package-lock.json"
# rev7.4.1: шаг 2 теперь сначала закрепляет и сверяет SHA-256 входных файлов (Lock-Inputs), поэтому изменённый
# package-lock останавливается раньше, на хеше. Ожидание то же (СТОП, без ШАГ 2: OK); проверка самого verify_locks.py
# на чужой адрес сохранена отдельным тестом F2v на той же изменённой копии. rev7.6: trap берётся из самого блока шага 2
# (раньше была его копия в тесте): тест, который сам пишет в лог, больше не может ссылаться на причину в логе.
$trap2v = @($global:blocks[2] -split '\r?\n' | Where-Object { $_ -match '^  trap \{ \$m = ' })
WT 'F2 шаг 2: в package-lock чужой адрес архива -> СТОП' { InDir $d 2 } $true 'package-lock.json при закреплении: SHA-256' 'FT'
WT 'F2v verify_locks.py locks на той же изменённой копии (как в шаге 2 до 7.4.1) -> СТОП на чужом адресе' {
  Push-Location $d
  if ($trap2v.Count -ne 1) { throw "тест: в шаге 2 строк trap $($trap2v.Count)" }
  try { Invoke-Expression ("& {`n  `$ErrorActionPreference = 'Stop'`n" + $trap2v[0] + "`n  Run `$CHKPY -I -B verify_locks.py locks . `"--req=`$REQ`"`n}") } finally { Pop-Location } } $true 'evil.invalid' 'FT'
$is = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$pe0 = (Get-ItemProperty $is).ProxyEnable; $ps0 = (Get-ItemProperty $is).ProxyServer
# rev7.6: Windows переписывает двоичные настройки (Connections) вслед за ProxyEnable, но обратно не сразу. Поэтому запоминаются и они:
# раньше F3 останавливался на этом остатке прокси, а не на snapshot_before.json, и это засчитывалось (AUDIT-010)
$bl0 = [ordered]@{}; foreach ($n in 'DefaultConnectionSettings', 'SavedLegacySettings') { $bl0[$n] = (Get-ItemProperty "$is\Connections" -ErrorAction SilentlyContinue).$n }
Set-ItemProperty $is ProxyEnable 1; Set-ItemProperty $is ProxyServer '127.0.0.1:9'
$d = Fresh 2b
WT 'F2b шаг 2: включён системный прокси Windows -> СТОП до запросов к PyPI/npm' { InDir $d 2 } $true 'системный прокси' 'FT'
Set-ItemProperty $is ProxyEnable $(if ($null -ne $pe0) { $pe0 } else { 0 }); if ($null -ne $ps0) { Set-ItemProperty $is ProxyServer $ps0 } else { Remove-ItemProperty $is ProxyServer -ErrorAction SilentlyContinue }
foreach ($n in $bl0.Keys) { if ($null -ne $bl0[$n]) { Set-ItemProperty "$is\Connections" $n ([byte[]]$bl0[$n]) } elseif (Test-Path "$is\Connections") { Remove-ItemProperty "$is\Connections" $n -ErrorAction SilentlyContinue } }
$d = Fresh 3; Set-Content "$d\snapshot_before.json" '{}'
WT 'F3 шаг 3: snapshot_before.json уже есть (не перезаписывается) -> СТОП' { InDir $d 3 } $true 'уже существует: старый снимок не перезаписывается' 'FT'
$d = Fresh 4
# rev7.6: установщика нет; второй запуск шага 4 останавливается на уже существующей своей копии и ничего в ней не меняет
$py0 = Tree-Digest $PYTARGET; $zip0 = (Get-Item -LiteralPath $PYZIP).LastWriteTimeUtc.Ticks
WT 'F4 шаг 4: своя копия Python уже есть (после основного прогона) -> СТОП до скачивания' { InDir $d 4 } $true 'уже есть D:\crypto_platform\python.3.14.11.nupkg' 'FT'
WT 'F4b шаг 4: своя копия и пакет не изменились ни на байт' {
  Need ((Tree-Digest $PYTARGET) -ceq $py0 -and (Get-Item -LiteralPath $PYZIP).LastWriteTimeUtc.Ticks -eq $zip0) 'своя копия изменилась' } $false '' 'FT'
$d = Fresh 5; $env:HTTPS_PROXY = 'http://127.0.0.1:9'
WT 'F5 шаг 5: задан HTTPS_PROXY -> СТОП до создания venv' { InDir $d 5 } $true 'HTTPS_PROXY' 'FT'
Remove-Item Env:HTTPS_PROXY
WT 'F5b шаг 5: .venv не создан' { Need (-not (Test-Path "$d\.venv")) '.venv есть' } $false '' 'FT'
$d = Fresh 5c; $env:REQUESTS_CA_BUNDLE = 'C:\evil.pem'
WT 'F5c шаг 5: задан REQUESTS_CA_BUNDLE -> СТОП' { InDir $d 5 } $true 'REQUESTS_CA_BUNDLE' 'FT'
Remove-Item Env:REQUESTS_CA_BUNDLE
$d = Fresh 6; $env:NODE_OPTIONS = '--require C:\evil.js'
WT 'F6 шаг 6: задан NODE_OPTIONS -> СТОП до npm' { InDir $d 6 } $true 'NODE_OPTIONS' 'FT'
Remove-Item Env:NODE_OPTIONS
$env:NODE_TLS_REJECT_UNAUTHORIZED = '0'
WT 'F6b шаг 6: NODE_TLS_REJECT_UNAUTHORIZED=0 -> СТОП' { InDir $d 6 } $true 'NODE_TLS_REJECT_UNAUTHORIZED' 'FT'
Remove-Item Env:NODE_TLS_REJECT_UNAUTHORIZED
WT 'F6c шаг 6: node_modules не создан' { Need (-not (Test-Path "$d\node_modules")) 'node_modules есть' } $false '' 'FT'
# Для шага 7 свежий снимок «до» в отдельной папке (шаг 3 там же): тесты выше сами меняют систему
$d = Fresh 7; InDir $d 3
Set-Content -Encoding UTF8 D:\crypto_paper\bot\injected.py 'x = 1'
WT 'F7 шаг 7: новый файл в D:\crypto_paper\bot -> СТОП' { InDir $d 7 } $true 'injected.py' 'FT'
Remove-Item D:\crypto_paper\bot\injected.py
$d = Fresh 7b; InDir $d 3
[Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ';C:\evil_user_path', 'User')
WT 'F7b шаг 7: изменён PATH пользователя -> СТОП' { InDir $d 7 } $true 'evil_user_path' 'FT'
[Environment]::SetEnvironmentVariable('Path', ([Environment]::GetEnvironmentVariable('Path', 'User')).Replace(';C:\evil_user_path', ''), 'User')

# Шаг 0 последним: он переопределяет глобальные переменные окна
$b0 = $global:blocks[0] -replace [regex]::Escape('D:\crypto_platform'), 'D:\wt\ft0'
New-Item -ItemType Directory -Force D:\wt\ft0, D:\wt\fakenode, D:\wt\fakenpm | Out-Null
$oldPath = $env:Path
Copy-Item $CHKPY D:\wt\fakenode\node.exe
# rev7.5: Node берётся не из PATH, а из своей копии; чужой node.exe подставляется на её место (в PATH: SEPNODE-05)
function FtOwn { & { $ErrorActionPreference = 'Stop'; trap { "СТОП: $($_.Exception.Message -replace '^СТОП: ', '')" | Log; break }; Assert-OwnNode } }
$nd0 = $global:NODEDIR; $ne0 = $global:NODEEXE; $global:NODEDIR = 'D:\wt\fakenode'; $global:NODEEXE = 'D:\wt\fakenode\node.exe'
WT 'F0 шаг 1: на месте своей копии чужой node.exe (подписан, но не OpenJS) -> СТОП' { FtOwn } $true 'node.exe D:\wt\fakenode\node.exe: подпись' 'FT'
$global:NODEDIR = $nd0; $global:NODEEXE = $ne0
Set-Content -Encoding ASCII D:\wt\fakenpm\npm.cmd '@echo 11.21.3'
$env:Path = "D:\wt\fakenpm;$oldPath"
WT 'F0b шаг 1: первым в PATH окна чужой npm.cmd -> СТОП' { FtOwn } $true 'по имени npm находится D:\wt\fakenpm\npm.cmd' 'FT'
$env:Path = $oldPath; $env:NODE_OPTIONS = '--inspect'
WT 'F0c шаг 0: NODE_OPTIONS -> СТОП' { Invoke-Expression $b0 } $true 'NODE_OPTIONS' 'FT'
Remove-Item Env:NODE_OPTIONS
