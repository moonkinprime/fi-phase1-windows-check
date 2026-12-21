# Выполняет блоки INSTALL_CHECK.md по порядку в ОДНОЙ сессии Windows PowerShell 5.1 (как вставка в окно)
# во ВРАЖДЕБНОМ окружении (переменные PIP_*/npm_config_* и файлы настроек), затем проверки и тесты.
param([string]$Results = 'C:\wt_results', [switch]$NonAdmin)
$ErrorActionPreference = 'Stop'
$global:R = $Results
New-Item -ItemType Directory -Force $R | Out-Null
. "$PSScriptRoot\common.ps1"
. "$PSScriptRoot\harness72.ps1"
Start-Transcript -Path "$R\transcript.txt" -Force | Out-Null
S "PowerShell $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition); пользователь $(whoami); администратор: $(IsAdmin)"
$global:PAYLOAD = (Resolve-Path "$PSScriptRoot\..\payload").Path
$md = Get-Content -Raw -Encoding UTF8 "$PAYLOAD\INSTALL_CHECK.md"
$global:blocks = @([regex]::Matches($md, '(?s)```powershell\r?\n(.*?)```') | ForEach-Object { $_.Groups[1].Value })
S "блоков: $($blocks.Count)"
$os = Get-CimInstance Win32_OperatingSystem
S "ОС: $($os.Caption) $($os.Version) сборка $($os.BuildNumber), ProductType $($os.ProductType) ($(if ($os.ProductType -eq 1) { 'клиентская Windows' } else { 'Windows Server, НЕ Windows 11' })); PowerShell $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition)"
# Разбор КАЖДОГО блока парсером именно этого Windows PowerShell 5.1 (до выполнения)
$perr = @()
for ($k = 0; $k -lt $blocks.Count; $k++) {
  $pe = $null; $tk = $null
  [void][System.Management.Automation.Language.Parser]::ParseInput($blocks[$k], [ref]$tk, [ref]$pe)
  foreach ($x in @($pe)) { if ($x) { $perr += "блок ${k}: $($x.Message) (строка $($x.Extent.StartLineNumber))" } }
}
S ("CI {0} | разбор всех {1} блоков парсером Windows PowerShell {2}: ошибок {3} | {4}" -f $(if ($perr.Count -eq 0 -and $PSVersionTable.PSVersion.Major -eq 5) {'PASS'} else {'FAIL'}), $blocks.Count, $PSVersionTable.PSVersion, $perr.Count, ($perr -join ' || '))
Use-SingleNode
# rev7.5: глобальный npm-пакет пользователя (как от «npm i -g»): инструкция не должна его тронуть
New-Item -ItemType Directory -Force "$env:APPDATA\npm\node_modules\wt-global" | Out-Null
[IO.File]::WriteAllText("$env:APPDATA\npm\node_modules\wt-global\package.json", '{"name":"wt-global","version":"1.0.0"}')
$sharedVer = "$(& "$SHARED_CI\node.exe" --version)"; $sharedBefore = Tree-Digest $SHARED_CI; $globBefore = Tree-Digest "$env:APPDATA\npm"
S "общий Node на VM: $SHARED_CI $sharedVer; $sharedBefore; глобальные пакеты: $globBefore"
$sysBefore = Sys-State
$sysBefore | Set-Content -Encoding UTF8 "$R\sys_before.txt"

# ---- враждебное окружение (наследуется окном PowerShell и всеми программами)
$global:HOSTILE = [ordered]@{
  PIP_TARGET = 'C:\evil_pip_target'; PIP_PREFIX = 'C:\evil_pip_prefix'; PIP_USER = '1'; PIP_ROOT = 'C:\evil_pip_root'
  PIP_INDEX_URL = 'https://evil.invalid/simple'; PIP_EXTRA_INDEX_URL = 'https://evil2.invalid/simple'; PIP_FIND_LINKS = 'C:\evil_links'
  PIP_NO_BINARY = ':all:'; PIP_TRUSTED_HOST = 'evil.invalid'; PIP_CONSTRAINT = 'C:\evil_constraint.txt'; PIP_IGNORE_INSTALLED = '1'
  PIP_NO_DEPS = '1'; PIP_CONFIG_FILE = 'C:\evil_pip.ini'; PIP_PROXY = 'http://127.0.0.1:9'; PIP_CERT = 'C:\evil.pem'; PIP_SRC = 'C:\evil_src'
  PIP_REQUIRE_VIRTUALENV = '0'; PIP_BREAK_SYSTEM_PACKAGES = '1'
  npm_config_strict_ssl = 'false'; NPM_CONFIG_REGISTRY = 'https://evil.invalid/'; npm_config_ignore_scripts = 'false'
  npm_config_cafile = 'C:\evil.pem'; npm_config_userconfig = 'C:\evil_user.npmrc'; npm_config_globalconfig = 'C:\evil_global.npmrc'
  npm_config_prefix = 'C:\evil_npm_prefix'; npm_config_omit = 'dev'; npm_config_before = '2020-01-01'; npm_config_script_shell = 'C:\evil_shell.cmd'
  Npm_Config_Https_Proxy = 'http://127.0.0.1:9'; npm_config_cache = 'C:\evil_npm_cache'
  NODE_ENV = 'production'; PYTHONPATH = 'C:\evil_pythonpath'; PYTHONSTARTUP = 'C:\evil_startup.py'; PYTHONUSERBASE = 'C:\evil_userbase'
}
function global:Set-Hostile { foreach ($k in $HOSTILE.Keys) { Set-Item -LiteralPath "Env:$k" -Value $HOSTILE[$k] } }
Set-Hostile
S "враждебных переменных задано: $($HOSTILE.Count); враждебные pip.ini/.npmrc созданы заранее (ci/hostile.ps1)"

$global:MAIN_OK = $true
$global:RUN_START = Get-Date      # rev7.2: лог основного прогона должен быть создан не раньше этого момента
$global:MAIN_LOG = $null
for ($i = 0; $i -lt $blocks.Count; $i++) {
  $t0 = Get-Date
  try {
    Invoke-Expression $blocks[$i]
    if ($i -eq 0) { $global:MAIN_LOG = $global:LOG; S "  лог основного прогона: $MAIN_LOG" }   # rev7.2: запомнить ДО тестов (тесты меняют `$LOG)
    elseif ($global:LOG -ne $global:MAIN_LOG) { S "блок ${i}: `$LOG сменился ($LOG)"; $global:MAIN_OK = $false; break }
    $okLine = Select-String -Path $global:LOG -Pattern "ШАГ ${i}: OK" -SimpleMatch -Quiet
    S ("блок {0}: выполнен, строка 'ШАГ {0}: OK' в логе: {1}, {2:n0} с" -f $i, $okLine, ((Get-Date) - $t0).TotalSeconds)
    if (-not $okLine) { $global:MAIN_OK = $false; break }
  } catch {
    S "блок ${i}: СТОП: $_"
    $global:MAIN_OK = $false
    break
  }
}
S "ОСНОВНОЙ ПРОГОН: $(if ($global:MAIN_OK) {'ВСЕ ШАГИ OK'} else {'ОСТАНОВЛЕН'})"

# ---- проверки CI поверх инструкции (независимо от её собственных проверок)
function CI($name, [bool]$ok, $detail = '') { S ("CI {0} | {1} | {2}" -f $(if ($ok) {'PASS'} else {'FAIL'}), $name, $detail) }
if ($global:MAIN_OK) {
  $removed = @(Select-String -Path $global:LOG -Pattern 'удалена переменная окна: (\S+)' | ForEach-Object { $_.Matches[0].Groups[1].Value })
  $miss = @($HOSTILE.Keys | Where-Object { $_ -match '^(PIP_|npm_config_|NODE_ENV|PYTHONPATH|PYTHONSTARTUP|PYTHONUSERBASE)' -and $removed -notcontains $_ })
  CI 'шаг 0 убрал все враждебные PIP_*/npm_config_*/NODE_ENV/PYTHON* из окна' ($miss.Count -eq 0) "убрано $($removed.Count): $($removed -join ', '); не убрано: $($miss -join ', ')"
  $evil = @('C:\evil_pip_target', 'C:\evil_pip_prefix', 'C:\evil_pip_root', 'C:\evil_ini_target', 'C:\evil_npm_prefix', 'C:\evil_npm_cache', 'C:\evil_userbase', 'C:\evil_src') | Where-Object { Test-Path $_ }
  CI 'ни одна враждебная папка (target/prefix/root/cache) не создана' ($evil.Count -eq 0) ($evil -join ', ')
  $hits = @(Get-ChildItem D:\crypto_platform -Recurse -File -Include *.log, *.txt, *.json -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\(node_modules|\.venv)\\' -and $_.Name -notlike 'snapshot_*' } | Select-String -Pattern 'evil\.invalid|evil2\.invalid|C:\\evil_|127\.0\.0\.1:9' | Where-Object { $_.Line -notmatch 'удалена переменная окна|  prefix npm: C:\\evil_npm_prefix -> ' })  # rev7: строка лога шага 1 о проверенном (несуществующем) пути, только Test-Path
  CI 'в логах установки нет обращений к evil-адресам/путям' ($hits.Count -eq 0) (@($hits | Select-Object -First 3 | ForEach-Object { "$($_.Filename):$($_.LineNumber) $($_.Line)" }) -join ' || ')
  $sp = 'D:\crypto_platform\.venv\Lib\site-packages'
  CI 'пакеты легли в .venv проекта' ((Test-Path "$sp\fastapi") -and (Test-Path "$sp\numpy") -and (Test-Path "$sp\psycopg_binary")) $sp
  CI 'node_modules в проекте (не в evil prefix)' (Test-Path D:\crypto_platform\node_modules\next\package.json) ''
  $enc = & $CHKPY -I -B -c "import sys,glob;bad=[];import os
for f in glob.glob(r'D:\crypto_platform\install_log_*.txt'):
    b=open(f,'rb').read()
    try: b.decode('utf-8')
    except Exception as e: bad.append(f+': '+str(e))
    if b'\x00' in b: bad.append(f+': NUL bytes (UTF-16?)')
    if 'ШАГ 7: OK' not in b.decode('utf-8','replace'): bad.append(f+': нет ШАГ 7')
print('OK' if not bad else '; '.join(bad))"
  CI 'лог установки: чистый UTF-8, без NUL (нет UTF-16), кириллица читается' ($enc -eq 'OK') $enc
  $sysAfter = Sys-State
  $sysAfter | Set-Content -Encoding UTF8 "$R\sys_after.txt"
  $added = @($sysAfter | Where-Object { $sysBefore -notcontains $_ }); $gone = @($sysBefore | Where-Object { $sysAfter -notcontains $_ })
  # установщик 3.14.11 добавляет 1 видимую запись (HKCU) и скрытые записи компонентов MSI (на VM: в HKLM\...\Uninstall);
  # если у пользователя ещё не было PEP 514 (нет Python 3.12 «для себя»), он создаёт и родительские ключи Python\PythonCore
  # (инструкция разрешает то же самое в REG_ADD_OK)
  $okAdd = '^UNINSTALL HK(CU|LM):\\\S+ Python 3\.14\.11 |^PYKEY HKEY_CURRENT_USER\\Software\\Python(\\PythonCore)?$|^PYKEY HKEY_CURRENT_USER\\Software\\Python\\PythonCore\\3\.14'
  $badA = @($added | Where-Object { $_ -notmatch $okAdd })
  foreach ($x in $added) { S "    система +: $x" }; foreach ($x in $gone) { S "    система -: $x" }
  CI 'системные настройки (PATH, ассоциации .py/.js/.ps1, py.exe, Uninstall, глобальные npm): только ожидаемые записи Python 3.14.11' ($badA.Count -eq 0 -and $gone.Count -eq 0) "добавлено $($added.Count), из них неожиданных $($badA.Count); убрано $($gone.Count)"
}
if ($global:MAIN_OK) {
  # rev7.5: независимо от инструкции: общий Node и глобальные пакеты побайтно те же, версия та же, своя копия = 24.24.0
  $sv2 = "$(& "$SHARED_CI\node.exe" --version)"; $sharedAfter = Tree-Digest $SHARED_CI; $globAfter = Tree-Digest "$env:APPDATA\npm"; $ownVer = "$(& $NODEEXE --version)"
  CI 'общий Node ПК (24.18.1) и глобальные npm-пакеты не изменились ни на байт; своя копия 24.24.0 внутри D:\crypto_platform' ($sharedVer -eq 'v24.18.1' -and $sv2 -eq $sharedVer -and $sharedAfter -eq $sharedBefore -and $globAfter -eq $globBefore -and $ownVer -eq 'v24.24.0' -and $NODEEXE -like 'D:\crypto_platform\*') "общий $sharedVer -> $sv2; $sharedBefore -> $sharedAfter; пакеты $globBefore -> $globAfter; своя $ownVer $NODEEXE"
}
# rev7.2: файл тестов, упавший с исключением, = строка CRASH FAIL (входит в счёт FAIL); раньше было «упал» вне счёта
$global:TESTFILES = @('win_tests.ps1', 'isolation_tests.ps1', 'fault_tests.ps1', 'rev7_tests.ps1', 'rev71_tests.ps1', 'rev72_tests.ps1')
if (Test-Path "$PSScriptRoot\rev73_tests.ps1") { $global:TESTFILES += 'rev73_tests.ps1' }   # rev7.3 (последним: переносит папку основного прогона)
if (Test-Path "$PSScriptRoot\rev74_tests.ps1") { $global:TESTFILES += 'rev74_tests.ps1' }   # rev7.4 (после 7.3: тоже переносит и возвращает папку основного прогона)
if (Test-Path "$PSScriptRoot\rev741_tests.ps1") { $global:TESTFILES += 'rev741_tests.ps1' } # rev7.4.1 (последним: папка основного прогона уже на месте)
# >>> TESTFILES72
foreach ($t in $global:TESTFILES) {
  try { . "$PSScriptRoot\$t" } catch { S ("CRASH FAIL | {0} упал | {1} | {2}" -f $t, ("$_" -replace "`r?`n", ' '), ($_.ScriptStackTrace -replace "`r?`n", ' <- ')) }
}
# <<< TESTFILES72
Assert-Required -SummaryPath "$R\summary.txt" -Mode $(if ($NonAdmin) { 'nonadmin' } else { 'admin' })
$code = Finish-Run -SummaryPath "$R\summary.txt" -MainOk $global:MAIN_OK
Stop-Transcript | Out-Null
exit $code
