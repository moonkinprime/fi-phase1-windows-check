# Изоляция pip и npm БЕЗ опоры на Clear-ToolEnv: враждебные переменные заданы прямо перед вызовом.
# Использует функции шага 0 и результаты основного прогона. НЕ часть инструкции.
S "---- Изоляция pip/npm"
if (-not (Get-Command WT -ErrorAction SilentlyContinue) -or -not $global:MAIN_OK) { S 'ISO SKIP: основной прогон не дошёл до конца'; return }
$ADM = IsAdmin
$VL = 'D:\crypto_platform\verify_locks.py'
New-Item -ItemType Directory -Force D:\wt\iso | Out-Null
$lk = Get-Content -Raw D:\crypto_platform\requirements-py314.lock
$m = [regex]::Match($lk, 'iniconfig==2\.3\.1 \\\r?\n\s+--hash=sha256:([0-9a-f]{64})')
"iniconfig==2.3.1 --hash=sha256:$($m.Groups[1].Value)" | Set-Content -Encoding ASCII D:\wt\iso\one.lock
$evilDirs = 'C:\evil_pip_target', 'C:\evil_pip_prefix', 'C:\evil_pip_root', 'C:\evil_ini_target', 'C:\evil_userbase'
function EvilClean { foreach ($d in $evilDirs) { Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue } }
function NoEvil { $e = @($evilDirs | Where-Object { Test-Path $_ }); Need ($e.Count -eq 0) "созданы: $($e -join ', ')" }
$hostilePip = @($HOSTILE.Keys | Where-Object { $_ -like 'PIP_*' })
function PipHostile { foreach ($k in $hostilePip) { Set-Item "Env:$k" $HOSTILE[$k] } }
function PipClean { Get-ChildItem Env: | Where-Object { $_.Name -like 'PIP_*' } | ForEach-Object { Remove-Item "Env:$($_.Name)" } }
$vpy = 'D:\crypto_platform\.venv\Scripts\python.exe'
$pipbase = @('-I', '-B', '-m', 'pip', '--isolated', '--require-virtualenv', '--disable-pip-version-check', '--no-input')

# P1/P2: настоящий pip 26 из Python 3.14.11 и враждебный ProgramData\pip.ini (+ %APPDATA%)
PipClean
$env:PIP_CONFIG_FILE = 'NUL'
WT 'P1 rev5: PIP_CONFIG_FILE=NUL (верхний регистр) + --isolated: pip ВСЁ РАВНО читает глобальный pip.ini' {
  $c = @(RunOut $vpy @pipbase config list); S "    config list: $($c -join ' ; ')"; if ($c.Count -ne 0) { throw 'СТОП: pip видит настройки' } } $true 'pip видит настройки' 'ISO'
$env:PIP_CONFIG_FILE = 'nul'
WT 'P2 rev6: PIP_CONFIG_FILE=nul + --isolated: pip не видит ни одной настройки' {
  $c = @(RunOut $vpy @pipbase config list | Where-Object { "$_".Trim() }); Need ($c.Count -eq 0) "видит: $($c -join ' ; ')" } $false '' 'ISO'
Remove-Item Env:PIP_CONFIG_FILE

# P3: все враждебные PIP_* в окружении + PIP_CONFIG_FILE=nul, флаги как в шаге 5 -> ставит в venv, с pypi
Remove-Item -Recurse -Force D:\wt\iso\v -ErrorAction SilentlyContinue
$env:PYTHONDONTWRITEBYTECODE = '1'; Run $PYEXE -I -B -m venv D:\wt\iso\v; Remove-Item Env:PYTHONDONTWRITEBYTECODE   # rev7.6: как в шаге 5, без кеша в своей копии Python
$ivpy = 'D:\wt\iso\v\Scripts\python.exe'
EvilClean; PipHostile; $env:PIP_CONFIG_FILE = 'nul'
S "    задано PIP_*: $((Get-ChildItem Env: | Where-Object { $_.Name -like 'PIP_*' } | ForEach-Object Name) -join ', ')"
WT 'P3 враждебные PIP_TARGET/PREFIX/USER/ROOT/INDEX_URL/... + --isolated: пакет в venv, источник pypi' {
  Run $ivpy @pipbase install --no-cache-dir --progress-bar off --index-url https://pypi.org/simple --require-hashes --only-binary=:all: -r D:\wt\iso\one.lock --log D:\wt\iso\p3.log
  NoEvil
  Need (Test-Path 'D:\wt\iso\v\Lib\site-packages\iniconfig\__init__.py') 'iniconfig не в site-packages venv'
  Run $CHKPY -I -B $VL log-hosts D:\wt\iso\p3.log pypi.org files.pythonhosted.org
  $loc = RunOne $ivpy -I -B -c "import iniconfig,sys;print(iniconfig.__file__.startswith(sys.prefix))"; Need ($loc -eq 'True') "iniconfig не из venv: $loc" } $false '' 'ISO'
# P4: те же переменные, но БЕЗ --isolated (как сделал бы обычный pip): поведение меняется -> доказательство, что флаг нужен
PipClean; PipHostile
WT 'P4 контроль: те же PIP_* БЕЗ --isolated -> pip идёт не туда (ошибка/evil)' {
  # rev7.6: засчитывается только доказанное «не туда»: pip обратился к чужому адресу или создал чужую папку; любая другая ошибка = FAIL
  $e = ''; try { Run $ivpy -I -B -m pip install --no-cache-dir --progress-bar off --require-hashes -r D:\wt\iso\one.lock --log D:\wt\iso\p4.log } catch { $e = "$_" }
  $u = @(Get-Content -LiteralPath D:\wt\iso\p4.log -ErrorAction SilentlyContinue | ForEach-Object { [regex]::Match($_, 'https?://evil\w*\.invalid[^\s]*').Value } | Where-Object { $_ } | Select-Object -Unique)
  $dd = @($evilDirs | Where-Object { Test-Path $_ })
  if ($u.Count + $dd.Count -gt 0) { throw "СТОП: pip пошёл не туда: адреса $($u -join ', '); папки $($dd -join ', '); $e" }
  throw "тест: pip не пошёл по чужим настройкам ($e)" } $true 'pip пошёл не туда: адреса http' 'ISO'
S "    P4 лог: $((Get-Content D:\wt\iso\p4.log -ErrorAction SilentlyContinue | Select-String -Pattern 'evil|Looking in|Target|ERROR' | Select-Object -First 4 | ForEach-Object { $_.Line.Trim() }) -join ' || ')"
EvilClean; PipClean
# P5: --require-virtualenv вне venv -> отказ
WT 'P5 --require-virtualenv: pip базового Python 3.14.11 вне venv отказывается ставить' {
  $env:PIP_CONFIG_FILE = 'nul'
  Run $PYEXE @pipbase install --no-cache-dir --index-url https://pypi.org/simple --require-hashes --only-binary=:all: -r D:\wt\iso\one.lock } $true 'Could not find an activated virtualenv (required)' 'ISO'
Remove-Item Env:PIP_CONFIG_FILE -ErrorAction SilentlyContinue
WT 'P5b базовый Python 3.14.11 остался без iniconfig' { $x = RunOne $PYEXE -I -B -c "import importlib.util;print(importlib.util.find_spec('iniconfig') is None)"; Need ($x -eq 'True') "найден" } $false '' 'ISO'

# npm: проверка npm-config ловит каждую враждебную настройку
Push-Location D:\crypto_platform
function NpmCfg([string[]]$extra) {
  (RunOut $NODEEXE $NPMCLI config ls -l --json @extra) | Set-Content -Encoding UTF8 D:\wt\iso\c.json
  (RunOut $NODEEXE $NPMCLI config ls @extra) | Set-Content -Encoding UTF8 D:\wt\iso\c.txt
  Run $CHKPY -I -B $VL npm-config D:\wt\iso\c.json D:\wt\iso\c.txt "--userconfig=$NPMUSER" "--globalconfig=$NPMGLOBAL" '--project=D:\crypto_platform\.npmrc' '--cache=D:\crypto_platform\.npm-cache' "--builtin=$NPMBUILTIN"
}
function NpmEnvClean { Get-ChildItem Env: | Where-Object { $_.Name -match '^npm_config_' } | ForEach-Object { Remove-Item "Env:$($_.Name)" } }
try {
  NpmEnvClean
  WT 'N0 как в шаге 6: чистое окружение + $NPMBASE -> OK' { NpmCfg $NPMBASE } $false '' 'ISO'
  WT 'N0b strict-ssl = true прямо у npm' { $x = RunOne $NODEEXE $NPMCLI config get strict-ssl @NPMBASE; Need ($x -eq 'true') $x } $false '' 'ISO'
  $env:npm_config_strict_ssl = 'false'
  WT 'N1 npm_config_strict_ssl=false: npm сам отдаёт false даже с нашими файлами' { $x = RunOne $NODEEXE $NPMCLI config get strict-ssl @NPMBASE; S "    npm config get strict-ssl = $x"; if ($x -ne 'true') { throw "СТОП: strict-ssl=$x" } } $true 'strict-ssl=false' 'ISO'
  WT 'N2 npm_config_strict_ssl=false -> npm-config СТОП' { NpmCfg $NPMBASE } $true 'strict-ssl' 'ISO'
  NpmEnvClean; $env:NPM_CONFIG_REGISTRY = 'https://evil.invalid/'
  WT 'N3 NPM_CONFIG_REGISTRY (верхний регистр) -> СТОП' { NpmCfg $NPMBASE } $true 'registry' 'ISO'
  NpmEnvClean; $env:Npm_Config_Loglevel = 'warn'
  WT 'N4 безобидная npm_config_loglevel -> всё равно СТОП (источник env)' { NpmCfg $NPMBASE } $true 'env' 'ISO'
  NpmEnvClean; $env:npm_config_ignore_scripts = 'false'
  WT 'N5 npm_config_ignore_scripts=false -> СТОП' { NpmCfg $NPMBASE } $true 'ignore-scripts' 'ISO'
  NpmEnvClean
  WT 'N6 без --userconfig/--globalconfig (враждебные ~\.npmrc и глобальный) -> СТОП' { NpmCfg @() } $true 'неподконтрольного' 'ISO'
  $p0 = Get-Content -Raw .npmrc
  [IO.File]::WriteAllText('D:\crypto_platform\.npmrc', $p0.Replace('strict-ssl=true', 'strict-ssl=false'))
  WT 'N7 .npmrc проекта strict-ssl=false -> СТОП' { NpmCfg $NPMBASE } $true 'strict-ssl' 'ISO'
  [IO.File]::WriteAllText('D:\crypto_platform\.npmrc', $p0 + "//registry.npmjs.org/:_authToken=x`n")
  WT 'N8 .npmrc проекта с токеном -> СТОП' { NpmCfg $NPMBASE } $true '_authToken' 'ISO'
  [IO.File]::WriteAllText('D:\crypto_platform\.npmrc', $p0)
  if ($ADM) {
    [IO.File]::WriteAllText($NPMBUILTIN, "prefix=`${APPDATA}\npm`nregistry=https://evil.invalid/`n")
    WT 'N9 встроенный npmrc npm с registry -> СТОП' { NpmCfg $NPMBASE } $true 'не только prefix' 'ISO'
    [IO.File]::WriteAllText($NPMBUILTIN, "prefix=`${APPDATA}\npm`n")
    WT 'N10 встроенный npmrc только с prefix (как ставит MSI) -> OK' { NpmCfg $NPMBASE } $false '' 'ISO'
    Remove-Item $NPMBUILTIN
  } else {
    # Можно ли обычному пользователю писать в папку Node? На VM это свойство образа раннера (toolcache);
    # у Node из MSI в Program Files обычно нельзя. Проверка инструкции не зависит от этого: она сверяет содержимое.
    $canWrite = $true; try { [IO.File]::WriteAllText($NPMBUILTIN, "registry=https://evil.invalid/`n") } catch { $canWrite = $false }
    S "    INFO папка Node доступна обычному пользователю на запись: $canWrite"
    if ($canWrite) {
      WT 'N9u обычный пользователь дописал registry во встроенный npmrc -> СТОП' { NpmCfg $NPMBASE } $true 'не только prefix' 'ISO'
      Remove-Item $NPMBUILTIN -ErrorAction SilentlyContinue
    } else {
      WT 'N9u встроенный npmrc обычному пользователю не изменить' { Need (-not (Test-Path $NPMBUILTIN)) 'файл появился' } $false '' 'ISO'
    }
  }
  WT 'N11 после отката снова OK' { NpmCfg $NPMBASE } $false '' 'ISO'
} finally { NpmEnvClean; Pop-Location }
