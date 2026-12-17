# Инструкция: проверка и установка зависимостей Фазы 1 (редакция 5, 17.12.2026)

**Выполнять только после твоего отдельного «да» на установку.** До этого ничего из этого файла не запускается: ни проверки, ни скачивания.

Выбрано: Python 3.14.11 (вариант B, 17.12 20:08), Node 24.18.x, lock-файлы `requirements-py314.lock` и `package-lock.json`.

Что изменилось против редакции 4: обязательные пути снимка (Python 3.12, `D:\crypto_paper`, его `.venv` и `bot`, папка Node) обязаны существовать, иначе СТОП; остальные пути помечены необязательными и если появятся, это покажет сравнение. Сверка venv теперь проверяет существование каждого файла из RECORD (RECORD читается напрямую: стандартный `importlib.metadata` в Python 3.12+ молча скрывает удалённые файлы), считает отдельно файлы без хеша и ловит лишние файлы. Проверка колёс повторяет правила `packaging` (abi3 от cp32 до cp314). В шаге 2 раздельно проверяются «хеш опубликован PyPI» и «колесо совместимо с CPython 3.14.11 win_amd64».

Найдено и исправлено при прогоне на настоящей Windows (Windows Server 2025, Windows PowerShell 5.1, одноразовая VM GitHub Actions): (а) `verify_locks.py` падал на выводе кириллицы при английской локали Windows, теперь пишет UTF-8, а шаг 0 читает вывод программ как UTF-8 только в этом окне; (б) `Tee-Object` в PowerShell 5.1 писал строки лога в UTF-16 вперемешку с UTF-8, теперь все строки лога идут через `Log` в UTF-8; (в) если на компьютере уже стоит любой Python 3.14, официальный установщик 3.14.11 удаляет его части, поэтому шаг 4 теперь останавливается заранее. Файлы из этой папки нельзя пропускать через инструменты, меняющие концы строк (например Git с `autocrlf`): изменится SHA-256, и шаг 1 честно остановится.

## Главное правило: остановка

Любой из этих случаев означает **СТОП**. Дальше не идём, lock-файлы не правим, другую версию не подбираем, ничего не «чиним» автоматически. Присылаешь мне лог, решение за тобой.

1. Не совпал хоть один SHA-256: файла из этой папки, установщика Python, любого пакета (pip `--require-hashes`, npm `integrity`, RECORD внутри venv).
2. Версия не та: Python, Node, платформа, любой установленный пакет отличается от lock-файла.
3. Не хватает зависимости или есть лишняя: отчёт сухого прогона pip, `pip check`, сверка venv, сверка `node_modules`.
4. Неподходящее колесо (не `cp314`/`py3` под `win_amd64`), неизвестный домен, Git, локальный путь или прямая ссылка в lock-файлах или логах.
5. Любая программа вернула ненулевой код или упала.
6. Снимок «после» отличается от снимка «до», кроме ровно одного ожидаемого изменения: ветки реестра `HKCU\Software\Python\PythonCore\3.14` и строки `3.14` в `py -0p`.
7. Python 3.14 любой версии уже установлен (до запуска установщика) или папка `%LOCALAPPDATA%\Programs\Python\Python314` уже существует.

Как это сделано: каждый шаг это один блок `& { ... }`. Внешние программы запускаются только через `Invoke-Checked` (и короткие `Run`, `RunOut`, `RunOne` поверх неё). Она находит программу как приложение (`Get-Command -CommandType Application`), перед запуском ставит `$LASTEXITCODE` в заведомо невозможное значение, после запуска бросает исключение, если код не 0 или программа кода не вернула. `Need` бросает исключение при ложном условии. Исключение обрывает весь блок, строка `ШАГ N: OK` печатается только последней строкой блока. **Следующий блок вставлять только после строки `ШАГ N: OK` от предыдущего.**

Если случилась остановка: ничего не удалять за пределами `D:\crypto_platform`, ничего не переустанавливать, прислать `install_log_*.txt` и все `*.log`, `*.json`, `*.txt` из `D:\crypto_platform`.

## Файлы

Новая пустая папка `D:\crypto_platform` (или клон приватного репозитория, по решению №4). В неё копируются из `phase1-locks` только эти файлы, без правки и без открытия в редакторе:

| Файл | Зачем | SHA-256 |
|---|---|---|
| `requirements-py314.lock` | 34 Python-пакета для CPython 3.14.11, Windows x64 | `8e7591de58fddce4c584f12e2079b750d74be3677f8c62e1f9fdea4c427271de` |
| `package.json` | npm-зависимости (точные версии) | `1cfb1fa8b3897affc112d60a90589b9be269d77c690a4f688ce6da15b0ed9ab2` |
| `package-lock.json` | полное npm-дерево, 120 записей | `b68bda75d050599eb30dfbbaf8b26867193d00040e810d3c54d7905ab998d74d` |
| `verify_locks.py` | проверки (stdlib, только чтение и один новый файл снимка) | `b28de5aeec9562a9f10725d1f73ccce2620221214b2bc458d42b86adec63dfa4` |

`requirements.lock` (3.12.10) и `archive_v1_NOT_USED` не копировать.

Происхождение хешей: их посчитал я (`sha256sum`) в облачной песочнице над файлами, которые проверял; третья сторона их не подписывала. Они доказывают только, что у тебя те же файлы. Подлинность содержимого проверяется независимо в шаге 2: каждый из 34 SHA-256 сверяется с PyPI, каждый из 114 `integrity` с npm registry. Хеши опубликованы ещё в `README.md` и `verification_2026-12-17.md`; при расхождении где угодно СТОП.

Установщик Python: `https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.exe`, официальный SHA-256 `6151191bc5710e215e92edd214056313415330105e563c8028b78054539dabae` (ты подтвердил его независимо), подпись Authenticode «Python Software Foundation».

---

## Шаг 0. Сессия PowerShell и функции

Новое окно Windows PowerShell, не от администратора.

```powershell
& {
  $global:ErrorActionPreference = 'Stop'
  $global:ProgressPreference = 'SilentlyContinue'
  Set-Location -LiteralPath 'D:\crypto_platform'
  $global:LOG = "D:\crypto_platform\install_log_$(Get-Date -Format yyyy-MM-dd_HHmmss).txt"
  # Вывод программ читаем как UTF-8 (только это окно PowerShell; системные настройки не меняются).
  # Без этого Windows PowerShell 5.1 искажает не-ASCII вывод программ.
  [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
  # Строка на экран и в лог, лог всегда UTF-8 (Tee-Object в 5.1 пишет UTF-16 и портит лог)
  function global:Log { process { Write-Output "$_"; "$_" | Add-Content -Encoding UTF8 -LiteralPath $global:LOG } }

  function global:Invoke-Checked {
    # Запуск внешней программы. Пишет stdout+stderr в лог. Исключение, если код выхода не 0
    # или программа кода не вернула. Возвращает строки stdout.
    param([Parameter(Mandatory = $true)][string]$Exe, [string[]]$ArgList = @(), [switch]$Quiet)
    $cmd = Get-Command -Name $Exe -CommandType Application -ErrorAction Stop | Select-Object -First 1
    "> $($cmd.Source) $($ArgList -join ' ')" | Add-Content -Encoding UTF8 -LiteralPath $global:LOG
    $global:LASTEXITCODE = -424242
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $all = @(& $cmd.Source @ArgList 2>&1) } finally { $ErrorActionPreference = $old }
    $code = $global:LASTEXITCODE
    $out = @($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" })
    $err = @($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" })
    if ($out.Count + $err.Count -gt 0) { ($out + $err) | Add-Content -Encoding UTF8 -LiteralPath $global:LOG }
    if (-not $Quiet) { ($out + $err) | ForEach-Object { Write-Host $_ } }
    if ($code -eq -424242) { throw "СТОП: $Exe не вернул код завершения" }
    if ($code -ne 0) { throw "СТОП: $Exe $($ArgList -join ' ') -> код $code" }
    return $out
  }
  function global:Run    { $null = Invoke-Checked -Exe $args[0] -ArgList @($args | Select-Object -Skip 1) }
  function global:RunOut { Invoke-Checked -Exe $args[0] -ArgList @($args | Select-Object -Skip 1) -Quiet }
  function global:RunOne {
    $r = @(Invoke-Checked -Exe $args[0] -ArgList @($args | Select-Object -Skip 1) -Quiet | Where-Object { "$_".Trim() -ne '' })
    if ($r.Count -lt 1) { throw "СТОП: $($args[0]) ничего не вывел" }
    return "$($r[-1])".Trim()
  }
  function global:Need($cond, $msg) { if (-not $cond) { throw "СТОП: $msg" } }
  function global:Ok($n) { "ШАГ ${n}: OK" | Log }
  function global:RegState {
    # PATH и связанные переменные пользователя/машины + ветки реестра Python и ассоциаций .py
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($scope in 'User', 'Machine') {
      foreach ($v in 'Path', 'PATHEXT', 'PYTHONPATH', 'PYTHONHOME', 'PYTHONSTARTUP', 'PIP_CONFIG_FILE', 'NODE_OPTIONS', 'NODE_PATH') {
        $lines.Add("ENV $scope $v = " + [Environment]::GetEnvironmentVariable($v, $scope))
      }
    }
    foreach ($root in 'HKCU:\Software\Python', 'HKLM:\SOFTWARE\Python', 'HKLM:\SOFTWARE\WOW6432Node\Python',
                      'HKCU:\Software\Classes\.py', 'HKCU:\Software\Classes\Python.File',
                      'HKLM:\SOFTWARE\Classes\.py', 'HKLM:\SOFTWARE\Classes\Python.File') {
      if (-not (Test-Path -LiteralPath $root)) { $lines.Add("KEY $root MISSING"); continue }
      foreach ($k in @(Get-Item -LiteralPath $root) + @(Get-ChildItem -LiteralPath $root -Recurse)) {
        $lines.Add("KEY $($k.Name)")
        foreach ($n in $k.GetValueNames()) { $lines.Add("VAL $($k.Name) [$n] = $($k.GetValue($n, $null, 'DoNotExpandEnvironmentNames'))") }
      }
    }
    return ,@($lines | Sort-Object)
  }
  function global:Compare-Lines($before, $after, $allowAdded, $allowRemoved, $what) {
    # Разрешены только изменения, подходящие под регулярные выражения $allowAdded / $allowRemoved
    # ($null = никаких). Всё остальное = СТОП.
    $before = @($before); $after = @($after)
    $removed = @($before | Where-Object { $after -notcontains $_ })
    $added = @($after | Where-Object { $before -notcontains $_ })
    foreach ($l in $removed) { "  удалено: $l" | Log }
    foreach ($l in $added) { "  добавлено: $l" | Log }
    $badA = @($added | Where-Object { -not $allowAdded -or $_ -notmatch $allowAdded })
    $badR = @($removed | Where-Object { -not $allowRemoved -or $_ -notmatch $allowRemoved })
    Need ($badA.Count -eq 0 -and $badR.Count -eq 0) "$what изменилось (см. строки выше)"
  }
  # Единственное ожидаемое изменение реестра от установщика 3.14 (PEP 514, только HKCU)
  $global:REG_ADD_OK = '^KEY HKEY_CURRENT_USER\\Software\\Python$|^(KEY|VAL) HKEY_CURRENT_USER\\Software\\Python\\PythonCore( |$)|^(KEY|VAL) HKEY_CURRENT_USER\\Software\\Python\\PythonCore\\3\.14( |\\|$)'
  $global:REG_DEL_OK = '^KEY HKCU:\\Software\\Python MISSING$'

  # Python для проверок: существующий 3.12.10, только читает файлы (-I: без чужих настроек, -B: без .pyc)
  $global:CHKPY = RunOne py -3.12 -I -c "import sys; print(sys.executable)"
  Need (Test-Path -LiteralPath $CHKPY -PathType Leaf) "не найден $CHKPY"
  $v = RunOne $CHKPY -I -B -c "import platform, struct; print(platform.python_version(), struct.calcsize('P')*8)"
  Need ($v -eq '3.12.10 64') "Python для проверок: '$v', ожидается '3.12.10 64'"

  # Выбранный вариант: Python 3.14.11 в явную папку
  $global:PYVER = '3.14.11'
  $global:PYTARGET = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python314'
  $global:PYEXE = Join-Path $PYTARGET 'python.exe'
  $global:REQ = 'requirements-py314.lock'
  "CHKPY=$CHKPY PYVER=$PYVER PYTARGET=$PYTARGET REQ=$REQ" | Log
  Ok 0
}
```

## Шаг 1. SHA-256 файлов и пустая папка

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $expected = [ordered]@{
    'requirements-py314.lock' = '8e7591de58fddce4c584f12e2079b750d74be3677f8c62e1f9fdea4c427271de'
    'package.json'            = '1cfb1fa8b3897affc112d60a90589b9be269d77c690a4f688ce6da15b0ed9ab2'
    'package-lock.json'       = 'b68bda75d050599eb30dfbbaf8b26867193d00040e810d3c54d7905ab998d74d'
    'verify_locks.py'         = 'b28de5aeec9562a9f10725d1f73ccce2620221214b2bc458d42b86adec63dfa4'
  }
  foreach ($f in $expected.Keys) {
    Need (Test-Path -LiteralPath $f -PathType Leaf) "нет файла $f"
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLower()
    Need ($h -eq $expected[$f]) "хеш $f = $h, ожидается $($expected[$f])"
    "OK  $f  $h" | Log
  }
  foreach ($p in '.npmrc', '.venv', 'node_modules', 'python-3.14.11-amd64.exe', 'snapshot_before.json', 'snapshot_after.json', 'snapshot_required.txt') {
    Need (-not (Test-Path -LiteralPath $p)) "в папке уже есть $p (папка должна быть чистой)"
  }
  Need (-not (Test-Path -LiteralPath $PYTARGET)) "папка $PYTARGET уже существует"
  Ok 1
}
```

Запасной способ сверки: `certutil -hashfile <файл> SHA256`, сравнить глазами с таблицей.

## Шаг 2. Lock-файлы: структура и сверка с реестрами

```powershell
& {
  $ErrorActionPreference = 'Stop'
  # 2.1 Офлайн: только 'имя==версия' + sha256; в package-lock 114 скачиваемых записей строго
  #     https://registry.npmjs.org/<имя>/-/<имя>-<версия>.tgz + sha512; 6 inBundle без своих URL;
  #     нет link/git/file/псевдонимов/hasInstallScript; корень lock = package.json; в package.json нет scripts.
  Run $CHKPY -I -B verify_locks.py locks . "--req=$REQ"
  # 2.2 Онлайн, только чтение: каждый хеш = PyPI / npm registry; колёса подходят для CPython 3.14.11 win_amd64;
  #     нет отозванных файлов и известных уязвимостей по PyPI; os/cpu и отсутствие install-скриптов по registry.
  Run $CHKPY -I -B verify_locks.py registry . "--req=$REQ" "--py=$PYVER"
  Ok 2
}
```

## Шаг 3. Снимок «до»

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $py312base = RunOne py -3.12 -I -c "import sys; print(sys.base_prefix)"
  $node = Get-Command node.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  Need ($null -ne $node) "Node.js не установлен (это отдельный пункт списка установок)"
  $npmPrefix = RunOne npm.cmd config get prefix
  # Обязательные пути: должны существовать, иначе СТОП
  $required = @($py312base, 'D:\crypto_paper', 'D:\crypto_paper\.venv', 'D:\crypto_paper\bot', (Split-Path -Parent $node.Source))
  # Необязательные: могут отсутствовать (запишутся как MISSING; появление = отличие в шаге 7)
  $optional = @("$env:APPDATA\Python", "$env:APPDATA\pip", "$env:ProgramData\pip", "$env:LOCALAPPDATA\pip",
                "$env:USERPROFILE\.npmrc", "$env:WINDIR\py.exe", "$env:WINDIR\pyw.exe",
                "$env:LOCALAPPDATA\Programs\Python\Launcher", $npmPrefix, "$env:LOCALAPPDATA\npm-cache")
  $required | Set-Content -Encoding UTF8 snapshot_required.txt
  $optional | Set-Content -Encoding UTF8 snapshot_optional.txt
  $required | ForEach-Object { "  обязательный путь: $_" } | Log
  $optional | ForEach-Object { "  необязательный путь: $_" } | Log
  $optArgs = @($optional | ForEach-Object { "--optional=$_" })
  Run $CHKPY -I -B verify_locks.py snapshot snapshot_before.json @required @optArgs '--exclude=D:\crypto_paper\data'
  (RegState) | Set-Content -Encoding UTF8 reg_before.txt
  (RunOut npm.cmd ls -g --depth=0) | Set-Content -Encoding UTF8 npm_global_before.txt
  (RunOut py -0p) | Set-Content -Encoding UTF8 py_list_before.txt
  Ok 3
}
```

## Шаг 4. Установка Python 3.14.11

Ставится только для текущего пользователя, в явную пустую папку `$PYTARGET`, **без** лаунчера `py`, без PATH, без ассоциаций файлов и ярлыков. Существующий Python 3.12 и `.venv` старого бота не трогаются.

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $exe = 'python-3.14.11-amd64.exe'
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -UseBasicParsing -Uri "https://www.python.org/ftp/python/3.14.11/$exe" -OutFile $exe
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLower()
  Need ($h -eq '6151191bc5710e215e92edd214056313415330105e563c8028b78054539dabae') "хеш установщика $h"
  $sig = Get-AuthenticodeSignature -LiteralPath $exe
  Need ($sig.Status -eq 'Valid') "подпись установщика: $($sig.Status) $($sig.StatusMessage)"
  Need ($sig.SignerCertificate.Subject -match '^CN=Python Software Foundation,') "подписант: $($sig.SignerCertificate.Subject)"
  "установщик: $h; подписант $($sig.SignerCertificate.Subject); отпечаток $($sig.SignerCertificate.Thumbprint)" | Log

  # До запуска: никакого Python 3.14 на ПК быть не должно. Проверено на Windows VM: если 3.14.x уже
  # установлен (любой областью), официальный установщик 3.14.11 его УДАЛЯЕТ/переустанавливает.
  $py314 = @()
  foreach ($k in 'HKCU:\Software\Python\PythonCore\3.14', 'HKLM:\SOFTWARE\Python\PythonCore\3.14', 'HKLM:\SOFTWARE\WOW6432Node\Python\PythonCore\3.14') {
    if (Test-Path -LiteralPath $k) { $py314 += $k }
  }
  foreach ($u in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
    if (Test-Path -LiteralPath $u) {
      foreach ($e in @(Get-ChildItem -LiteralPath $u)) {
        $dn = $e.GetValue('DisplayName', $null)
        if ($dn -and $dn -match '^Python 3\.14') { $py314 += "$($e.Name) = $dn" }
      }
    }
  }
  Need ($py314.Count -eq 0) "на ПК уже есть Python 3.14: $($py314 -join '; ')"
  Need (-not (Test-Path -LiteralPath $PYTARGET)) "папка $PYTARGET уже существует"

  $argsInst = @('/quiet', '/log', '"D:\crypto_platform\python_install.log"', "TargetDir=`"$PYTARGET`"",
                'InstallAllUsers=0', 'PrependPath=0', 'AppendPath=0', 'Include_launcher=0', 'InstallLauncherAllUsers=0',
                'AssociateFiles=0', 'Shortcuts=0', 'Include_test=0', 'Include_doc=0', 'Include_tcltk=0',
                'Include_debug=0', 'Include_symbols=0')
  $p = Start-Process -FilePath (Resolve-Path -LiteralPath $exe).Path -ArgumentList $argsInst -Wait -PassThru
  Need ($p.ExitCode -eq 0) "установщик вернул $($p.ExitCode) (журнал: python_install.log)"

  # Где и что поставилось
  Need (Test-Path -LiteralPath $PYEXE -PathType Leaf) "нет $PYEXE"
  $isig = Get-AuthenticodeSignature -LiteralPath $PYEXE
  Need ($isig.Status -eq 'Valid' -and $isig.SignerCertificate.Subject -match '^CN=Python Software Foundation,') "подпись $PYEXE"
  $info = @(RunOut $PYEXE -I -B -c "import sys, platform, struct; print(platform.python_version()); print(struct.calcsize('P')*8); print(sys.executable); print(sys.base_prefix)")
  "  $($info -join ' | ')" | Log
  Need ($info[0] -eq $PYVER) "версия $($info[0])"
  Need ($info[1] -eq '64') "разрядность $($info[1])"
  Need ($info[2] -eq $PYEXE) "sys.executable = $($info[2])"
  Need ($info[3] -eq $PYTARGET) "sys.base_prefix = $($info[3])"

  # Ничего лишнего: PATH, ассоциации, лаунчер и старый Python
  Compare-Lines (Get-Content -Encoding UTF8 reg_before.txt) (RegState) $REG_ADD_OK $REG_DEL_OK 'реестр/PATH'
  Need ((RunOne py -3.12 -I -c "import sys; print(sys.executable)") -eq $CHKPY) "py -3.12 теперь указывает не туда"
  Need (-not (Get-Command python3.14.exe -ErrorAction SilentlyContinue)) "python3.14 появился в PATH"
  Ok 4
}
```

## Шаг 5. Python: окружение, полнота, установка, `pip check`

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $env:PIP_CONFIG_FILE = 'NUL'            # не читать никакие pip.ini
  $env:PIP_REQUIRE_VIRTUALENV = '1'       # pip откажется ставить что-либо вне venv
  $env:PIP_DISABLE_PIP_VERSION_CHECK = '1'
  $env:PIP_NO_INPUT = '1'
  Remove-Item Env:PIP_INDEX_URL, Env:PIP_EXTRA_INDEX_URL, Env:PIP_FIND_LINKS, Env:PIP_TRUSTED_HOST, Env:PYTHONPATH, Env:PYTHONHOME -ErrorAction SilentlyContinue

  Run $PYEXE -I -B -m venv .venv          # venv создаёт именно 3.14.11 по полному пути
  $vpy = (Resolve-Path -LiteralPath '.\.venv\Scripts\python.exe').Path
  $vi = @(RunOut $vpy -I -B -c "import sys, platform; print(platform.python_version()); print(sys.base_prefix); print(sys.prefix)")
  "  venv: $($vi -join ' | ')" | Log
  Need ($vi[0] -eq $PYVER -and $vi[1] -eq $PYTARGET) "venv создан не тем интерпретатором: $($vi -join ' | ')"
  Run $vpy -I -m pip --version             # pip из комплекта 3.14.11, НЕ обновлять

  $pipargs = @('-I', '-m', 'pip', 'install', '--no-cache-dir', '--progress-bar', 'off',
               '--index-url', 'https://pypi.org/simple', '--require-hashes', '--only-binary=:all:', '-r', $REQ)

  # 5.1 Доказательство полноты: сухой прогон БЕЗ --no-deps. pip сам разрешает зависимости по метаданным;
  #     в режиме --require-hashes любая зависимость не из lock (или не та версия/хеш) = ошибка.
  Run $vpy @pipargs --dry-run --report pip_dryrun_report.json --log pip_dryrun.log
  Run $CHKPY -I -B verify_locks.py pip-report . pip_dryrun_report.json "--req=$REQ" "--py=$PYVER"
  Run $CHKPY -I -B verify_locks.py log-hosts pip_dryrun.log pypi.org files.pythonhosted.org

  # 5.2 Установка теми же флагами (тоже без --no-deps)
  Run $vpy @pipargs --log pip_install.log
  Run $CHKPY -I -B verify_locks.py log-hosts pip_install.log pypi.org files.pythonhosted.org

  # 5.3 Обязательные условия успеха
  Run $vpy -I -m pip check
  Run $vpy -I -B verify_locks.py venv-match . "--req=$REQ" "--py=$PYVER" "--base=$PYTARGET"
  Run $vpy -I -B -c "import fastapi, starlette, uvicorn, pydantic, sqlalchemy, psycopg, alembic, httpx, websockets, numpy, pandas, pytest; print('imports ok')"
  $impl = RunOne $vpy -I -B -c "import psycopg; print(psycopg.pq.__impl__)"
  Need ($impl -eq 'binary') "psycopg.pq.__impl__ = $impl, ожидается binary"
  Ok 5
}
```

## Шаг 6. npm: установка без скриптов

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $nv = RunOne node.exe --version
  Need ($nv -match '^v24\.18\.\d+$') "Node $nv, нужен v24.18.x"
  $plat = RunOne node.exe -p "process.platform + ' ' + process.arch"
  Need ($plat -eq 'win32 x64') "платформа Node: $plat"
  New-Item -ItemType File -Path empty.npmrc -Force | Out-Null
  $env:npm_config_userconfig = (Resolve-Path -LiteralPath .\empty.npmrc).Path   # не читать ~\.npmrc
  $env:npm_config_ignore_scripts = 'true'                                         # скрипты запрещены и через окружение
  $env:npm_config_cache = Join-Path (Get-Location) '.npm-cache'                   # кеш внутри проекта
  $env:npm_config_update_notifier = 'false'
  Remove-Item Env:NODE_ENV, Env:npm_config_omit, Env:npm_config_registry -ErrorAction SilentlyContinue
  Need ((RunOne npm.cmd config get ignore-scripts) -eq 'true') "ignore-scripts не включён"
  Need ((RunOne npm.cmd config get registry) -eq 'https://registry.npmjs.org/') "registry не npmjs"
  # Состав node_modules зависит от версии npm: npm 10 ставит 59 пакетов, npm 11.16.0 (в Node 24.18.1) ставит 56
  # (проверено на настоящей Windows). Проверка ниже повторяет правила npm 11, поэтому нужен ровно 11.16.0.
  $npmv = RunOne npm.cmd --version
  Need ($npmv -eq '11.16.0') "npm $npmv, проверка рассчитана на npm 11.16.0"

  # 6.1 Установка строго по package-lock.json; npm сверяет sha512 каждого архива; при расхождении
  #     package.json и lock npm ci останавливается и lock не меняет
  Run npm.cmd ci --ignore-scripts --include=dev --include=optional --no-audit --no-fund --logs-dir .\npm-logs --registry=https://registry.npmjs.org/

  # 6.2 Проверки
  $logs = @(Get-ChildItem -LiteralPath .\npm-logs -Filter *.log)
  Need ($logs.Count -ge 1) "нет лога npm"
  foreach ($l in $logs) { Run $CHKPY -I -B verify_locks.py log-hosts $l.FullName registry.npmjs.org }
  Run $CHKPY -I -B verify_locks.py npm-tree . --os=win32 --cpu=x64 "--node=$($nv.TrimStart('v'))" `
      --require=@next/swc-win32-x64-msvc --require=@next/safe-image-optimization-win32-x64-msvc `
      --require=@tailwindcss/oxide-win32-x64-msvc --require=lightningcss-win32-x64-msvc --require=@img/sharp-win32-x64
  Run $CHKPY -I -B verify_locks.py npm-scripts .
  Run npm.cmd ls --all
  Run npm.cmd ls next postcss               # next@16.5.2 со своим postcss@8.5.23; корневой postcss@8.5.34
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath package-lock.json).Hash.ToLower()
  Need ($h -eq 'b68bda75d050599eb30dfbbaf8b26867193d00040e810d3c54d7905ab998d74d') "package-lock.json изменился: $h"
  Ok 6
}
```

Без скриптов безопасно: ни у одного пакета дерева нет `preinstall`/`install`/`postinstall` и `binding.gyp` (проверено по registry в шаге 2 и по установленным файлам в 6.2). Нативные части приходят готовыми бинарниками в пяти пакетах `win32-x64`, наличие каждого проверяется явно.

## Шаг 7. Снимок «после» и сравнение

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $required = @(Get-Content -Encoding UTF8 snapshot_required.txt)
  $optArgs = @(Get-Content -Encoding UTF8 snapshot_optional.txt | ForEach-Object { "--optional=$_" })
  Run $CHKPY -I -B verify_locks.py snapshot snapshot_after.json @required @optArgs '--exclude=D:\crypto_paper\data'
  Run $CHKPY -I -B verify_locks.py diff snapshot_before.json snapshot_after.json      # любое отличие = СТОП
  Compare-Lines (Get-Content -Encoding UTF8 reg_before.txt) (RegState) $REG_ADD_OK $REG_DEL_OK 'реестр/PATH'
  # npm с теми же настройками, что в шаге 3 (без временных переменных шага 6)
  Remove-Item Env:npm_config_userconfig, Env:npm_config_cache, Env:npm_config_ignore_scripts, Env:npm_config_update_notifier -ErrorAction SilentlyContinue
  Compare-Lines (Get-Content -Encoding UTF8 npm_global_before.txt) (RunOut npm.cmd ls -g --depth=0) $null $null 'глобальные npm-пакеты'
  $norm = { param($x) @($x | ForEach-Object { ($_ -replace '\*', ' ' -replace '\s+', ' ').Trim() } | Where-Object { $_ }) }
  Compare-Lines (& $norm (Get-Content -Encoding UTF8 py_list_before.txt)) (& $norm (RunOut py -0p)) ('^-V:3\.14 ' + [regex]::Escape($PYEXE) + '$') $null 'список Python у лаунчера'
  Ok 7
}
```

Ожидаемое изменение в `py -0p`: появится строка `-V:3.14 …\Python314\python.exe` (старый лаунчер видит новую запись реестра). Следствие: голая команда `py` без версии начнёт запускать 3.14. Старый бот так не запускается: `start_bot.bat` и задача планировщика вызывают `.venv\Scripts\pythonw.exe` напрямую.

## Шаг 8. Результат

Прислать мне `install_log_*.txt`, `python_install.log*`, `pip_dryrun.log`, `pip_install.log`, `pip_dryrun_report.json`, `npm-logs\*.log`, `snapshot_*.json`, `reg_before.txt`. Установка закончена, только если в логе есть все строки `ШАГ 0: OK` … `ШАГ 7: OK`. Фаза 2 (код) начинается только после твоего отдельного «да».
