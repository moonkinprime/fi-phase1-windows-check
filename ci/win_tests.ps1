# Windows-тесты после основного прогона. Используют функции шага 0 (Run, RunOne, Need, Compare-Lines, RegState).
$ErrorActionPreference = 'Stop'
$VL = 'D:\crypto_platform\verify_locks.py'
function global:WT($name, [scriptblock]$sb, [bool]$expectStop, [string]$msgLike = '', [string]$tag = 'WT') {
  $threw = $false; $msg = ''; $wtSrc = ''
  $logAtStart = $global:LOG
  $n0 = if ($global:LOG -and (Test-Path -LiteralPath $global:LOG)) { @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG).Count } else { 0 }
  $wtRec = New-Object System.Collections.Generic.List[object]; $wtOld = $global:WTREC; $wtLogW = $global:WTLOGW
  $wtHook = $expectStop -and $wtOld -isnot [Collections.IList] -and (Test-Path Function:\LogW)
  if ($wtHook) { $global:WTREC = $wtRec; $global:WTLOGW = ${function:global:LogW}; ${function:global:LogW} = $global:WTLOGREC }
  try { & $sb | Out-Null } catch { $threw = $true; $msg = "$_"; $wtSrc = WtSource $_ }
  finally { if ($wtHook) { if ("$(${function:global:LogW})" -ceq "$global:WTLOGREC") { ${function:global:LogW} = $global:WTLOGW }; $global:WTREC = $wtOld; $global:WTLOGW = $wtLogW } }
  $msg0 = $msg
  # причина остановки печатается программой в лог, а не в текст исключения: ищем и там
  $newLog = ''
  if ($logAtStart -and (Test-Path -LiteralPath $logAtStart)) { $newLog = (@(Get-Content -Encoding UTF8 -LiteralPath $logAtStart) | Select-Object -Skip $n0) -join "`n" }
  if ($global:LOG -ne $logAtStart -and (Test-Path -LiteralPath $global:LOG)) { $newLog += "`n" + ((Get-Content -Encoding UTF8 -LiteralPath $global:LOG) -join "`n") }
  # текст ошибки, в котором ищется причина. У «СТОП: <команда> -> код N» это только «-> код N»: слово из самой команды не причина
  $txt = if ($wtSrc -eq 'see-log' -and $msgLike -notlike '*-> код*') { $msg -replace '\A[^\r\n]* -> код', '-> код' } else { $msg }
  if ($expectStop -and $threw) {
    if ($wtSrc -eq 'test-check') { $msg = "ПРОВЕРКА ТЕСТА НЕ ПРОЙДЕНА; $msg"; $threw = $false }
    elseif (-not $msgLike) { $msg = "В ТЕСТЕ НЕ ЗАДАНА ОЖИДАЕМАЯ ПРИЧИНА ОСТАНОВКИ; $msg"; $threw = $false }
    # причина обязана быть в тексте самой ошибки; в логе она ищется, только если текст остановки сам к нему отсылает (see-log)
    elseif ($txt -notlike "*$msgLike*" -and $wtSrc -ne 'see-log') { $msg = "ОСТАНОВКА ПО ДРУГОЙ ПРИЧИНЕ; $msg"; $threw = $false }
  }
  # сбой внутри блока инструкции (тесты FT): причина СТОП должна попасть и в лог (trap в каждом блоке)
  if ($tag -eq 'FT' -and $expectStop -and $threw -and $newLog -notmatch 'СТОП') { $msg = "СТОП НЕ ЗАПИСАН В ЛОГ; $msg"; $threw = $false }
  # при ожидаемой остановке в логе не должно появиться новой строки «ШАГ N: OK»
  if ($expectStop -and $newLog -match 'ШАГ \d: OK') { $msg = "НОВАЯ СТРОКА ШАГ OK ПОСЛЕ ОСТАНОВКИ; $msg"; $threw = $false }
  # ожидается СТОП: в логе причина ищется только в строках, которые написала сама остановившаяся функция.
  # ожидается OK: остановки нет, образец = строка, которую шаг обязан записать в лог (строки запуска «> » не в счёт)
  $why = if (-not $expectStop) { @($newLog -split '\r?\n' | Where-Object { $_ -notlike '> *' }) -join "`n" } elseif ($wtSrc -eq 'see-log') { @(WtOwnLog $msg0 $wtRec) -join "`n" } else { '' }
  $pass = ($threw -eq $expectStop) -and (-not $msgLike -or $txt -like "*$msgLike*" -or ($why -and $why -like "*$msgLike*"))
  $m = if ($msg.Length -gt 220) { $msg.Substring(0, 220) } else { $msg }
  S ("{5} {0} | {1} | ожидалось {2}, получено {3} | {4}" -f $(if ($pass) { 'PASS' } else { 'FAIL' }), $name, $(if ($expectStop) { 'СТОП' } else { 'OK' }), $(if ($threw) { 'СТОП' } else { 'OK' }), $m, $tag)
}
# rev7.6 (AUDIT-010, найдено на прогоне №63): чья это остановка. Ожидаемой засчитывается только остановка по ожидаемой причине.
# Раньше тест «ожидается СТОП» проходил, если провалилась проверка самого теста, а образец нашёлся в её тексте или в логе, или
# если образец не был задан вовсе. Так с редакций 7.3-7.4.1 проходили W1, W2, W5, W6, INPUT-HASH-01b и F3.
#   test-check: Need вызвана прямо из файла .ps1 или текст «тест: ...» = провал проверки самого теста, всегда FAIL;
#   see-log:    остановка, текст которой сам отсылает к логу. Таких в инструкции ровно две: Invoke-Checked «... -> код N» (причину
#               напечатала запущенная программа; VL бросает её же дальше) и Compare-Lines «... изменилось (см. строки выше)».
#               Проверяются и текст целиком, и функция, которая бросила. Только для них причина ищется в логе, и то не во всём,
#               а в строках, которые написала сама эта функция в этом вызове (WTLOGREC, WtOwnLog);
#   other:      всё остальное (и код инструкции, и код теста, и текст, выполненный через Invoke-Expression): причина обязана быть
#               в тексте самой ошибки
function global:WtSource($er) {
  $st = @("$($er.ScriptStackTrace)" -split '\r?\n'); $t = "$er"
  if ($t -match '^(СТОП: )?тест: ' -or ($st.Count -ge 2 -and $st[0] -match '^\S+ (global:)?Need, ' -and $st[1] -match '\.ps1: ')) { return 'test-check' }
  if ($t -cmatch '\AСТОП: [^\r\n]+ -> код -?\d+\z' -and $st[0] -match '^\S+ (global:)?(Invoke-Checked|VL), <No file>: ') { return 'see-log' }
  if ($t -cmatch '\AСТОП: [^\r\n]+ изменилось \(см\. строки выше\)\z' -and $st.Count -ge 2 -and $st[0] -match '^\S+ (global:)?Need, <No file>: ' -and $st[1] -match '^\S+ (global:)?Compare-Lines, <No file>: ') { return 'see-log' }
  return 'other'
}
# Кто написал строку лога. На время теста «ожидается СТОП» функция LogW инструкции обёрнута: в лог идёт то же самое, а обёртка
# запоминает вызов функции, из которой пришла строка (стек вызовов PowerShell; сама Log пропускается). Формат строки не важен
$global:WTLOGREC = {
  param([string[]]$lines)
  $cs = @(Get-PSCallStack); $i = 1; while ($i -lt $cs.Count - 1 -and $cs[$i].FunctionName -match '^(global:)?Log(<\w+>)?$') { $i++ }
  $global:WTREC.Add([pscustomobject]@{ Inv = $cs[$i].InvocationInfo; Lines = $lines })
  & $global:WTLOGW $lines
}
$global:WTMD = if ($PAYLOAD) { [IO.File]::ReadAllText("$PAYLOAD\INSTALL_CHECK.md").Replace("`r", '') } else { '' }
# Строки остановившегося вызова. Функция настоящая, если её текст дословно есть в инструкции (одного имени мало). У Invoke-Checked
# нужен вызов с той же командой, что в тексте остановки, и берётся только вывод программы, без строки запуска; у Compare-Lines
# последний вызов
function global:WtOwnLog([string]$t, $recs) {
  $fn = 'Compare-Lines'; $cmd = ''; if ($t -cmatch '\AСТОП: ([^\r\n]+) -> код -?\d+\z') { $fn = 'Invoke-Checked'; $cmd = $Matches[1] }
  $inv = $null; $calls = New-Object System.Collections.Generic.List[object]
  foreach ($r in $recs) {
    $c = $r.Inv.MyCommand
    if ($c -isnot [System.Management.Automation.FunctionInfo] -or $c.Name -cnotmatch "^(global:)?$fn`$") { continue }
    if (-not [object]::ReferenceEquals($inv, $r.Inv)) {
      if (-not $global:WTMD -or -not $global:WTMD.Contains($c.ScriptBlock.Ast.Extent.Text.Replace("`r", ''))) { continue }
      $inv = $r.Inv; $calls.Add((New-Object System.Collections.Generic.List[string]))
    }
    foreach ($l in $r.Lines) { $calls[$calls.Count - 1].Add($l) }
  }
  if ($fn -eq 'Compare-Lines') { if ($calls.Count) { $calls[$calls.Count - 1] }; return }
  $sp = $cmd.IndexOf(' '); if ($sp -lt 0) { $sp = $cmd.Length }; $exe = $cmd.Substring(0, $sp); $rest = $cmd.Substring($sp)
  for ($i = $calls.Count - 1; $i -ge 0; $i--) {
    $l = $calls[$i][0]
    # программа в тексте остановки названа полным путём или коротким именем (npm.cmd, py), в строке запуска всегда полный путь
    $same = $l -ceq "> $cmd" -or ($exe -notmatch '[\\/]' -and $l.EndsWith($rest, [StringComparison]::Ordinal) -and $l.Substring(0, $l.Length - $rest.Length) -match ('\\' + [regex]::Escape($exe) + '(\.exe|\.cmd)?$'))
    if ($same) { $calls[$i] | Select-Object -Skip 1; return }
  }
}
function Py($code) { RunOne $CHKPY -I -B -c $code }
S "---- Windows-тесты"
if (-not (Get-Command Run -ErrorAction SilentlyContinue)) { S "WT SKIP все: шаг 0 не выполнился"; return }

# 1. Invoke-Checked на настоящих Windows-программах
WT 'cmd /c exit 3 -> СТОП' { Run cmd.exe /c exit 3 } $true 'код 3'
WT 'stderr при коде 0 -> не СТОП' { Run cmd.exe /c "echo warn 1>&2" } $false
WT 'py -3.99 (нет такой версии) -> СТОП' { Run py -3.99 -c pass } $true 'py -3.99 -c pass -> код '
WT 'npm.cmd ls несуществующего пакета -> СТОП' { Push-Location D:\crypto_platform; try { Run npm.cmd ls no-such-package-xyz } finally { Pop-Location } } $true 'npm.cmd ls no-such-package-xyz -> код 1'
WT 'старый LASTEXITCODE=0 не маскирует ошибку' { $global:LASTEXITCODE = 0; Run cmd.exe /c exit 7 } $true 'код 7'
WT 'RunOne берёт последнюю строку' { $x = RunOne cmd.exe /c "echo a& echo  b "; Need ($x -eq 'b') "получено '$x'" } $false
WT 'псевдоним вместо программы -> СТОП' { Set-Alias npmx npm.cmd -Scope Global; Run npmx --version } $true "'npmx'"
WT 'несуществующая программа -> СТОП' { Run no-such-program-xyz.exe } $true "'no-such-program-xyz.exe'"

# 2. Снимок: настоящие junction, symlink, обязательные/необязательные пути, нечитаемый файл
Remove-Item -Recurse -Force D:\wt -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force D:\wt\root\sub, D:\wt\outside, D:\wt\outside2, D:\wt\snaps | Out-Null
Set-Content D:\wt\root\sub\f.txt 'f'; Set-Content D:\wt\outside\x.txt 'x'; Set-Content D:\wt\outside2\y.txt 'y'
cmd /c mklink /J D:\wt\root\j D:\wt\outside | Out-Null
$ADM = IsAdmin
if ($ADM) {
  cmd /c mklink /D D:\wt\root\dsym D:\wt\outside | Out-Null
  cmd /c mklink D:\wt\root\fsym.txt D:\wt\outside\x.txt | Out-Null
  S "  junction: $((Get-Item D:\wt\root\j).LinkType); dsym: $((Get-Item D:\wt\root\dsym).LinkType); fsym: $((Get-Item D:\wt\root\fsym.txt).LinkType)"
} else { S "  junction: $((Get-Item D:\wt\root\j).LinkType); символические ссылки не созданы: обычному пользователю Windows это запрещено (без режима разработчика)" }
WT 'snapshot с junction/symlink внутри' { Run $CHKPY -I -B $VL snapshot D:\wt\snaps\s1.json D:\wt\root } $false
WT 'junction/symlink записаны как LINK, внутрь не пройдено' {
  $r = Py "import json;e=json.load(open(r'D:\wt\snaps\s1.json'))['entries'];print(e.get(r'd:\wt\root\j','?')[:4], e.get(r'd:\wt\root\dsym','?')[:4], e.get(r'd:\wt\root\fsym.txt','?')[:4], sum(1 for k in e if k.startswith(r'd:\wt\root\j\\') or k.startswith(r'd:\wt\outside')))"
  $want = if ($ADM) { 'LINK LINK LINK 0' } else { 'LINK ? ? 0' }
  Need ($r -eq $want) "получено '$r', ожидается '$want'" } $false
Set-Content D:\wt\outside\x.txt 'changed'
WT 'изменение за junction не видно (вне снимка)' { Run $CHKPY -I -B $VL snapshot D:\wt\snaps\s2.json D:\wt\root; Run $CHKPY -I -B $VL diff D:\wt\snaps\s1.json D:\wt\snaps\s2.json } $false
cmd /c rmdir D:\wt\root\j; cmd /c mklink /J D:\wt\root\j D:\wt\outside2 | Out-Null
WT 'цель junction изменена -> diff СТОП' { Run $CHKPY -I -B $VL snapshot D:\wt\snaps\s3.json D:\wt\root; Run $CHKPY -I -B $VL diff D:\wt\snaps\s1.json D:\wt\snaps\s3.json } $true 'изменён: d:\wt\root\j '
WT 'путь снимка сам junction -> СТОП' { Run $CHKPY -I -B $VL snapshot D:\wt\snaps\s4.json D:\wt\root\j } $true 'путь снимка сам является ссылкой/junction'
WT 'обязательный путь отсутствует -> СТОП' { Run $CHKPY -I -B $VL snapshot D:\wt\snaps\s5.json D:\wt\root D:\wt\no_such } $true 'обязательный путь не существует'
WT 'необязательный путь отсутствует -> не СТОП' { Run $CHKPY -I -B $VL snapshot D:\wt\snaps\s6.json D:\wt\root '--optional=D:\wt\no_such' } $false
Set-Content D:\wt\root\sub\f.txt 'evil'
WT 'изменён файл -> diff СТОП' { Run $CHKPY -I -B $VL snapshot D:\wt\snaps\s7.json D:\wt\root; Run $CHKPY -I -B $VL diff D:\wt\snaps\s3.json D:\wt\snaps\s7.json } $true 'изменён: d:\wt\root\sub\f.txt'
Set-Content D:\wt\root\sub\locked.txt 'l'
icacls D:\wt\root\sub\locked.txt /deny "$($env:USERNAME):(R)" | Out-Null
WT 'нечитаемый файл -> СТОП' { Run $CHKPY -I -B $VL snapshot D:\wt\snaps\s8.json D:\wt\root } $true 'root\sub\locked.txt: '
icacls D:\wt\root\sub\locked.txt /remove:d "$env:USERNAME" | Out-Null

# 3. Настоящий снимок основного прогона
if (Test-Path D:\crypto_platform\snapshot_before.json) {
  WT 'основной снимок: junction в D:\crypto_paper = LINK, data = EXCLUDED, .venv и bot внутри, C:\outside_target не читался' {
    $r = Py "import json;s=json.load(open(r'D:\crypto_platform\snapshot_before.json'));e=s['entries'];print(e.get(r'd:\crypto_paper\tools\junction_out','?')[:4], e.get(r'd:\crypto_paper\data'), sum(k.startswith('d:\\crypto_paper\\.venv\\') for k in e)>10, r'd:\crypto_paper\bot\live.py' in e, sum(k.startswith('d:\\crypto_paper\\data\\') or k.startswith('c:\\outside_target') for k in e))"
    Need ($r -eq 'LINK EXCLUDED True True 0') "получено '$r'" } $false
  WT 'основной снимок: состав путей' { S ("  " + (Py "import json;m=json.load(open(r'D:\crypto_platform\snapshot_before.json'))['meta'];print(m['roots'], m['optional'], m['excludes'])")) } $false
} else { S 'WT SKIP основной снимок: нет snapshot_before.json' }

# 4. npm на Windows
if (Test-Path D:\crypto_platform\node_modules\react) {
  Push-Location D:\crypto_platform
  try {
    Rename-Item node_modules\react react_real
    cmd /c mklink /J node_modules\react D:\crypto_platform\node_modules\react_real | Out-Null
    WT 'junction вместо пакета в node_modules -> npm-tree СТОП' { Run $CHKPY -I -B $VL npm-tree . --os=win32 --cpu=x64 --node=24.24.0 } $true 'ссылка'
    cmd /c rmdir node_modules\react; Rename-Item node_modules\react_real react
    WT 'npm-tree после отката' { Run $CHKPY -I -B $VL npm-tree . --os=win32 --cpu=x64 --node=24.24.0 '--require=@next/swc-win32-x64-msvc' } $false
    WT 'то же дерево как linux/x64 -> СТОП' { Run $CHKPY -I -B $VL npm-tree . --os=linux --cpu=x64 --node=24.24.0 } $true 'не установлен node_modules/@next/swc-linux-x64'
    WT 'Windows-бинарники реально лежат на диске' {
      foreach ($p in '@next\swc-win32-x64-msvc', '@next\safe-image-optimization-win32-x64-msvc', '@tailwindcss\oxide-win32-x64-msvc', 'lightningcss-win32-x64-msvc', '@img\sharp-win32-x64') {
        $f = @(Get-ChildItem -Recurse -File "node_modules\$p" -Include *.node, *.dll, *.exe)
        Need ($f.Count -ge 1) "нет .node/.dll/.exe в $p"; S "    $p : $($f[0].Name)" } } $false
  } finally { Pop-Location }
} else { S 'WT SKIP npm: node_modules нет' }

# 5. venv-match на Windows
if (Test-Path D:\crypto_platform\.venv\Scripts\python.exe) {
  Push-Location D:\crypto_platform
  try {
    $vpy = (Resolve-Path .\.venv\Scripts\python.exe).Path
    S ("  venv: " + (RunOne $vpy -I -B -c "import sys;print(sys.version.split()[0], sys.base_prefix)"))
    S ("  pyvenv.cfg: " + ((Get-Content .\.venv\pyvenv.cfg) -join ' | '))
    $sp = '.\.venv\Lib\site-packages'
    Set-Content "$sp\evil.py" 'x'
    WT 'лишний файл в site-packages -> venv-match СТОП' { Run $vpy -I -B $VL venv-match . "--req=$REQ" "--py=$PYVER" "--base=$PYTARGET" } $true 'лишний файл'
    Remove-Item "$sp\evil.py"
    Rename-Item "$sp\idna\codec.py" codec.py.bak
    WT 'удалён файл из RECORD -> venv-match СТОП' { Run $vpy -I -B $VL venv-match . "--req=$REQ" "--py=$PYVER" "--base=$PYTARGET" } $true 'отсутствует'
    Rename-Item "$sp\idna\codec.py.bak" codec.py
    $coreOrig = [IO.File]::ReadAllBytes((Resolve-Path "$sp\idna\core.py").Path)   # rev7: только откат после теста
    Add-Content "$sp\idna\core.py" '# tampered'
    WT 'изменён файл пакета -> venv-match СТОП' { Run $vpy -I -B $VL venv-match . "--req=$REQ" "--py=$PYVER" "--base=$PYTARGET" } $true 'RECORD'
    WT 'venv-match с другим --base -> СТОП' { Run $vpy -I -B $VL venv-match . "--req=$REQ" "--py=$PYVER" "--base=C:\Python312" } $true "базовый интерпретатор $PYTARGET, ожидается C:\Python312"
    [IO.File]::WriteAllBytes((Resolve-Path "$sp\idna\core.py").Path, $coreOrig)
  } finally { Pop-Location }
} else { S 'WT SKIP venv: нет .venv' }

# 6. Реестр/PATH: RegState + Compare-Lines на настоящем реестре
if (Test-Path D:\crypto_platform\reg_before.txt) {
  $before = Get-Content -Encoding UTF8 D:\crypto_platform\reg_before.txt
  WT 'реестр сейчас: ни одного изменения (rev7.6: разрешённых больше нет)' { Compare-Lines $before (RegState) $REG_ADD_OK $REG_DEL_OK 'реестр' } $false
  $oldPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  $envK73 = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $false)
  $rawPath73 = $envK73.GetValue('Path', $null, 'DoNotExpandEnvironmentNames'); $rawKind73 = $envK73.GetValueKind('Path'); $envK73.Close()
  [Environment]::SetEnvironmentVariable('Path', "$oldPath;C:\evil", 'User')
  WT 'PATH пользователя изменён -> СТОП' { Compare-Lines $before (RegState) $REG_ADD_OK $REG_DEL_OK 'реестр' } $true ';C:\evil'
  # rev7.3 (исправление теста): откат ТОЧНО как было (сырой текст %USERPROFILE%… и тип REG_EXPAND_SZ). Прежний откат через
  # SetEnvironmentVariable записывал раскрытый текст как REG_SZ, то есть сам менял реестр; 7.2 этого не видела (читала с раскрытием)
  $envK73 = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
  $envK73.SetValue('Path', $rawPath73, $rawKind73); $envK73.Close()
  # rev7.6 (исправление теста): откат точно как было. Раньше ветку Python\PythonCore пользователя уже создавал установщик 3.14,
  # теперь её может не быть, и тест оставлял после себя пустые родительские ключи
  $noKey76 = @('HKCU:\Software\Python\PythonCore', 'HKCU:\Software\Python' | Where-Object { -not (Test-Path $_) })
  New-Item -Force 'HKCU:\Software\Python\PythonCore\3.13' | Out-Null
  WT 'чужая ветка PythonCore\3.13 -> СТОП' { Compare-Lines $before (RegState) $REG_ADD_OK $REG_DEL_OK 'реестр' } $true 'Python\PythonCore\3.13'
  Remove-Item -Recurse 'HKCU:\Software\Python\PythonCore\3.13'; foreach ($x in $noKey76) { Remove-Item $x }
  $hadPy = Test-Path 'HKCU:\Software\Classes\.py'
  $oldDef = if ($hadPy) { (Get-Item 'HKCU:\Software\Classes\.py').GetValue('') } else { $null }
  if (-not $hadPy) { New-Item -Force 'HKCU:\Software\Classes\.py' | Out-Null }
  Set-Item 'HKCU:\Software\Classes\.py' -Value 'Evil.File'
  WT 'ассоциация .py изменена -> СТОП' { Compare-Lines $before (RegState) $REG_ADD_OK $REG_DEL_OK 'реестр' } $true 'Evil.File'
  if ($hadPy) { if ($null -ne $oldDef) { Set-Item 'HKCU:\Software\Classes\.py' -Value $oldDef } else { (Get-Item 'HKCU:\Software\Classes\.py').OpenSubKey('', $true) | Out-Null; Remove-ItemProperty 'HKCU:\Software\Classes\.py' -Name '(default)' -ErrorAction SilentlyContinue } } else { Remove-Item -Recurse 'HKCU:\Software\Classes\.py' }
  WT 'после отката снова ни одного изменения' { Compare-Lines $before (RegState) $REG_ADD_OK $REG_DEL_OK 'реестр' } $false
  $rs = RegState; S "  строк RegState: $($rs.Count); строк с PythonCore\3.14: $(@($rs | Where-Object { $_ -match 'PythonCore\\3\.14' }).Count)"
} else { S 'WT SKIP реестр: нет reg_before.txt' }

# 7. Подписи и хеши: python.exe своей копии и пакет (rev7.6: установщика больше нет, те же две подмены проверяются на python.exe и пакете)
if (Test-Path -LiteralPath $PYEXE) {
  $sig = Get-AuthenticodeSignature $PYEXE
  S "  python.exe: $($sig.Status) | $($sig.SignerCertificate.Subject) | $($sig.SignerCertificate.Thumbprint) | TS: $($sig.TimeStamperCertificate.Subject)"
  Copy-Item $PYEXE D:\wt\tampered.exe
  $fs = [IO.File]::Open('D:\wt\tampered.exe', 'Open', 'ReadWrite'); $fs.Seek(1024, 'Begin') | Out-Null; $fs.WriteByte(0x5A); $fs.Close()
  WT 'подменённый байт в python.exe -> подпись не Valid' { $t = Get-AuthenticodeSignature D:\wt\tampered.exe; S "    статус подменённого: $($t.Status)"; if ($t.Status -ne 'Valid') { throw "СТОП: подпись $($t.Status)" } } $true 'подпись HashMismatch'
  Copy-Item -LiteralPath $PYZIP D:\wt\tampered.nupkg
  $fs = [IO.File]::Open('D:\wt\tampered.nupkg', 'Open', 'ReadWrite'); $fs.Seek(1000000, 'Begin') | Out-Null; $b0 = $fs.ReadByte(); $fs.Seek(1000000, 'Begin') | Out-Null; $fs.WriteByte($b0 -bxor 1); $fs.Close()
  WT 'подменённый пакет Python -> хеш не совпал (настоящий Open-OwnPyZip)' { $k = $global:PYZIP; $global:PYZIP = 'D:\wt\tampered.nupkg'; try { (Open-OwnPyZip).Dispose() } finally { $global:PYZIP = $k } } $true 'пакет Python не официальный: SHA-256'
} else { S 'WT FAIL | нет своей копии python.exe' }
WT 'py -3.12 после установки: тот же 3.12.10' { $x = RunOne py -3.12 -I -c "import sys,platform;print(platform.python_version(), sys.executable)"; Need ($x -eq "3.12.10 $CHKPY") "получено '$x'" } $false
WT 'python3.14 не в PATH' { Need (-not (Get-Command python3.14.exe -ErrorAction SilentlyContinue)) 'есть в PATH' } $false

# 7b. Подлинность и место программ по логу шага 0/4
$lg = Get-Content -Encoding UTF8 -LiteralPath $global:LOG
foreach ($w in 'лаунчер py', 'Python для проверок', 'node.exe', 'python.exe 3.14.11') {
  if ($w -eq 'python.exe 3.14.11' -and -not ($lg -match 'ШАГ 4: OK')) { S "WT SKIP подпись python.exe 3.14.11: шаг 4 не пройден"; continue }
  WT "подпись Valid и SHA-256 в логе: $w" { $l = @($lg | Where-Object { $_ -like "*  ${w}: *подпись Valid*" }); Need ($l.Count -ge 1) "нет строки"; S "    $($l[0].Trim())" } $false
}
WT 'npm запускается как node.exe + npm-cli.js; npm.cmd из папки node.exe с официальным SHA-256 (rev7: строка лога NPMCLI= вместо NPMCMD=)' { $l = @($lg | Where-Object { $_ -like '*NPMCLI=*' }); $w = @($lg | Where-Object { $_ -like '*  npm.cmd: *(официальный)*' }); Need ($l.Count -ge 1 -and $w.Count -ge 1) 'нет строк'; S "    $($l[0].Trim())"; S "    $($w[0].Trim())" } $false

# 8. Подменённый файл ловится шагом 1
New-Item -ItemType Directory -Force D:\wt\cp2 | Out-Null
Copy-Item D:\crypto_platform\requirements-py314.lock, D:\crypto_platform\package.json, D:\crypto_platform\package-lock.json, D:\crypto_platform\verify_locks.py D:\wt\cp2\
Add-Content D:\wt\cp2\verify_locks.py '# x'
Push-Location D:\wt\cp2
WT 'шаг 1 с изменённым verify_locks.py -> СТОП на хеше' { Invoke-Expression $blocks[1] } $true 'хеш verify_locks.py'
Pop-Location
$n = @(Select-String -Path "$R\summary.txt" -Pattern '^WT PASS').Count; $f = @(Select-String -Path "$R\summary.txt" -Pattern '^WT FAIL').Count
S "WINDOWS-ТЕСТЫ: PASS $n, FAIL $f"
