# Надёжность CI (редакция 7.2, НЕ часть инструкции): упавший файл тестов = FAIL (цикл в all.ps1), обязательные тесты
# не могут пропасть молча, S6 смотрит только лог ТЕКУЩЕГО основного прогона, CI завершается с кодом 1
# при любом FAIL. Используется ci/all.ps1, ci/rev71_tests.ps1 (S6) и самопроверкой ci/selftest72.ps1.

function global:Get-CurrentMainLog {
  # Лог основного прогона ЭТОГО запуска CI. $MainLog = путь, который шаг 0 основного прогона записал в
  # $global:LOG (all.ps1 запоминает его сразу после блока 0). Старые логи из папки не берутся никогда.
  param([string]$MainLog, [datetime]$RunStart)
  if (-not $MainLog) { throw 'нет лога текущего основного прогона (шаг 0 не создал лог)' }
  if (-not (Test-Path -LiteralPath $MainLog -PathType Leaf)) { throw "лог текущего прогона не найден: $MainLog" }
  $fi = Get-Item -LiteralPath $MainLog
  if ($fi.CreationTimeUtc -lt $RunStart.ToUniversalTime().AddSeconds(-2)) { throw "лог $MainLog создан раньше этого прогона ($($fi.CreationTimeUtc.ToString('s')) < $($RunStart.ToUniversalTime().ToString('s')))" }
  $first = @(Get-Content -Encoding UTF8 -LiteralPath $MainLog -TotalCount 1)
  if ($first.Count -lt 1 -or $first[0] -notlike 'ШАГ 0: начало*') { throw "лог $MainLog начинается не со строки 'ШАГ 0: начало'" }
  return (Resolve-Path -LiteralPath $MainLog).Path
}

function global:Measure-NpmPrecheck {
  # Ядро теста S6: в основном прогоне (строки до «ШАГ 7: OK») каждому запуску npm (npm-cli.js / npm-prefix.js)
  # непосредственно предшествует Assert-NodeNpm (строка запуска verify_locks.py npm-self и RESULT npm-self: OK).
  # Возвращает объект {Runs; Bad; HasStep7}. Без «ШАГ 7: OK» в ЭТОМ логе = исключение.
  param([string]$LogPath, [string]$NodeExe, [string]$NpmCli, [string]$NpmPfx)
  $all = @(Get-Content -Encoding UTF8 -LiteralPath $LogPath)
  $end = -1; for ($i = 0; $i -lt $all.Count; $i++) { if ($all[$i] -like '*ШАГ 7: OK*') { $end = $i; break } }
  if ($end -le 0) { throw "в логе текущего прогона нет 'ШАГ 7: OK': $LogPath" }
  $lines = $all[0..$end]
  $cmdIdx = @(for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i].StartsWith('> ')) { $i } })
  $n = 0; $bad = @()
  for ($k = 0; $k -lt $cmdIdx.Count; $k++) {
    $l = $lines[$cmdIdx[$k]]
    if ($l.StartsWith("> $NodeExe $NpmCli") -or $l.StartsWith("> $NodeExe $NpmPfx")) {
      $n++
      $prev = if ($k -gt 0) { $cmdIdx[$k - 1] } else { -1 }
      $between = if ($prev -ge 0) { $lines[($prev + 1)..($cmdIdx[$k] - 1)] } else { @() }
      if ($prev -lt 0 -or $lines[$prev] -notmatch ' verify_locks\.py npm-self ' -or -not ($between -contains 'RESULT npm-self: OK')) { $bad += $l.Substring(0, [Math]::Min(150, $l.Length)) }
    }
  }
  return [pscustomobject]@{ Runs = $n; Bad = $bad }
}

# Обязательные тесты. ID = первое слово названия теста. Пропуск обязательного теста (SKIP, ранний выход,
# падение файла) = FAIL. Разрешённые по режиму исключения перечислены явно.
$global:REQ71_ALL = @('S1','S2','S3','S4','S5','S6','S7','N0','N1','N2','N3','N4','N5','N6','N7','N8','N9','N10','N11','N12','N13','N14','N15',
  'W1','W2','W2b','W3','W4','W5','W6','W7','G0','G1','G2','P1','G3','G4','P2','G5','G5b','G6')
$global:REQ71_ADMIN = @('N16')   # MSI-копии Node у обычного пользователя нет (явный SKIP). rev7.5: N8, N9 обязательны всем (своя папка Node доступна на запись)
$global:REQ72_ALL = @('A0','B1','A1','A2','A3','A4','A5','A6','A7','A8','A9','A10','A11','H1','P3','H2',
  'F1','P4','F2','F3b','P5','F3','F4','P6','F5','F6','F7','F8','F9','F10','P7','F11','F12','F13','F15','F16',
  'X0','X1','X2','P8','X3','X4','X5','X6','P9','X7','X8','P10','X13','U1','U2','U3','U4','U5')
$global:REQ72_ADMIN = @('F14', 'X9', 'X10', 'X11', 'X12')   # запись в HKLM и HKCU\Software\Policies, netsh winhttp: только администратор
# rev7.3: обязательные тесты R73 (ci/rev73_tests.ps1); только администратор: запись в HKLM, netsh set advproxy setting-scope=machine
$global:REQ73_ALL = @('R1','R2','R3','R4','R5','R6','R7','R8','R9','R10','R11','R12','R13','P1','R14','R15','R16','R17','R18','R19','R20','R21','R22','R23','R26',
  'L1','L2','L3','L4','L5','P2','P3','L6','W1','W2','W3','W4','W10','N1','N2','N3','N4','N5','N6','N7','N8','N9')
$global:REQ73_ADMIN = @('R24', 'R25', 'L4b', 'W5', 'W6', 'W7', 'W8', 'W9')   # L4b: файл в корне D: (обычному пользователю нельзя)
# rev7.4: обязательные тесты R74 (ci/rev74_tests.ps1); только администратор: запись в HKLM, LocalMachine\Root, netsh winhttp set proxy
$global:REQ74_ALL = @('NODE-01','NODE-02','NODE-03','NODE-04','NODE-05','NODE-06','REG64-01','REG32-01','REG32-02','REG64-02','REGACCESS-01','REGVIEW-01','PY314-33','REGTYPE-01','REGTYPE-02','REGTYPE-08','REGTYPE-09','P74-02','REGCLOSE-01','REGRACE-01','REGRACE-02','REGRACE-03','REGRACE-04','REGRACE-05','REGRACE-06','REGRACE-07','SNAPSHOT-01','SNAPSHOT-02','P74-03','SNAPSHOT-03','SNAPSHOT-04','SNAPSHOT-05','LOGCOLD-01','LOGSTOP-02','LOGSTOP-03','P74-04','LOGFAIL-01','LOGFAIL-02','LOGCONS-04','WINHTTP-01','WINHTTP-02','ADVPROXY-17','ADVPROXY-18','CERT-01','CERT-02','CERT-03','CERT-04','CERT-05','CERT-06','CERT-07','CERT-08','CERT-09','CERT-11','ADVPROXY-01','ADVPROXY-02','ADVPROXY-03','ADVPROXY-04','ADVPROXY-05','ADVPROXY-06','ADVPROXY-07','ADVPROXY-08','ADVPROXY-09','ADVPROXY-10','ADVPROXY-11','ADVPROXY-12','ADVPROXY-13','ADVPROXY-14','ADVPROXY-15','ADVPROXY-16','REGTYPE-03','REGTYPE-04','REGTYPE-05','REGTYPE-06','REGTYPE-07')
$global:REQ74_ADMIN = @('REG64-03','REG32-03','REG32-04','PY314-32','REGSNAP-32','P74-01','WINHTTP-03','WINHTTP-04','CERT-10')
# rev7.4.1: обязательные тесты R741 (ci/rev741_tests.ps1; тот же список в ci/manifest741.json, сверяет CI-AUDIT-02);
# только администратор: запись в HKLM (Uninstall, Installer\Products, Session Manager\Environment), symlink на файл
$global:REQ741_ALL = @('REGRACE-08','REGRACE-09','REGRACE-10','REGRACE-11','REGRACE-13','REGRACE-12','P741-01',
  'PY314-TYPE-01','PY314-TYPE-02','PY314-TYPE-03','PY314-TYPE-04','PY314-TYPE-05','PY314-TYPE-06','PY314-TYPE-07','PY314-TYPE-08','P741-02',
  'ENV-RACE-01','P741-03','ENV-RACE-02','ENV-RACE-03','ENV-RACE-04','ENV-RACE-05','ENV-RACE-06','ENV-RACE-07','ENV-RACE-08',
  'INPUT-HASH-01','INPUT-HASH-01b','INPUT-HASH-02','INPUT-HASH-03','INPUT-HASH-04','INPUT-HASH-05','INPUT-HASH-06','INPUT-HASH-07','INPUT-HASH-08','INPUT-HASH-09','INPUT-HASH-10',
  'TESTFIX-01','TESTFIX-02','TESTFIX-03','TESTFIX-04',
  'SEPNODE-01','SEPNODE-02','SEPNODE-03','SEPNODE-04','SEPNODE-05','SEPNODE-06','SEPNODE-06b','SEPNODE-07','SEPNODE-07b','SEPNODE-08','SEPNODE-09','SEPNODE-10','SEPNODE-11','SEPNODE-12','SEPNODE-13','SEPNODE-14','SEPNODE-15','SEPNODE-16','SEPNODE-17','SEPNODE-18','SEPNODE-19','SEPNODE-20','SEPNODE-21',
  'OWNPY-01','OWNPY-02','OWNPY-03','OWNPY-04','OWNPY-05','OWNPY-06','OWNPY-07','OWNPY-08','OWNPY-09','OWNPY-10','OWNPY-11','OWNPY-12','OWNPY-13','OWNPY-15','OWNPY-16','OWNPY-14',
  'CI-AUDIT-01','CI-AUDIT-02','CI-AUDIT-03','CI-AUDIT-04')
$global:REQ741_ADMIN = @('REGRACE-08M','REGRACE-09M','REGRACE-10M','REGRACE-11M','PY314-TYPE-08M','PY314-TYPE-06M','ENV-RACE-03M','ENV-RACE-04M','ENV-RACE-05M','INPUT-HASH-05S')
$global:MIN_TAG = @{ admin = @{ CI = 12; WT = 42; ISO = 19; FT = 18; R7 = 50; PY314 = 10; R74 = 83; R741 = 93 }; nonadmin = @{ CI = 12; WT = 42; ISO = 18; FT = 18; R7 = 44; R74 = 74; R741 = 83 } }

function global:Assert-Required {
  # $Req71/$Req72 = обязательные ID (по умолчанию по режиму); $Min = минимальное число тестов по тегам
  param([string]$SummaryPath, [string]$Mode, [string[]]$Req71 = $null, [string[]]$Req72 = $null, [hashtable]$Min = $null, [string[]]$Req73 = $null, [string[]]$Req74 = $null, [string[]]$Req741 = $null)
  if ($null -eq $Req71) { $Req71 = @($REQ71_ALL) + $(if ($Mode -eq 'admin') { @($REQ71_ADMIN) } else { @() }) }
  if ($null -eq $Req72) { $Req72 = @($REQ72_ALL) + $(if ($Mode -eq 'admin') { @($REQ72_ADMIN) } else { @() }) }
  if ($null -eq $Req73) { $Req73 = $(if ($REQ73_ALL) { @($REQ73_ALL) + $(if ($Mode -eq 'admin') { @($REQ73_ADMIN) } else { @() }) } else { @() }) }
  if ($null -eq $Req74) { $Req74 = $(if ($REQ74_ALL) { @($REQ74_ALL) + $(if ($Mode -eq 'admin') { @($REQ74_ADMIN) } else { @() }) } else { @() }) }
  # rev7.4.1: R741 обязателен в настоящих прогонах (admin/nonadmin); самопроверка харнесса (selftest) задаёт свои списки
  if ($null -eq $Req741) { $Req741 = $(if ($Mode -eq 'admin') { @($REQ741_ALL) + @($REQ741_ADMIN) } elseif ($Mode -eq 'nonadmin') { @($REQ741_ALL) } else { @() }) }
  if ($null -eq $Min) { $Min = $MIN_TAG[$Mode]; if ($null -eq $Min) { $Min = @{} } }
  $t = @(Get-Content -Encoding UTF8 -LiteralPath $SummaryPath)
  $ids = @{}
  foreach ($l in $t) { if ($l -match '^(R71|R72|R73|R74) (PASS|FAIL) \| (\S+) ') { $ids["$($Matches[1]) $($Matches[3])"] = $Matches[2] } }
  $req = @($Req71 | ForEach-Object { "R71 $_" }) + @($Req72 | ForEach-Object { "R72 $_" }) + @($Req73 | ForEach-Object { "R73 $_" }) + @($Req74 | ForEach-Object { "R74 $_" })
  $missing = @($req | Where-Object { -not $ids.ContainsKey($_) })
  S ("REQ {0} | обязательные тесты R71/R72/R73/R74 ({1}): выполнено {2} из {3} | не выполнены (пропуск = FAIL): {4}" -f $(if ($missing.Count -eq 0) { 'PASS' } else { 'FAIL' }), $Mode, ($req.Count - $missing.Count), $req.Count, ($missing -join ', '))
  $ids741 = @{}
  foreach ($l in $t) { if ($l -match '^R741 (PASS|FAIL) \| (\S+) ') { $ids741[$Matches[2]] = $Matches[1] } }
  if ($Req741.Count -gt 0) {
    $miss741 = @($Req741 | Where-Object { -not $ids741.ContainsKey($_) })
    S ("REQ {0} | обязательные тесты R741 ({1}): выполнено {2} из {3} | не выполнены (пропуск = FAIL): {4}" -f $(if ($miss741.Count -eq 0) { 'PASS' } else { 'FAIL' }), $Mode, ($Req741.Count - $miss741.Count), $Req741.Count, ($miss741 -join ', '))
  }
  foreach ($tag in @($Min.Keys | Sort-Object)) {
    $n = @($t | Where-Object { $_ -match "^$tag (PASS|FAIL) " }).Count
    S ("REQ {0} | тестов {1}: {2} (не меньше {3})" -f $(if ($n -ge $Min[$tag]) { 'PASS' } else { 'FAIL' }), $tag, $n, $Min[$tag])
  }
}

function global:Finish-Run {
  # Итог: PASS/FAIL/SKIP по всем тегам; код 1 при любом FAIL (включая CRASH и REQ) или если основной прогон не дошёл до конца
  param([string]$SummaryPath, [bool]$MainOk)
  $t = @(Get-Content -Encoding UTF8 -LiteralPath $SummaryPath)
  $p = @($t | Where-Object { $_ -match '^(WT|CI|ISO|FT|R7|R71|R72|R73|R74|R741|PY314|REQ|H72) PASS' }).Count
  $f = @($t | Where-Object { $_ -match '^(WT|CI|ISO|FT|R7|R71|R72|R73|R74|R741|PY314|REQ|H72|CRASH) FAIL' }).Count
  $s = @($t | Where-Object { $_ -match '^(WT|CI|ISO|FT|R7|R71|R72|R73|R74|R741|PY314) SKIP' }).Count
  S "ИТОГ ТЕСТОВ: PASS $p, FAIL $f, SKIP $s"
  $ok = ($f -eq 0 -and $MainOk -and $p -gt 0)
  S "ИТОГ CI: $(if ($ok) { 'OK' } else { 'FAIL' }) (основной прогон: $(if ($MainOk) { 'все шаги OK' } else { 'НЕ ДОШЁЛ ДО КОНЦА' }))"
  return $(if ($ok) { 0 } else { 1 })
}
