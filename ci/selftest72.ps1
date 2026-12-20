# Самопроверка надёжности CI (редакция 7.2, НЕ часть инструкции). Запускается тестами R72 U* в ОТДЕЛЬНОМ
# процессе powershell.exe со своей папкой результатов, чтобы искусственные FAIL не попали в счёт настоящего CI.
# Код и логика берутся из настоящих файлов: цикл файлов тестов = фрагмент all.ps1 между маркерами TESTFILES72,
# S6 = фрагмент rev71_tests.ps1, WT = функция из win_tests.ps1, итог = harness72.ps1.
param([string]$Case, [string]$Out)
$ErrorActionPreference = 'Stop'
$global:R = $Out
Remove-Item -Recurse -Force $Out -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $Out | Out-Null
. "$PSScriptRoot\common.ps1"
. "$PSScriptRoot\harness72.ps1"
function Between([string]$text, [string]$from, [string]$to) {
  $i = $text.IndexOf($from); $j = if ($i -ge 0) { $text.IndexOf($to, $i + $from.Length) } else { -1 }
  if ($i -lt 0 -or $j -lt 0) { throw "фрагмент '$from' не найден" }
  return $text.Substring($i, $j - $i)
}
$allTxt = [IO.File]::ReadAllText("$PSScriptRoot\all.ps1")
$loop = (Between $allTxt '# >>> TESTFILES72' '# <<< TESTFILES72').Replace('$PSScriptRoot', $PSScriptRoot)   # путь подставлен текстом (внутри "...")
$wtTxt = [IO.File]::ReadAllText("$PSScriptRoot\win_tests.ps1")
Invoke-Expression (Between $wtTxt 'function global:WT(' 'function Py(')
function global:Need($cond, $msg) { if (-not $cond) { throw "СТОП: $msg" } }   # та же, что в инструкции
S "selftest72: случай $Case"

switch ($Case) {
  'crash71' {
    # настоящий rev71_tests.ps1 падает (блоки инструкции пусты): цикл all.ps1 обязан записать CRASH FAIL
    $global:MAIN_OK = $true; $global:blocks = @()
    $global:TESTFILES = @('rev71_tests.ps1')
    Invoke-Expression $loop
    Assert-Required -SummaryPath "$R\summary.txt" -Mode admin -Req72 @() -Req73 @() -Req74 @() -Min @{}
    exit (Finish-Run -SummaryPath "$R\summary.txt" -MainOk $true)
  }
  'skip71' {
    # основной прогон «не дошёл»: rev71_tests.ps1 печатает SKIP и выходит; это не может стать PASS
    $global:MAIN_OK = $false
    $global:TESTFILES = @('rev71_tests.ps1')
    Invoke-Expression $loop
    Assert-Required -SummaryPath "$R\summary.txt" -Mode admin -Req72 @() -Req73 @() -Req74 @() -Min @{}
    exit (Finish-Run -SummaryPath "$R\summary.txt" -MainOk $true)   # даже при «основной прогон OK» итог FAIL
  }
  'allpass' {
    # контроль: всё обязательное есть, FAIL нет -> код 0
    S 'R71 PASS | X1 контроль'; S 'R72 PASS | X2 контроль'
    Assert-Required -SummaryPath "$R\summary.txt" -Mode selftest -Req71 @('X1') -Req72 @('X2') -Req73 @() -Req74 @() -Min @{ R71 = 1 }
    exit (Finish-Run -SummaryPath "$R\summary.txt" -MainOk $true)
  }
  'onefail' {
    S 'R71 PASS | X1 контроль'; S 'R72 FAIL | X2 один провал'
    Assert-Required -SummaryPath "$R\summary.txt" -Mode selftest -Req71 @('X1') -Req72 @('X2') -Req73 @() -Req74 @() -Min @{}
    exit (Finish-Run -SummaryPath "$R\summary.txt" -MainOk $true)
  }
  's6' {
    # S6 из rev71_tests.ps1 на искусственных логах: пройти он может ТОЛЬКО на логе текущего прогона с ШАГ 7
    $s6 = Between ([IO.File]::ReadAllText("$PSScriptRoot\rev71_tests.ps1")) '$mainLog = $null; $mainLogErr' "WT 'S7 "
    $global:NODEEXE = 'C:\n\node.exe'; $global:NPMCLI = 'C:\n\node_modules\npm\bin\npm-cli.js'; $global:NPMPFX = 'C:\n\node_modules\npm\bin\npm-prefix.js'
    $global:LOG = $null
    $d = "$Out\logs"; New-Item -ItemType Directory -Force $d | Out-Null
    $u8 = New-Object System.Text.UTF8Encoding $false
    function GoodLog([string]$p) {
      $l = @('ШАГ 0: начало 2026-12-18T19:00:00; PowerShell 5.1')
      for ($k = 0; $k -lt 15; $k++) { $l += '> C:\py\python.exe -I -B verify_locks.py npm-self C:\n\node_modules\npm --expect=x'; $l += 'RESULT npm-self: OK'; $l += "> $NODEEXE $NPMCLI ci" }
      $l += 'ШАГ 7: OK'; [IO.File]::WriteAllText($p, ($l -join "`r`n") + "`r`n", $u8)
    }
    function BadLog([string]$p) { [IO.File]::WriteAllText($p, "ШАГ 0: начало 2026-12-18T19:30:00`r`nШАГ 1: OK`r`nСТОП: хеш package.json не совпал`r`n", $u8) }
    function Old([string]$p) { $t = (Get-Date).AddHours(-3); [IO.File]::SetCreationTime($p, $t); [IO.File]::SetLastWriteTime($p, $t) }
    function RunS6([string]$label) { S "  случай S6: $label"; Invoke-Expression $s6 }
    # 1. текущий прогон не создал лог, в папке логов нет
    $global:RUN_START = Get-Date; $global:MAIN_LOG = $null
    RunS6 'нет лога текущего прогона'
    # 2. несколько старых правильных логов, текущий прогон лога не создал
    foreach ($k in 1..3) { GoodLog "$d\install_log_old$k.txt"; Old "$d\install_log_old$k.txt" }
    RunS6 'несколько старых логов, текущего нет'
    # 3. MAIN_LOG указывает на старый (правильный) лог
    $global:MAIN_LOG = "$d\install_log_old1.txt"
    RunS6 'MAIN_LOG = старый правильный лог'
    # 4. старый правильный лог + новый прогон упал на шаге 2
    Start-Sleep -Milliseconds 1100; $global:RUN_START = Get-Date; Start-Sleep -Milliseconds 1100
    BadLog "$d\install_log_new_bad.txt"; $global:MAIN_LOG = "$d\install_log_new_bad.txt"
    RunS6 'старый правильный лог + новый упавший прогон'
    # 5. контроль: новый правильный лог текущего прогона
    GoodLog "$d\install_log_new_good.txt"; $global:MAIN_LOG = "$d\install_log_new_good.txt"
    RunS6 'новый правильный лог (контроль)'
    exit 0
  }
  default { throw "неизвестный случай $Case" }
}
