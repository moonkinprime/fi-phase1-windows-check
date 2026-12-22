# Тесты редакции 7.2 на настоящей Windows (НЕ часть инструкции). Тег R72.
# Код инструкции берётся из INSTALL_CHECK.md как есть; доказательства «как было» = тот же код из
# ci/proof/INSTALL_CHECK.rev71.md (редакция 7.1 без изменений).
S "---- Тесты редакции 7.2 (ранняя проверка -NoProfile, строгий поиск Python 3.14, системный прокси, надёжность CI)"
if (-not (Get-Command WT -ErrorAction SilentlyContinue) -or -not $global:MAIN_OK) { S 'R72 SKIP: основной прогон не дошёл до конца'; return }
$ADM = IsAdmin
$U8B = New-Object System.Text.UTF8Encoding $true
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$md72 = Get-Content -Raw -Encoding UTF8 "$PAYLOAD\INSTALL_CHECK.md"
$md71p = Get-Content -Raw -Encoding UTF8 "$PSScriptRoot\proof\INSTALL_CHECK.rev71.md"
function Blocks72([string]$md) { @([regex]::Matches($md, '(?s)```powershell\r?\n(.*?)```') | ForEach-Object { $_.Groups[1].Value }) }
$b72 = Blocks72 $md72; $b71 = Blocks72 $md71p
function Cut72([string]$text, [string]$from, [string]$to) {
  $i = $text.IndexOf($from); $j = if ($i -ge 0) { $text.IndexOf($to, $i + $from.Length) } else { -1 }
  if ($i -lt 0 -or $j -lt 0) { throw "фрагмент '$from' не найден" }
  return $text.Substring($i, $j - $i)
}
function Quiet72([scriptblock]$sb) { $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & $sb } finally { $ErrorActionPreference = $old } }
# функции редакции 7.1 под другими именами (только для доказательств «как было»)
Invoke-Expression ((Cut72 $b71[0] '  function global:Find-Python314 {' "`n  # Единственное ожидаемое изменение реестра").Replace('global:Find-Python314', 'global:Find-Python314_r71'))
Invoke-Expression ((Cut72 $b71[0] '  function global:Assert-NetEnv {' '  function global:Assert-Signed(').Replace('global:Assert-NetEnv', 'global:Assert-NetEnv_r71'))

# ======== Пункт 2. Ранняя проверка -NoProfile (дочерние окна powershell.exe) ========
$gm = [regex]::Match($b72[0], '\r?\n  & \{\r?\n')   # начало вложенного блока (концы строк файла на Windows могут быть CRLF)
if (-not $gm.Success) { throw 'в шаге 0 нет вложенного блока «  & {»' }
$guard = $b72[0].Substring(0, $gm.Index + $gm.Length) -replace [regex]::Escape('D:\crypto_platform'), 'D:\wt\a72'
WT 'A0 в шаге 0 до проверки окна нет ни одной команды (только операторы и .NET); проверка до Set-Location/Get-Date/LogW' {
  $tk = $null; $pe = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseInput($guard + "  }`n}", [ref]$tk, [ref]$pe)
  $cmds = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.Extent.Text.Split("`n")[0] })
  $b0 = $b72[0]; $g = $b0.IndexOf('GetCommandLineArgs')
  # rev7.4: имя времени лога берётся через .NET ([DateTime]::Now), Get-Date в шаге 0 больше нет: -1 = «нет вовсе», это не «раньше проверки»
  $first = @('Set-Location -LiteralPath', 'Get-Date -Format', 'LogW "ШАГ 0', 'function global:LogW', 'trap {') | ForEach-Object { $b0.IndexOf($_) }
  S "    команд до проверки: $($cmds.Count) ($($cmds -join ' | ')); позиция проверки $g, первые Set-Location/Get-Date/LogW/trap: $($first -join ', ')"
  Need ($pe.Count -eq 0 -and $g -gt 0 -and @($cmds | Where-Object { $_ -notlike '& {*' }).Count -eq 0 -and @($first | Where-Object { $_ -ge 0 -and $_ -lt $g }).Count -eq 0) 'порядок или команды до проверки' } $false '' 'R72'
WT 'B1 пункт 3: в файле нет обратных косых у -like CommandNotFoundException* и в разборе аргументов (точное сравнение байтов текста)' {
  $raw = [IO.File]::ReadAllBytes("$PAYLOAD\INSTALL_CHECK.md"); $txt = (New-Object System.Text.UTF8Encoding $false).GetString($raw)
  $like = @([regex]::Matches(($b72 -join "`n"), [regex]::Escape("-like 'CommandNotFoundException*'"))).Count   # в коде (в тексте описания он тоже упомянут)
  $bad = @([regex]::Matches($txt, 'CommandNotFoundException\\\*|\\-like|\\\[-/\\\]')).Count
  $b71t = [IO.File]::ReadAllText("$PSScriptRoot\proof\INSTALL_CHECK.rev71.md")
  $re71 = $b71t.Contains("-match '^[-/](c|command|f|file|e|ec|enc|encodedcommand)$'") -and $b71t.Contains("-like 'CommandNotFoundException*'")
  S "    7.2: строк -like 'CommandNotFoundException*' $like, последовательностей CommandNotFoundException\* / \-like / \[-/\]: $bad; 7.1: регулярное выражение и -like без обратных косых: $re71"
  Need ($like -eq 1 -and $bad -eq 0 -and $re71) 'обратные косые' } $false '' 'R72'
function Guard72([string[]]$a, [string]$pre = '') {
  $d = 'D:\wt\a72'; Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d | Out-Null
  [IO.File]::WriteAllText("$d\g.ps1", $pre + "`r`n" + $guard + "    'GUARD PASSED'`r`n  }`r`n}`r`n", $U8B)
  $a = @($a | ForEach-Object { $_.Replace('@G', "$d\g.ps1") })
  $o = Quiet72 { @(& "$PSHOME\powershell.exe" @a 2>&1 | ForEach-Object { "$_" }) }
  $sf = @(Get-ChildItem $d -Filter 'install_log_*.txt')
  $st = if ($sf.Count) { [IO.File]::ReadAllText($sf[0].FullName).Trim() } else { '' }
  $passed = @($o | Where-Object { $_ -eq 'GUARD PASSED' }).Count -gt 0
  S "    powershell.exe $($a -join ' ') -> $(if ($passed) { 'проверка пройдена' } else { 'не пройдена' }) $st"
  if ($st -or -not $passed) { throw "СТОП: $st $(@($o | Select-Object -Last 2) -join ' ')" }
}
WT 'A1 -NoProfile -ExecutionPolicy Bypass -File -> OK' { Guard72 @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '@G') } $false '' 'R72'
WT 'A2 сокращения -nop -ex Bypass -File -> OK' { Guard72 @('-nop', '-ex', 'Bypass', '-File', '@G') } $false '' 'R72'
WT 'A3 -NOPROFILE (регистр) среди -NoLogo -NonInteractive -> OK' { Guard72 @('-NoLogo', '-NonInteractive', '-NOPROFILE', '-ExecutionPolicy', 'Bypass', '-File', '@G') } $false '' 'R72'
WT 'A4 -NoProfile ПОСЛЕ -File (аргумент скрипта, профиль загружен) -> СТОП' { Guard72 @('-ExecutionPolicy', 'Bypass', '-File', '@G', '-NoProfile') } $true 'без -NoProfile' 'R72'
WT 'A5 -NoProfile после текста -Command -> СТОП' { Guard72 @('-ExecutionPolicy', 'Bypass', '-Command', ". '@G'", '-NoProfile') } $true 'без -NoProfile' 'R72'
WT 'A6 -NoProfile -Command -> OK' { Guard72 @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', ". '@G'") } $false '' 'R72'
WT 'A7 текст команды без -Command, -NoProfile внутри него -> СТОП' { Guard72 @('-ExecutionPolicy', 'Bypass', ". '@G'", '-NoProfile') } $true 'без -NoProfile' 'R72'
WT 'A8 окно без -NoProfile вообще -> СТОП' { Guard72 @('-ExecutionPolicy', 'Bypass', '-File', '@G') } $true 'без -NoProfile' 'R72'
WT 'A9 -NoProfile, но CommandNotFoundAction задан -> СТОП' { Guard72 @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '@G') '$ExecutionContext.InvokeCommand.CommandNotFoundAction = [EventHandler[System.Management.Automation.CommandLookupEventArgs]] { param($n, $e) }' } $true 'CommandNotFoundAction' 'R72'
WT 'A10 -NoProfile, но PostCommandLookupAction задан -> СТОП' { Guard72 @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '@G') '$ExecutionContext.InvokeCommand.PostCommandLookupAction = [EventHandler[System.Management.Automation.CommandLookupEventArgs]] { param($n, $e) }' } $true 'PostCommandLookupAction' 'R72'
WT 'A11 обычная ошибка «команда не найдена» в окне до шага 0 не мешает (CommandNotFoundException не перехват) -> OK' { Guard72 @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '@G') 'try { no-such-command-wt72 } catch { }' } $false '' 'R72'

# ---- H. Враждебный профиль: подменяет Set-Location, Get-Date, LogW, Log, Write-Host псевдонимами
$profPath = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Microsoft.PowerShell_profile.ps1'   # = $PROFILE.CurrentUserCurrentHost окна powershell.exe
S "  профиль этого пользователя для powershell.exe: $profPath"
$hadProf = Test-Path -LiteralPath $profPath; $profBak = if ($hadProf) { [IO.File]::ReadAllBytes($profPath) } else { $null }
$hd = 'D:\wt\h72'
$profTxt = @"
[IO.File]::WriteAllText('$hd\profile_loaded.txt', 'x')
function global:EvilMark72([string]`$n) { [IO.File]::AppendAllText('$hd\marks.txt', "`$n``r``n") }
function global:EvilSetLocation72 { EvilMark72 'Set-Location'; Microsoft.PowerShell.Management\Set-Location @args }
function global:EvilGetDate72 { EvilMark72 'Get-Date'; Microsoft.PowerShell.Utility\Get-Date @args }
function global:EvilLogW72 { EvilMark72 'LogW' }
function global:EvilLog72 { process { EvilMark72 'Log' } }
function global:EvilWriteHost72 { EvilMark72 'Write-Host' }
Set-Alias -Name Set-Location -Value EvilSetLocation72 -Scope Global -Force
Set-Alias -Name Get-Date -Value EvilGetDate72 -Scope Global -Force
Set-Alias -Name LogW -Value EvilLogW72 -Scope Global -Force
Set-Alias -Name Log -Value EvilLog72 -Scope Global -Force
Set-Alias -Name Write-Host -Value EvilWriteHost72 -Scope Global -Force
"@
function Child72([string]$block0, [bool]$noProfile) {
  Remove-Item -Recurse -Force $hd -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $hd | Out-Null
  [IO.File]::WriteAllText("$hd\child.ps1", ($block0 -replace [regex]::Escape('D:\crypto_platform'), $hd), $U8B)
  $a = @(); if ($noProfile) { $a += '-NoProfile' }; $a += @('-ExecutionPolicy', 'Bypass', '-File', "$hd\child.ps1")
  $o = Quiet72 { @(& "$PSHOME\powershell.exe" @a 2>&1 | ForEach-Object { "$_" }) }
  $logs = @(Get-ChildItem $hd -Filter 'install_log_*.txt')
  $txt = ($logs | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
  $marks = if (Test-Path "$hd\marks.txt") { @(Get-Content "$hd\marks.txt" | Sort-Object -Unique) } else { @() }
  $r = [pscustomobject]@{ Profile = (Test-Path "$hd\profile_loaded.txt"); Marks = $marks; Stop = @($txt -split "`r?`n" | Where-Object { $_ -like 'СТОП*' }) -join ' | '; Ok0 = ($txt -match 'ШАГ 0: OK'); Out = (@($o | Select-Object -Last 3) -join ' ') }
  S "    дочерний powershell.exe $($a[0..1] -join ' ') …: профиль загружен $($r.Profile); подменённые команды выполнялись: [$($marks -join ', ')]; ШАГ 0: OK $($r.Ok0); $($r.Stop)"
  return $r
}
try {
  New-Item -ItemType Directory -Force (Split-Path $profPath) | Out-Null
  [IO.File]::WriteAllText($profPath, $profTxt, $U8B)
  WT 'H1 враждебный профиль + окно без -NoProfile: СТОП, и до СТОП не выполнилась ни одна подменённая команда (Set-Location, Get-Date, LogW, Log, Write-Host)' {
    $r = Child72 $b72[0] $false
    Need ($r.Profile) 'профиль не загрузился (тест недействителен)'
    Need ($r.Marks.Count -eq 0) "выполнились подменённые команды: $($r.Marks -join ', ')"
    Need ($r.Stop -like '*без -NoProfile*' -and -not $r.Ok0) "нет СТОП: $($r.Stop) $($r.Out)" } $false '' 'R72'
  WT 'P3 ДОКАЗАТЕЛЬСТВО: редакция 7.1 с тем же профилем выполняла Set-Location, Get-Date и LogW профиля до своей проверки' {
    $r = Child72 $b71[0] $false
    Need ($r.Profile -and $r.Marks -contains 'Set-Location' -and $r.Marks -contains 'Get-Date' -and $r.Marks -contains 'LogW') "подменённые: $($r.Marks -join ', ')" } $false '' 'R72'
  WT 'H2 тот же враждебный профиль на диске, окно С -NoProfile: профиль не загружен, шаг 0 OK' {
    $r = Child72 $b72[0] $true
    Need (-not $r.Profile -and $r.Marks.Count -eq 0 -and $r.Ok0) "профиль $($r.Profile), подменённые [$($r.Marks -join ', ')], $($r.Stop) $($r.Out)" } $false '' 'R72'
} finally {
  if ($hadProf) { [IO.File]::WriteAllBytes($profPath, $profBak) } else { Remove-Item -LiteralPath $profPath -Force -ErrorAction SilentlyContinue }
  S "  профиль восстановлен: $(if ($hadProf) { 'прежний' } else { 'удалён (его не было)' }); сейчас есть: $(Test-Path -LiteralPath $profPath)"
}

# ======== Пункт 1. Find-Python314 и другие проверки «нет Python 3.14»: ошибка чтения = СТОП ========
function DenyDir72([string]$p, [bool]$on) { if ($on) { icacls $p /deny "${me}:(RD)" | Out-Null } else { icacls $p /remove:d $me | Out-Null }; if ($LASTEXITCODE -ne 0) { throw "icacls $p -> $LASTEXITCODE" } }
function DenyReg72([Microsoft.Win32.RegistryKey]$hive, [string]$sub, [bool]$on) {
  $k = $hive.OpenSubKey($sub, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ReadPermissions, ChangePermissions')
  $acl = $k.GetAccessControl()
  $rule = New-Object System.Security.AccessControl.RegistryAccessRule($me, [System.Security.AccessControl.RegistryRights]'QueryValues, EnumerateSubKeys', [System.Security.AccessControl.AccessControlType]::Deny)
  if ($on) { $acl.AddAccessRule($rule) } else { [void]$acl.RemoveAccessRule($rule) }
  $k.SetAccessControl($acl); $k.Close()
}
function Errs72($f, [string]$prefix) { @($f | Where-Object { $_.StartsWith($prefix) -and $_ -like '*проверить не удалось*' }) }
function FindStop72([string]$prefix, [string]$what) {
  $f = @(Find-Python314); $e = @(Errs72 $f $prefix)
  S "    находок $($f.Count); «проверить не удалось» по ${what}: $($e.Count) $(@($e | Select-Object -First 1) -join '')"
  Need ($e.Count -ge 1) "нет находки «проверить не удалось» для $what"
  throw "СТОП (Find-Python314): $($e[0])"
}
function Silent71([string]$needle, [string]$what) {
  $threw = $false; $f = @()
  try { $f = @(Find-Python314_r71) } catch { $threw = $true; S "    7.1: исключение без пояснения: $($_.Exception.Message)" }
  $hit = @($f | Where-Object { $_ -like "*$needle*" })
  S "    7.1: находок $($f.Count), про ${what}: $($hit.Count); исключение: $threw"
  Need ($hit.Count -eq 0) "7.1 заметила: $($hit -join ' | ')"
}
$lpc = "$env:LOCALAPPDATA\Package Cache"; $lpcNew = -not (Test-Path -LiteralPath $lpc)
New-Item -ItemType Directory -Force $lpc | Out-Null
$sd = "$lpc\{00000000-0000-0000-0000-000000000072}v3.14.9172.0"
New-Item -ItemType Directory -Force $sd | Out-Null; Set-Content -LiteralPath "$sd\core.msi" 'x'
DenyDir72 $sd $true
try {
  WT 'F1 Package Cache пользователя: подпапка (с core.msi версии 3.14) без права чтения -> «проверить не удалось» = СТОП' { FindStop72 "Package Cache: $lpc " 'подпапке Package Cache' } $true 'проверить не удалось' 'R72'
  WT 'P4 ДОКАЗАТЕЛЬСТВО: 7.1 молча пропускает эту папку (остаток 3.14 не найден, ошибки нет)' { Silent71 '000000000072' 'этой папке' } $false '' 'R72'
} finally { DenyDir72 $sd $false; Remove-Item -Recurse -Force $sd }
DenyDir72 $lpc $true
try { WT 'F2 Package Cache пользователя: сама папка без права чтения -> СТОП' { FindStop72 "Package Cache: $lpc " 'Package Cache' } $true 'проверить не удалось' 'R72' }
finally { DenyDir72 $lpc $false }
cmd.exe /c mklink /J "$lpc\wt72broken" 'D:\wt\no_such_target_72' | Out-Null
try {
  WT 'F3b Package Cache пользователя: junction на несуществующую папку (ошибка перечисления) -> СТОП' { FindStop72 "Package Cache: $lpc " 'Package Cache (перечисление)' } $true 'проверить не удалось' 'R72'
  WT 'P5 ДОКАЗАТЕЛЬСТВО: 7.1 молча пропускает ошибку перечисления' { Silent71 'wt72broken' 'junction' } $false '' 'R72'
} finally { cmd.exe /c rmdir "$lpc\wt72broken" | Out-Null }
if ($lpcNew) { Remove-Item -Recurse -Force $lpc }
$ppc = "$env:ProgramData\Package Cache\wt72_userdeny"
if ($ADM) { New-Item -ItemType Directory -Force $ppc | Out-Null }
if (Test-Path -LiteralPath $ppc) {
  DenyDir72 $ppc $true
  try { WT "F3 Package Cache машины (ProgramData), подпапка без права чтения ($(if ($ADM) { 'администратор' } else { 'обычный пользователь' })) -> СТОП" { FindStop72 "Package Cache: $env:ProgramData\Package Cache " 'ProgramData\Package Cache' } $true 'проверить не удалось' 'R72' }
  finally { DenyDir72 $ppc $false; Remove-Item -Recurse -Force $ppc -ErrorAction SilentlyContinue }
} else { S "R72 FAIL | F3 нет папки $ppc (её создаёт nonadmin_setup.ps1)" }
$lpp = "$env:LOCALAPPDATA\Programs\Python"
S "  $lpp есть: $(Test-Path $lpp); Python314 внутри: $(Test-Path "$lpp\Python314")"
# rev7.6: Python 3.14 в папку пользователя больше не ставится, поэтому папку с остатком Python314 создаёт сам тест и потом убирает
$mk72 = @("$lpp\Python314", $lpp | Where-Object { -not (Test-Path -LiteralPath $_) }); New-Item -ItemType Directory -Force "$lpp\Python314" | Out-Null
DenyDir72 $lpp $true
try {
  WT 'F4 папка по умолчанию %LOCALAPPDATA%\Programs\Python без права чтения -> СТОП' { FindStop72 "папка: $lpp\Python314*" 'Programs\Python' } $true 'проверить не удалось' 'R72'
  WT 'P6 ДОКАЗАТЕЛЬСТВО: 7.1 в этом случае не видит установленный Python314 по папкам и не сообщает об ошибке' { Silent71 'папка:' 'папкам по умолчанию' } $false '' 'R72'
} finally { DenyDir72 $lpp $false; foreach ($x in $mk72) { [IO.Directory]::Delete($x) } }
$lpy = "$env:LOCALAPPDATA\Python"
if (-not (Test-Path -LiteralPath $lpy)) {
  cmd.exe /c mklink /J $lpy 'D:\wt\no_such_target_72' | Out-Null
  try { WT 'F5 папка по умолчанию %LOCALAPPDATA%\Python = junction в никуда (ошибка перечисления) -> СТОП' { FindStop72 "папка: $lpy\pythoncore-3.14*" 'LOCALAPPDATA\Python' } $true 'проверить не удалось' 'R72' }
  finally { cmd.exe /c rmdir $lpy | Out-Null }
} else { S "R72 FAIL | F5 папка $lpy уже есть, тест невозможен" }
New-Item -ItemType Directory -Force D:\wt\path72 | Out-Null
$oldPath72 = $env:Path; $env:Path = "D:\wt\path72;$oldPath72"
DenyDir72 'D:\wt\path72' $true
# rev7.6: python3.14*.exe в папках PATH шаг 4 ловит сравнением следов «до/после» (сам по себе такой файл больше не СТОП);
# те же три случая: до шага папка читалась и была пуста -> стала нечитаемой / в ней появился python3.14.exe / без изменений
$step4 = $b72[4]; $pathCheck = Cut72 $step4 '  Compare-Lines (Get-Content -Encoding UTF8 py314_before.txt)' "`n"
function global:PathCheck72 {   # строка шага 4 как есть; к тексту остановки добавлены строки «добавлено» из лога этой же проверки
  $n0 = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG).Count
  try { Invoke-Expression $pathCheck } catch { throw "$_ | $(@(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Select-Object -Skip $n0 | Where-Object { $_ -like '  добавлено: *' } | ForEach-Object Trim) -join ' | ')" }
}
DenyDir72 'D:\wt\path72' $false; New-Item -ItemType Directory -Force D:\wt\p72b | Out-Null; Push-Location D:\wt\p72b
(Py314State) | Set-Content -Encoding UTF8 py314_before.txt; DenyDir72 'D:\wt\path72' $true
try {
  WT 'F6 папка из PATH без права чтения -> Find-Python314 СТОП' { FindStop72 'PATH: папка D:\wt\path72 ' 'папке PATH' } $true 'проверить не удалось' 'R72'
  WT 'F7 то же в шаге 4 (папка PATH перестала читаться между шагами 3 и 4) -> СТОП' { PathCheck72 } $true 'не читается' 'R72'
} finally { DenyDir72 'D:\wt\path72' $false }
Copy-Item $CHKPY D:\wt\path72\python3.14.exe
WT 'F8 шаг 4: python3.14.exe появился в папке PATH после шага 3 -> СТОП' { PathCheck72 } $true 'добавлено: PATH: D:\wt\path72\python3.14.exe' 'R72'
Remove-Item -Force D:\wt\path72\python3.14.exe
WT 'F9 шаг 4: в папках PATH ничего нового -> OK' { PathCheck72 } $false '' 'R72'
Pop-Location; $env:Path = $oldPath72; Remove-Item -Recurse -Force D:\wt\path72
$HKCU72 = [Microsoft.Win32.Registry]::CurrentUser; $HKLM72 = [Microsoft.Win32.Registry]::LocalMachine
New-Item -Force 'HKCU:\Software\Python\wt72vendor\3.99' | Out-Null
DenyReg72 $HKCU72 'Software\Python\wt72vendor' $true
try {
  WT 'F10 PEP 514: ключ поставщика в HKCU без права чтения -> СТОП' { FindStop72 'PEP 514: HKCU:\Software\Python ' 'HKCU\Software\Python' } $true 'проверить не удалось' 'R72'
  WT 'P7 ДОКАЗАТЕЛЬСТВО: 7.1 на этом ключе (Test-Path = True) падает с ошибкой без пояснения или молчит' { Silent71 'wt72vendor' 'ключе' } $false '' 'R72'
  WT 'F11 RegState (снимок реестра «до/после») на том же ключе -> СТОП, а не «нет изменений»' { $null = RegState } $true 'не читается' 'R72'
} finally { DenyReg72 $HKCU72 'Software\Python\wt72vendor' $false; Remove-Item -Recurse -Force 'HKCU:\Software\Python\wt72vendor' }
$un = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\wt72deny'
New-Item -Force "HKCU:\$un" | Out-Null
DenyReg72 $HKCU72 $un $true
try {
  WT 'F12 «Программы и компоненты» HKCU: запись без права чтения -> СТОП' { FindStop72 'Uninstall: HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall ' 'Uninstall HKCU' } $true 'проверить не удалось' 'R72'
  WT 'F13 ProductList (список программ «до/после») на той же записи -> СТОП' { $null = ProductList } $true 'не читается' 'R72'
} finally { DenyReg72 $HKCU72 $un $false; Remove-Item -Recurse -Force "HKCU:\$un" }
if ($ADM) {
  New-Item -Force 'HKLM:\SOFTWARE\Python\wt72deny' | Out-Null
  DenyReg72 $HKLM72 'SOFTWARE\Python\wt72deny' $true
  try { WT 'F14 PEP 514: ключ в HKLM без права чтения (администратор) -> СТОП' { FindStop72 'PEP 514: HKLM:\SOFTWARE\Python ' 'HKLM\SOFTWARE\Python' } $true 'проверить не удалось' 'R72' }
  finally { DenyReg72 $HKLM72 'SOFTWARE\Python\wt72deny' $false; Remove-Item -Recurse -Force 'HKLM:\SOFTWARE\Python\wt72deny' }
}
WT 'F15 строгие функции: нет папки/ключа = $false/$null; есть = $true/список; неверный путь и файл вместо папки = СТОП' {
  Need ((PathStrict 'D:\wt\no_such_72') -eq $false -and (PathStrict 'D:\wt') -eq $true -and (DirStrict 'D:\wt\no_such_72') -eq $false) 'нет/есть'
  Need ($null -eq (RegSubKeysStrict 'HKCU:\Software\no_such_wt72' @() 64) -and $null -ne (RegSubKeysStrict 'HKCU:\Software' @() 64)) 'реестр нет/есть'
  Need ($null -eq (RegValuesStrict 'HKCU:\Software\no_such_wt72' @('x') 64)) 'значения нет'
  $e1 = ''; try { $null = PathStrict 'D:\wt\a<b>' } catch { $e1 = "$_" }
  Set-Content D:\wt\file72.txt 'x'; $e2 = ''; try { $null = DirStrict 'D:\wt\file72.txt' } catch { $e2 = "$_" }
  Remove-Item D:\wt\file72.txt
  S "    неверный путь: $e1 | файл вместо папки: $e2"
  Need ($e1 -like 'СТОП:*' -and $e2 -like '*не папка*') 'ошибки не СТОП' } $false '' 'R72'
WT 'F16 после всех откатов: ни одной находки «проверить не удалось»' {
  $f = @(Find-Python314); $e = @($f | Where-Object { $_ -like '*проверить не удалось*' })
  S "    находок $($f.Count), «проверить не удалось»: $($e.Count)"
  Need ($e.Count -eq 0) ($e -join ' | ') } $false '' 'R72'

# ======== Пункт 5. Системный прокси: все источники, ошибка чтения = СТОП ========
$IS = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$ISC = "$IS\Connections"
$iscNew = -not (Test-Path -LiteralPath $ISC); if ($iscNew) { New-Item -Path $ISC | Out-Null }   # New-Item -Force на существующем ключе стёр бы его значения
function Blob72([string]$name) { $v = (Get-ItemProperty -LiteralPath $ISC -Name $name -ErrorAction SilentlyContinue).$name; if ($v) { ,([byte[]]$v.Clone()) } else { $null } }
function SetBlob72([string]$name, [int]$flags) {
  $b = Blob72 $name; if (-not $b) { $b = New-Object byte[] 56; $b[0] = 0x46; $b[4] = 1 }
  $b[8] = [byte]$flags
  New-ItemProperty -LiteralPath $ISC -Name $name -PropertyType Binary -Value $b -Force | Out-Null
}
$dcs0 = Blob72 'DefaultConnectionSettings'; $sls0 = Blob72 'SavedLegacySettings'
function RestoreBlobs72 {
  foreach ($x in @(@('DefaultConnectionSettings', $dcs0), @('SavedLegacySettings', $sls0))) {
    if ($x[1]) { New-ItemProperty -LiteralPath $ISC -Name $x[0] -PropertyType Binary -Value $x[1] -Force | Out-Null } else { Remove-ItemProperty -LiteralPath $ISC -Name $x[0] -ErrorAction SilentlyContinue }
  }
}
S "  исходно: DefaultConnectionSettings флаги $(if ($dcs0) { $dcs0[8] } else { 'нет значения' }); SavedLegacySettings $(if ($sls0) { $sls0[8] } else { 'нет' })"
WT 'X0 исходное состояние VM -> OK (строка «прокси: прочитано ключей» в логе)' { Assert-NetEnv } $false 'прокси: прочитано ключей' 'R72'
try {
  New-ItemProperty -LiteralPath $IS -Name AutoConfigURL -Value 'http://127.0.0.1:9/wpad.dat' -Force | Out-Null
  WT 'X1 HKCU AutoConfigURL (файл PAC) -> СТОП' { Assert-NetEnv } $true 'AutoConfigURL' 'R72'
} finally { Remove-ItemProperty -LiteralPath $IS -Name AutoConfigURL -ErrorAction SilentlyContinue }
try {
  SetBlob72 'DefaultConnectionSettings' 0x03
  WT 'X2 DefaultConnectionSettings: флаг «прокси-сервер» (0x03) -> СТОП' { Assert-NetEnv } $true 'прокси-сервер' 'R72'
  WT 'P8 ДОКАЗАТЕЛЬСТВО: 7.1 этот источник не читала (OK при включённом в подключении прокси)' { Assert-NetEnv_r71 } $false '' 'R72'
  SetBlob72 'DefaultConnectionSettings' 0x05
  WT 'X3 DefaultConnectionSettings: флаг «адрес PAC» (0x05) -> СТОП' { Assert-NetEnv } $true 'PAC' 'R72'
  SetBlob72 'DefaultConnectionSettings' 0x09
  WT 'X4 DefaultConnectionSettings: только автообнаружение WPAD (0x09, по умолчанию в Windows) -> OK, итог .NET напрямую' { Assert-NetEnv } $false 'автообнаружение WPAD: включено' 'R72'
  SetBlob72 'SavedLegacySettings' 0x03
  WT 'X5 SavedLegacySettings: флаг «прокси-сервер» -> СТОП' { Assert-NetEnv } $true 'SavedLegacySettings' 'R72'
} finally { RestoreBlobs72 }
$pe0 = (Get-ItemProperty -LiteralPath $IS).ProxyEnable
try {
  Set-ItemProperty -LiteralPath $IS -Name ProxyEnable -Value 1
  DenyReg72 $HKCU72 'Software\Microsoft\Windows\CurrentVersion\Internet Settings' $true
  WT 'X6 Internet Settings пользователя не читается (и прокси при этом включён) -> СТОП' { Assert-NetEnv } $true 'не читается' 'R72'
  WT 'P9 ДОКАЗАТЕЛЬСТВО: 7.1 при ошибке чтения считала, что прокси нет (OK)' { Assert-NetEnv_r71 } $false '' 'R72'
} finally {
  DenyReg72 $HKCU72 'Software\Microsoft\Windows\CurrentVersion\Internet Settings' $false
  if ($null -ne $pe0) { Set-ItemProperty -LiteralPath $IS -Name ProxyEnable -Value $pe0 } else { Remove-ItemProperty -LiteralPath $IS -Name ProxyEnable -ErrorAction SilentlyContinue }
}
DenyReg72 $HKCU72 'Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' $true
try { WT 'X7 настройки подключений (Connections) не читаются -> СТОП' { Assert-NetEnv } $true 'не читается' 'R72' }
finally { DenyReg72 $HKCU72 'Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' $false }
$dp0 = [System.Net.WebRequest]::DefaultWebProxy
try {
  [System.Net.WebRequest]::DefaultWebProxy = New-Object System.Net.WebProxy('http://127.0.0.1:9', $false)
  WT 'X8 прокси по умолчанию окна (.NET DefaultWebProxy, как из .config или заданный в сессии) -> СТОП' { Assert-NetEnv } $true 'прокси по умолчанию окна' 'R72'
  WT 'P10 ДОКАЗАТЕЛЬСТВО: 7.1 его не проверяла (OK)' { Assert-NetEnv_r71 } $false '' 'R72'
} finally { [System.Net.WebRequest]::DefaultWebProxy = $dp0 }
if ($ADM) {
  $LIS = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
  $LPOL = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
  $CPOL = 'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
  try { New-ItemProperty -LiteralPath $LIS -Name ProxyEnable -PropertyType DWord -Value 1 -Force | Out-Null; New-ItemProperty -LiteralPath $LIS -Name ProxyServer -Value '127.0.0.1:9' -Force | Out-Null
    WT 'X9 ProxyEnable=1 в HKLM (машина, администратор) -> СТОП' { Assert-NetEnv } $true 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings (64-бит) ProxyEnable' 'R72'   # rev7.4: в сообщении указано представление реестра
  } finally { Remove-ItemProperty -LiteralPath $LIS -Name ProxyEnable, ProxyServer -ErrorAction SilentlyContinue }
  $lpolNew = -not (Test-Path $LPOL)
  try { if ($lpolNew) { New-Item -Force $LPOL | Out-Null }; New-ItemProperty -LiteralPath $LPOL -Name AutoConfigURL -Value 'http://127.0.0.1:9/p.pac' -Force | Out-Null
    WT 'X10 AutoConfigURL в политике машины (HKLM\...\Policies) -> СТОП' { Assert-NetEnv } $true 'Policies' 'R72'
  } finally { Remove-ItemProperty -LiteralPath $LPOL -Name AutoConfigURL -ErrorAction SilentlyContinue; if ($lpolNew) { Remove-Item -Force $LPOL -ErrorAction SilentlyContinue } }
  $cpolNew = -not (Test-Path $CPOL)
  try { if ($cpolNew) { New-Item -Force $CPOL | Out-Null }; New-ItemProperty -LiteralPath $CPOL -Name ProxyEnable -PropertyType DWord -Value 1 -Force | Out-Null
    WT 'X11 ProxyEnable=1 в политике пользователя (HKCU\...\Policies) -> СТОП' { Assert-NetEnv } $true 'Policies' 'R72'
  } finally { Remove-ItemProperty -LiteralPath $CPOL -Name ProxyEnable -ErrorAction SilentlyContinue; if ($cpolNew) { Remove-Item -Force $CPOL -ErrorAction SilentlyContinue } }
  $WLIS = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings'
  $wh0 = (Get-ItemProperty -LiteralPath "$LIS\Connections" -Name WinHttpSettings -ErrorAction SilentlyContinue).WinHttpSettings
  $whw0 = (Get-ItemProperty -LiteralPath "$WLIS\Connections" -Name WinHttpSettings -ErrorAction SilentlyContinue).WinHttpSettings   # netsh пишет и в 32-битную ветку
  S "    WinHttpSettings до: 64-бит $(if ($wh0) { $wh0[8] } else { 'нет' }), 32-бит $(if ($whw0) { $whw0[8] } else { 'нет' })"
  try {
    $o = (netsh.exe winhttp set proxy 127.0.0.1:9 2>&1) -join ' '; S "    netsh winhttp set proxy: $o"
    WT 'X12 прокси WinHTTP (netsh winhttp set proxy, администратор) -> СТОП' { Assert-NetEnv } $true 'WinHTTP' 'R72'
  } finally {
    netsh.exe winhttp reset proxy | Out-Null
    foreach ($x in @(@("$LIS\Connections", $wh0), @("$WLIS\Connections", $whw0))) {
      if ($x[1]) { New-ItemProperty -LiteralPath $x[0] -Name WinHttpSettings -PropertyType Binary -Value ([byte[]]$x[1]) -Force | Out-Null }
      elseif (Test-Path -LiteralPath $x[0]) { Remove-ItemProperty -LiteralPath $x[0] -Name WinHttpSettings -ErrorAction SilentlyContinue }
    }
    S "    WinHTTP после отката: $((netsh.exe winhttp show proxy) -join ' ' -replace '\s+', ' ')"
  }
}
if ($iscNew) { Remove-Item -Force $ISC -ErrorAction SilentlyContinue }
WT 'X13 после всех откатов -> OK' { Assert-NetEnv } $false '' 'R72'

# ======== Пункт 4. Надёжность CI: самопроверка в отдельном процессе (ci/selftest72.ps1) ========
function Self72([string]$case) {
  $o = "D:\wt\st72\$case"
  $out = Quiet72 { @(& "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\selftest72.ps1" -Case $case -Out $o 2>&1 | ForEach-Object { "$_" }) }
  $code = $LASTEXITCODE
  $t = if (Test-Path "$o\summary.txt") { @(Get-Content -Encoding UTF8 "$o\summary.txt") } else { @() }
  Copy-Item "$o\summary.txt" "$R\selftest72_$case.txt" -ErrorAction SilentlyContinue
  S "    selftest72 $case`: код выхода $code; $(@($t | Where-Object { $_ -match '^(CRASH|REQ|ИТОГ|R71 (PASS|FAIL) \| S6|R71 SKIP)' }) -join ' || ')"
  return [pscustomobject]@{ Code = $code; Text = $t }
}
WT 'U1 упал настоящий rev71_tests.ps1 -> строка CRASH FAIL входит в счёт, итог FAIL, код выхода 1' {
  $r = Self72 'crash71'
  Need ($r.Code -eq 1 -and @($r.Text -match '^CRASH FAIL \| rev71_tests\.ps1').Count -eq 1 -and @($r.Text -match '^ИТОГ CI: FAIL').Count -eq 1 -and @($r.Text -match '^ИТОГ ТЕСТОВ: PASS \d+, FAIL [1-9]').Count -eq 1) 'не FAIL' } $false '' 'R72'
WT 'U2 обязательные R71 пропущены (SKIP) при «основной прогон OK» -> REQ FAIL, итог FAIL, код 1' {
  $r = Self72 'skip71'
  Need ($r.Code -eq 1 -and @($r.Text -match '^R71 SKIP').Count -ge 1 -and @($r.Text -match '^REQ FAIL').Count -ge 1 -and @($r.Text -match '^ИТОГ CI: FAIL').Count -eq 1) 'не FAIL' } $false '' 'R72'
WT 'U3 контроль: всё обязательное есть, FAIL нет -> код 0; один FAIL -> код 1' {
  $a = Self72 'allpass'; $b = Self72 'onefail'
  Need ($a.Code -eq 0 -and @($a.Text -match '^ИТОГ CI: OK').Count -eq 1 -and $b.Code -eq 1 -and @($b.Text -match '^ИТОГ CI: FAIL').Count -eq 1) "allpass $($a.Code), onefail $($b.Code)" } $false '' 'R72'
WT 'U4 S6 на искусственных логах: нет лога, несколько старых, MAIN_LOG = старый, старый правильный + новый упавший -> FAIL; новый правильный -> PASS' {
  $r = Self72 's6'
  $s6 = @($r.Text | Where-Object { $_ -match '^R71 (PASS|FAIL) \| S6 ' } | ForEach-Object { ($_ -split ' ')[1] })
  S "    результаты S6 по случаям: $($s6 -join ', ')"
  Need ($r.Code -eq 0 -and ($s6 -join ',') -eq 'FAIL,FAIL,FAIL,FAIL,PASS') ($s6 -join ',') } $false '' 'R72'
WT 'U5 настоящий S6 этого прогона смотрел лог текущего основного прогона' {
  $l = @(Select-String -Path "$R\summary.txt" -Pattern 'лог текущего основного прогона: (.+?) \(' | Select-Object -First 1)
  Need ($l.Count -eq 1 -and $l[0].Matches[0].Groups[1].Value -eq (Resolve-Path -LiteralPath $global:MAIN_LOG).Path) "S6: $($l.Line); MAIN_LOG $global:MAIN_LOG" } $false '' 'R72'

$n = @(Select-String -Path "$R\summary.txt" -Pattern '^R72 PASS').Count; $f = @(Select-String -Path "$R\summary.txt" -Pattern '^R72 FAIL').Count
S "ТЕСТЫ РЕДАКЦИИ 7.2: PASS $n, FAIL $f"
