# Тесты редакции 7.3 на настоящей Windows (НЕ часть инструкции). Тег R73.
# Код инструкции берётся из INSTALL_CHECK.md как есть; доказательства «как было» = тот же код из
# ci/proof/INSTALL_CHECK.rev72.md (редакция 7.2 без изменений, SHA-256 01f354f7…).
# Строки «R73 DATA | …» = данные для отчёта (точные значения реестра, ответы netsh/API), в счёт тестов не входят.
S "---- Тесты редакции 7.3 (реестр через Win32 API с кодами ошибок, ранний журнал СТОП, WinHTTP Advanced Proxy)"
if (-not (Get-Command WT -ErrorAction SilentlyContinue) -or -not $global:MAIN_OK) { S 'R73 SKIP: основной прогон не дошёл до конца'; return }
$ADM = IsAdmin
$U8B = New-Object System.Text.UTF8Encoding $true
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
function Blocks73([string]$md) { @([regex]::Matches($md, '(?s)```powershell\r?\n(.*?)```') | ForEach-Object { $_.Groups[1].Value }) }
$b73 = Blocks73 (Get-Content -Raw -Encoding UTF8 "$PAYLOAD\INSTALL_CHECK.md")
$b72p = Blocks73 (Get-Content -Raw -Encoding UTF8 "$PSScriptRoot\proof\INSTALL_CHECK.rev72.md")
function Quiet73([scriptblock]$sb) { $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & $sb } finally { $ErrorActionPreference = $old } }
function D73([string]$m) { S "R73 DATA | $m" }
function Msg73([scriptblock]$sb) { try { & $sb | Out-Null; return '' } catch { return "$_" } }
S "  PowerShell $($PSVersionTable.PSVersion); FiReg74 загружен основным прогоном: $([bool]('FiReg74' -as [type])) (порт 7.4: явный вид 64)"

# Вспомогательный тип ТОЛЬКО для тестов: записать значение реестра с произвольным типом и длиной (REG_DWORD из 3 байт)
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WtReg73 {
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegCreateKeyExW(IntPtr h, string sub, int reserved, string cls, int opt, int sam, IntPtr sa, out IntPtr res, out int disp);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegSetValueExW(IntPtr h, string name, int reserved, int type, byte[] data, int len);
  [DllImport("advapi32.dll")] static extern int RegCloseKey(IntPtr h);
  public static int SetRaw(string sub, string name, int type, byte[] data) {
    IntPtr k; int d; int c = RegCreateKeyExW(new IntPtr(unchecked((int)0x80000001)), sub, 0, null, 0, 0x20006 | 0x0100, IntPtr.Zero, out k, out d);
    if (c != 0) return c;
    try { return RegSetValueExW(k, name, 0, type, data, data.Length); } finally { RegCloseKey(k); }
  }
}
'@
$HKCU73 = [Microsoft.Win32.Registry]::CurrentUser; $HKLM73 = [Microsoft.Win32.Registry]::LocalMachine
function DenyReg73([Microsoft.Win32.RegistryKey]$hive, [string]$sub, [bool]$on, [string]$rights = 'QueryValues, EnumerateSubKeys') {
  $k = $hive.OpenSubKey($sub, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ReadPermissions, ChangePermissions')
  $acl = $k.GetAccessControl()
  $rule = New-Object System.Security.AccessControl.RegistryAccessRule($me, [System.Security.AccessControl.RegistryRights]$rights, [System.Security.AccessControl.AccessControlType]::Deny)
  if ($on) { $acl.AddAccessRule($rule) } else { [void]$acl.RemoveAccessRule($rule) }
  $k.SetAccessControl($acl); $k.Close()
}

# ======== Пункт 1. Реестр: «ключа нет» (2/3) отдельно от любой ошибки ========
$T73 = 'Software\wt73reg'
Remove-Item -Recurse -Force "HKCU:\$T73" -ErrorAction SilentlyContinue
New-Item -Force "HKCU:\$T73\a\b\c" | Out-Null
New-Item -Force "HKCU:\$T73\deny\inner" | Out-Null
New-Item -Force "HKCU:\$T73\open\kid" | Out-Null
WT 'R1 ключа нет (код 2) и нет промежуточного пути: RegSubKeysStrict, RegValuesStrict, RegTreeStrict = $null; FiReg73::Open = 0; без СТОП' {
  $r = @((RegSubKeysStrict "HKCU:\$T73\no_such" @() 64), (RegValuesStrict "HKCU:\$T73\no_such" @('x') 64), (RegTreeStrict "HKCU:\$T73\no_such" 64),
         (RegSubKeysStrict "HKCU:\$T73\no1\no2\no3" @() 64), (RegValuesStrict "HKLM:\SOFTWARE\wt73_no_such" @() 64), (RegTreeStrict "HKLM:\SOFTWARE\wt73_no_such\x" 64))
  $z = [FiReg74]::Open('HKCU', "$T73\no_such", 64)
  S "    результаты: $(@($r | ForEach-Object { if ($null -eq $_) { 'null' } else { 'НЕ null' } }) -join ', '); Open -> $z"
  Need (@($r | Where-Object { $null -ne $_ }).Count -eq 0 -and $z -eq [IntPtr]::Zero) 'не $null' } $false '' 'R73'
WT 'R2 значения нет (код 2) у существующего ключа -> $null в результате, без СТОП; переменной окружения нет -> $null' {
  $v = RegValuesStrict "HKCU:\$T73" @('no_value_73') 64; $e = EnvRegStrict 'WT73_NO_SUCH_VAR' 'User'; $m = EnvRegStrict 'WT73_NO_SUCH_VAR' 'Machine'
  Need ($null -ne $v -and $v.ContainsKey('no_value_73') -and $null -eq $v['no_value_73'] -and $null -eq $e -and $null -eq $m) 'не $null' } $false '' 'R73'
DenyReg73 $HKCU73 "$T73\deny" $true
try {
  WT 'R3 нет доступа к ключу (код 5): RegSubKeysStrict -> СТОП с кодом 5' { $null = RegSubKeysStrict "HKCU:\$T73\deny" @() 64 } $true 'код 5' 'R73'
  WT 'R4 нет доступа к ключу (код 5): RegValuesStrict -> СТОП с кодом 5' { $null = RegValuesStrict "HKCU:\$T73\deny" @('x') 64 } $true 'код 5' 'R73'
  WT 'R5 нет доступа к ключу (код 5): RegTreeStrict -> СТОП с кодом 5' { $null = RegTreeStrict "HKCU:\$T73\deny" 64 } $true 'код 5' 'R73'
  WT 'R6 подключ без доступа при перечислении (родитель читается): RegSubKeysStrict родителя -> СТОП с кодом 5' { $null = RegSubKeysStrict "HKCU:\$T73" @('x') 64 } $true 'код 5' 'R73'
  WT 'R7 вложенный подключ без доступа глубоко в ветке: RegTreeStrict корня -> СТОП с кодом 5' { $null = RegTreeStrict "HKCU:\$T73" 64 } $true 'код 5' 'R73'
} finally { DenyReg73 $HKCU73 "$T73\deny" $false }
$long = 'x' * 300
WT 'R8 ошибка, не «нет доступа» и не «нет ключа»: имя ключа длиннее 255 символов (код 87) -> СТОП с кодом 87 (RegSubKeysStrict)' { $null = RegSubKeysStrict "HKCU:\$T73\$long" @() 64 } $true 'код 87' 'R73'
WT 'R9 то же для RegValuesStrict и RegTreeStrict -> СТОП с кодом 87' {
  $a = Msg73 { RegValuesStrict "HKCU:\$T73\a\$long" @('x') 64 }; $b = Msg73 { RegTreeStrict "HKCU:\$long" 64 }
  S "    RegValuesStrict: $a | RegTreeStrict: $b"
  Need ($a -like '*код 87*' -and $b -like '*код 87*') 'нет кода 87'; throw "СТОП: $a" } $true 'код 87' 'R73'
# Ключ, удалённый во время чтения: дескриптор открыт, ключ удаляется, дальше любые операции = код 1018
New-Item -Force "HKCU:\$T73\stale\kid" | Out-Null
New-ItemProperty -LiteralPath "HKCU:\$T73\stale" -Name v -Value 'x' -Force | Out-Null
$hs = [FiReg74]::Open('HKCU', "$T73\stale", 64)
$ks = $HKCU73.OpenSubKey("$T73\stale", $false)
Remove-Item -Recurse -Force "HKCU:\$T73\stale"
S "  ключ $T73\stale удалён при открытых дескрипторах (Win32 $hs, .NET $($ks.Name))"
try {
  WT 'R10 ключ удалён во время чтения: перечисление подключей (RegEnumKeyEx) -> исключение с кодом 1018' { $null = [FiReg74]::SubKeyNames($hs, 'stale') } $true 'код 1018' 'R73'
  WT 'R11 ключ удалён во время чтения: перечисление значений (RegEnumValue) -> исключение с кодом 1018' { $null = [FiReg74]::ValueNames($hs, 'stale') } $true 'код 1018' 'R73'
  WT 'R12 ключ удалён во время чтения: чтение значения (RegQueryValueEx) -> исключение с кодом 1018, а не «значения нет»' { $null = [FiReg74]::Value($hs, 'v', 'stale') } $true 'код 1018' 'R73'
  WT 'R13 ключ удалён во время чтения: открытие подключа (RegOpenKeyEx) -> исключение с кодом 1018, а не «ключа нет»' { $null = [FiReg74]::OpenChild($hs, 'kid', 'stale', 64) } $true 'код 1018' 'R73'
  WT 'P1 ДОКАЗАТЕЛЬСТВО: .NET, которым читала 7.2, на том же удалённом ключе: OpenSubKey = $null («ключа нет»), GetValue = значение по умолчанию («значения нет»)' {
    $c = $ks.OpenSubKey('kid', $false); $g = $ks.GetValue('v', 'DEFAULT73')
    S "    .NET OpenSubKey('kid') -> $(if ($null -eq $c) { 'NULL' } else { 'ключ' }); GetValue('v') -> $g"
    Need ($null -eq $c -and $g -eq 'DEFAULT73') 'поведение .NET другое' } $false '' 'R73'
} finally { [FiReg74]::Close($hs, 'stale'); $ks.Close() }
# Ошибка при чтении значения через строгие функции: REG_DWORD неправильной длины
$c73 = [WtReg73]::SetRaw("$T73\a", 'bad_dword', 4, [byte[]](1, 2, 3)); S "  записан REG_DWORD длиной 3 байта: код $c73"
WT 'R14 ошибка чтения значения: REG_DWORD длиной 3 байта -> RegValuesStrict СТОП (а не число из мусора)' { $null = RegValuesStrict "HKCU:\$T73\a" @('bad_dword') 64 } $true 'REG_DWORD длиной 3' 'R73'
# rev7.4 (изменено намеренно, блокер 4 «снимки без потерь»): RegTreeStrict больше не разбирает значения, а пишет
# тип, длину и сами байты (VAL|вид|путь|имя|тип|длина|base64), поэтому на REG_DWORD длиной 3 она не останавливается,
# а записывает его точно. Разбор по имени (RegSubKeysStrict/RegValuesStrict) по-прежнему = СТОП.
WT 'R15 то же значение: RegTreeStrict (7.4) записывает его без потерь VAL|64|…|bad_dword|4|3|AQID, RegSubKeysStrict (разбор по имени) -> СТОП' {
  $t = @((RegTreeStrict "HKCU:\$T73\a" 64)); $l = @($t | Where-Object { $_ -clike 'VAL|64|*|bad_dword|*' })
  New-Item -Force "HKCU:\$T73\x_dw" | Out-Null; $null = [WtReg73]::SetRaw("$T73\x_dw", 'bad_dword', 4, [byte[]](1, 2, 3))
  $b = Msg73 { RegSubKeysStrict "HKCU:\$T73" @('bad_dword') 64 }; Remove-Item -Recurse -Force "HKCU:\$T73\x_dw"
  S "    RegTreeStrict: $($l -join ' ; ') | RegSubKeysStrict: $b"
  Need ($l.Count -eq 1 -and $l[0] -clike '*|bad_dword|4|3|AQID') "RegTreeStrict: $($l -join ' ; ')"
  Need ($b -like '*REG_DWORD длиной 3*') 'RegSubKeysStrict: нет СТОП'; throw "СТОП: $b" } $true 'REG_DWORD' 'R73'
Remove-ItemProperty -LiteralPath "HKCU:\$T73\a" -Name bad_dword
# Все типы значений читаются так же, как .NET в 7.2 (GetValue с DoNotExpandEnvironmentNames)
$k73 = $HKCU73.CreateSubKey("$T73\types")
$k73.SetValue('sz', 'текст 73', 'String'); $k73.SetValue('exp', '%SystemRoot%\x', 'ExpandString'); $k73.SetValue('multi', [string[]]@('a', 'б', ''), 'MultiString')
$k73.SetValue('dw', 0x7fffffff, 'DWord'); $k73.SetValue('qw', [long]0x1234567890, 'QWord'); $k73.SetValue('bin', [byte[]](0, 1, 254, 255), 'Binary'); $k73.SetValue('', 'по умолчанию', 'String'); $k73.SetValue('empty', '', 'String')
WT 'R16 все типы значений (REG_SZ, REG_EXPAND_SZ без раскрытия, REG_MULTI_SZ, DWORD, QWORD, BINARY, значение по умолчанию, пустая строка): FiReg73 = .NET 7.2' {
  $v = RegValuesStrict "HKCU:\$T73\types" @() 64
  $bad = @()
  foreach ($n in $k73.GetValueNames()) {
    $a = $v[$n]; $b = $k73.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
    $sa = if ($a -is [array]) { "[$($a.GetType().Name)] " + ($a -join '|') } else { "[$($a.GetType().Name)] $a" }
    $sb = if ($b -is [array]) { "[$($b.GetType().Name)] " + ($b -join '|') } else { "[$($b.GetType().Name)] $b" }
    S "    [$n] FiReg73 $sa | .NET $sb"
    if ($sa -ne $sb) { $bad += $n }
  }
  Need ($v.Count -eq $k73.GetValueNames().Count -and $bad.Count -eq 0) "расходятся: $($bad -join ', ')" } $false '' 'R73'
$k73.Close()
WT 'R17 RegTreeStrict (7.4: формат без потерь) после раскодирования даёт те же ключи и значения, что снимок 7.2 (Get-ChildItem -Recurse + GetValue)' {
  # порт 7.4: строки снимка теперь KEY|вид|путь и VAL|вид|путь|имя|тип|длина|base64; раскодируются [FiReg74]::Unesc/Decode
  $tree = RegTreeStrict "HKCU:\$T73" 64
  $a = New-Object System.Collections.Generic.List[string]
  foreach ($l in $tree) {
    $f = $l.Split('|')
    if ($f[0] -eq 'KEY') { $a.Add("KEY $([FiReg74]::Unesc($f[2]))"); continue }
    $raw = New-Object FiRegRaw ([int]$f[4]), ([Convert]::FromBase64String($f[6]))
    Need ($raw.Data.Length -eq [int]$f[5]) "длина в строке $l"
    $v = [FiReg74]::Decode($raw, [FiReg74]::Unesc($f[3]), 'R17')
    $a.Add("VAL $([FiReg74]::Unesc($f[2])) [$([FiReg74]::Unesc($f[3]))] = $(if ($v -is [array]) { $v -join ' ' } else { $v })")
  }
  $a = @($a | Sort-Object)
  $b = New-Object System.Collections.Generic.List[string]
  foreach ($kk in @(Get-Item -LiteralPath "HKCU:\$T73") + @(Get-ChildItem -LiteralPath "HKCU:\$T73" -Recurse)) {
    $b.Add("KEY $($kk.Name)")
    foreach ($n in $kk.GetValueNames()) { $b.Add("VAL $($kk.Name) [$n] = $($kk.GetValue($n, $null, 'DoNotExpandEnvironmentNames'))") }
  }
  $b = @($b | Sort-Object)
  $d = @(Compare-Object $a $b -CaseSensitive)
  S "    строк: FiReg74 $($a.Count), 7.2 $($b.Count), различий $($d.Count) $(@($d | Select-Object -First 3 | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join ' || ')"
  Need ($a.Count -gt 5 -and $d.Count -eq 0) 'снимки различаются' } $false '' 'R73'
# Функции инструкции, которые читают реестр
$py73 = 'Software\Python\wt73vendor\3.99'
New-Item -Force "HKCU:\$py73\deep" | Out-Null
DenyReg73 $HKCU73 $py73 $true
try {
  WT 'R18 RegState: вложенный подключ ветки Python (Software\Python\<поставщик>\<тег>) без доступа -> СТОП с кодом 5 (в 7.2 обход шёл Get-ChildItem -Recurse)' { $null = RegState } $true 'код 5' 'R73'
  WT 'R19 Find-Python314: тот же ключ тега (перечисление тегов поставщика) -> находка «проверить не удалось» (= СТОП)' {
    $f = @(Find-Python314); $e = @($f | Where-Object { $_ -like '*проверить не удалось*' })
    S "    находок «проверить не удалось»: $($e.Count) $(@($e | Select-Object -First 1) -join '')"
    Need ($e.Count -ge 1) 'нет находки'; throw "СТОП: $($e[0])" } $true 'проверить не удалось' 'R73'
} finally { DenyReg73 $HKCU73 $py73 $false; Remove-Item -Recurse -Force 'HKCU:\Software\Python\wt73vendor' }
$env0 = $HKCU73.OpenSubKey('Environment', $false)
S "  HKCU\Environment: значений $($env0.GetValueNames().Count)"; $env0.Close()
DenyReg73 $HKCU73 'Environment' $true
try {
  $netInfo = Msg73 { [Environment]::GetEnvironmentVariable('Path', 'User') }
  D73 ".NET [Environment]::GetEnvironmentVariable('Path','User') при закрытом HKCU\Environment: $(if ($netInfo) { "исключение: $netInfo" } else { 'вернул значение или $null без ошибки' })"
  WT 'R20 HKCU\Environment без доступа: EnvRegStrict -> СТОП с кодом 5' { $null = EnvRegStrict 'Path' 'User' } $true 'код 5' 'R73'
  WT 'R21 HKCU\Environment без доступа: RegState (переменные PATH пользователя) -> СТОП с кодом 5' { $null = RegState } $true 'код 5' 'R73'
} finally { DenyReg73 $HKCU73 'Environment' $false }
$ip = 'Software\Microsoft\Installer\Products\wt73deny'
New-Item -Force "HKCU:\$ip" | Out-Null
DenyReg73 $HKCU73 $ip $true
try { WT 'R22 ProductList: запись MSI в HKCU\...\Installer\Products без доступа -> СТОП с кодом 5' { $null = ProductList } $true 'код 5' 'R73' }
finally { DenyReg73 $HKCU73 $ip $false; Remove-Item -Recurse -Force "HKCU:\$ip" }
$ISK = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
DenyReg73 $HKCU73 "$ISK\Connections" $true
try { WT 'R23 Assert-NetEnv: HKCU Internet Settings\Connections без доступа -> СТОП с кодом 5' { Assert-NetEnv } $true 'код 5' 'R73' }
finally { DenyReg73 $HKCU73 "$ISK\Connections" $false }
if ($ADM) {
  DenyReg73 $HKLM73 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' $true
  try { WT 'R24 Assert-NetEnv: HKLM Internet Settings без доступа (администратор) -> СТОП с кодом 5' { Assert-NetEnv } $true 'код 5' 'R73' }
  finally { DenyReg73 $HKLM73 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' $false }
  $hu = 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\wt73deny'
  New-Item -Force "HKLM:\$hu" | Out-Null
  DenyReg73 $HKLM73 $hu $true
  try { WT 'R25 ProductList: запись Uninstall в HKLM\WOW6432Node без доступа (администратор) -> СТОП с кодом 5' { $null = ProductList } $true 'код 5' 'R73' }
  finally { DenyReg73 $HKLM73 $hu $false; Remove-Item -Recurse -Force "HKLM:\$hu" }
}
Remove-Item -Recurse -Force "HKCU:\$T73"
WT 'R26 после откатов: RegState, ProductList, Assert-NetEnv, Find-Python314 без ошибок' {
  $null = RegState; $null = ProductList; Assert-NetEnv
  $e = @(@(Find-Python314) | Where-Object { $_ -like '*проверить не удалось*' }); Need ($e.Count -eq 0) ($e -join ' | ') } $false '' 'R73'

# ======== Пункт 2. Ранняя остановка шага 0: журнал в корень D:\crypto_platform, ошибка записи на экране ========
# Проверка окна шага 0 (до вложенного блока) запускается в дочернем powershell.exe БЕЗ -NoProfile (= ранняя остановка)
# с НАСТОЯЩИМ путём D:\crypto_platform. Папка основного прогона на время тестов переносится и потом возвращается.
function Guard73([string[]]$blocks) {
  $gm = [regex]::Match($blocks[0], '\r?\n  & \{\r?\n'); if (-not $gm.Success) { throw 'нет вложенного блока' }
  return $blocks[0].Substring(0, $gm.Index + $gm.Length) + "    'GUARD PASSED'`r`n  }`r`n}`r`n"
}
$g73 = Guard73 $b73; $g72 = Guard73 $b72p
$GD = 'D:\wt\g73'; Remove-Item -Recurse -Force $GD -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $GD | Out-Null
[IO.File]::WriteAllText("$GD\g73.ps1", $g73, $U8B); [IO.File]::WriteAllText("$GD\g72.ps1", $g72, $U8B)
$CP = 'D:\crypto_platform'; $CPM = 'D:\crypto_platform_main73'
function Move73([string]$a, [string]$b) {
  for ($i = 0; $i -lt 10; $i++) { try { [IO.Directory]::Move($a, $b); return } catch { if ($i -eq 9) { throw }; Start-Sleep -Milliseconds 500 } }
}
function Clear73 {
  $it = Quiet73 { Get-Item -LiteralPath $CP -Force -ErrorAction SilentlyContinue }
  if ($it -and ($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) { cmd.exe /c rmdir "$CP" | Out-Null; return }   # junction: удалить саму ссылку
  if (Test-Path -LiteralPath $CP -PathType Leaf) { Remove-Item -Force -LiteralPath $CP }
  elseif (Test-Path -LiteralPath $CP) { icacls $CP /remove:d $me | Out-Null; Remove-Item -Recurse -Force -LiteralPath $CP }
}
function Early73([string]$script) {
  # Дочернее окно без -NoProfile: проверка окна обязана остановиться. Возвращает экран (stdout+stderr) и файлы журнала
  # кодовая страница консоли = UTF-8, чтобы кириллица экрана дочернего окна дошла без «?» (сверка ниже всё равно по ASCII: путь и текст ошибки .NET)
  $oe = [Console]::OutputEncoding; try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
  try { $o = Quiet73 { @(& "$PSHOME\powershell.exe" -ExecutionPolicy Bypass -File $script 2>&1 | ForEach-Object { "$_" }) } }
  finally { try { [Console]::OutputEncoding = $oe } catch { } }
  $files = @(); $dirs = @()
  if (Test-Path -LiteralPath $CP -PathType Container) {
    $files = @(Quiet73 { Get-ChildItem -LiteralPath $CP -File -ErrorAction SilentlyContinue } | Where-Object { $_.Name -like 'install_log_*.txt' })
    $dirs = @(Quiet73 { Get-ChildItem -LiteralPath $CP -Directory -ErrorAction SilentlyContinue })
  }
  $screen = ($o -join "`n")
  $txt = if ($files.Count) { [IO.File]::ReadAllText($files[0].FullName).Trim() } else { '' }
  S "    экран: $(@($o | Where-Object { $_ -like '*crypto_platform*' -or $_ -like '*NoProfile*' } | Select-Object -First 2) -join ' / ') | файлов журнала в корне: $($files.Count), подкаталогов: $($dirs.Count)"
  return [pscustomobject]@{ Screen = $screen; Files = $files.Count; Dirs = $dirs.Count; Text = $txt; Passed = ($o -contains 'GUARD PASSED') }
}
Set-Location D:\; [Environment]::CurrentDirectory = 'D:\'
$moved = $false
if (Test-Path -LiteralPath $CPM) { S "R73 FAIL | L0 папка $CPM уже есть, тесты журнала невозможны" }
else {
  Move73 $CP $CPM; $moved = $true
  S "  папка основного прогона перенесена: $CP -> $CPM"
  try {
    WT 'L1 D:\crypto_platform нет совсем: .NET создаёт папку, причина в install_log_*_STOP.txt в корне, на экране «записано в»' {
      Clear73; $r = Early73 "$GD\g73.ps1"
      Need (-not $r.Passed -and $r.Files -eq 1 -and $r.Dirs -eq 0 -and $r.Text -like '*СТОП:*без -NoProfile*' -and $r.Screen -match 'D:\\crypto_platform\\install_log_\S+\.txt\]') "файлов $($r.Files), экран: $($r.Screen)" } $false '' 'R73'
    WT 'L2 D:\crypto_platform полностью пустой: файл появляется в корне, подкаталогов нет' {
      Clear73; New-Item -ItemType Directory -Force $CP | Out-Null; $r = Early73 "$GD\g73.ps1"
      Need (-not $r.Passed -and $r.Files -eq 1 -and $r.Dirs -eq 0 -and $r.Screen -match 'D:\\crypto_platform\\install_log_\S+\.txt\]') "файлов $($r.Files), подкаталогов $($r.Dirs)" } $false '' 'R73'
    WT 'L3 D:\crypto_platform без права записи: остановка, на экране «ЖУРНАЛ НЕ ЗАПИСАН» с путём и причиной ошибки' {
      Clear73; New-Item -ItemType Directory -Force $CP | Out-Null
      icacls $CP /deny "${me}:(WD,AD)" | Out-Null; if ($LASTEXITCODE -ne 0) { throw "icacls -> $LASTEXITCODE" }
      $r = Early73 "$GD\g73.ps1"
      Need (-not $r.Passed -and $r.Files -eq 0 -and $r.Screen -match 'NoProfile.*D:\\crypto_platform\\install_log_\S+\.txt: [^\]]*denied') "экран: $($r.Screen)" } $false '' 'R73'
    WT 'L4 D:\crypto_platform = ссылка (junction) на несуществующую папку: создать нельзя, остановка, на экране «ЖУРНАЛ НЕ ЗАПИСАН» с причиной' {
      Clear73; cmd.exe /c mklink /J "$CP" 'D:\wt\no_such_target_73' | Out-Null; if (-not (Quiet73 { Get-Item -LiteralPath $CP -Force -ErrorAction SilentlyContinue })) { throw 'junction не создан' }
      $r = Early73 "$GD\g73.ps1"
      Need (-not $r.Passed -and $r.Screen -match 'NoProfile.*D:\\crypto_platform\\install_log_\S+\.txt: \S[^\]]+\]') "экран: $($r.Screen)" } $false '' 'R73'
    if ($ADM) {   # на корне диска D: обычный пользователь может создавать папки, но не файлы
      WT 'L4b вместо папки D:\crypto_platform файл (администратор): остановка, на экране «ЖУРНАЛ НЕ ЗАПИСАН» с причиной' {
      Clear73; [IO.File]::WriteAllText($CP, 'x'); $r = Early73 "$GD\g73.ps1"
      Need (-not $r.Passed -and $r.Screen -match 'NoProfile.*D:\\crypto_platform\\install_log_\S+\.txt: \S[^\]]+\]') "экран: $($r.Screen)" } $false '' 'R73'
    }
    # профиль, который глушит вывод PowerShell (Out-Default, Write-Host): причина всё равно на экране, потому что идёт через [Console]
    $profPath = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Microsoft.PowerShell_profile.ps1'
    $hadProf = Test-Path -LiteralPath $profPath; $profBak = if ($hadProf) { [IO.File]::ReadAllBytes($profPath) } else { $null }
    try {
      New-Item -ItemType Directory -Force (Split-Path $profPath) | Out-Null
      [IO.File]::WriteAllText($profPath, "function global:Out-Default { }`r`nfunction global:Write-Host { }`r`nSet-Alias -Name Write-Error -Value Out-Null -Scope Global -Force`r`n", $U8B)
      WT 'L5 журнал не записан + профиль глушит Out-Default/Write-Host: причина ошибки записи всё равно на экране' {
        Clear73; cmd.exe /c mklink /J "$CP" 'D:\wt\no_such_target_73' | Out-Null; $r = Early73 "$GD\g73.ps1"
        Need (-not $r.Passed -and $r.Screen -match 'D:\\crypto_platform\\install_log_\S+\.txt: \S[^\]]+\]') "экран: $($r.Screen)" } $false '' 'R73'
    } finally { if ($hadProf) { [IO.File]::WriteAllBytes($profPath, $profBak) } else { Remove-Item -LiteralPath $profPath -Force -ErrorAction SilentlyContinue } }
    WT 'P2 ДОКАЗАТЕЛЬСТВО: 7.2 при отсутствующей D:\crypto_platform: журнала нет, а об ошибке записи на экране ни слова' {
      Clear73; $r = Early73 "$GD\g72.ps1"
      Need (-not $r.Passed -and -not (Test-Path -LiteralPath $CP) -and $r.Screen -notlike '*crypto_platform*') "экран: $($r.Screen)" } $false '' 'R73'
    WT 'P3 ДОКАЗАТЕЛЬСТВО: 7.2 в папке без права записи: журнала нет, причина ошибки записи не показана' {
      Clear73; New-Item -ItemType Directory -Force $CP | Out-Null; icacls $CP /deny "${me}:(WD,AD)" | Out-Null
      $r = Early73 "$GD\g72.ps1"
      Need (-not $r.Passed -and $r.Files -eq 0 -and $r.Screen -notlike '*crypto_platform*') "экран: $($r.Screen)" } $false '' 'R73'
  } finally {
    Clear73
    Move73 $CPM $CP
    S "  папка основного прогона возвращена: $(Test-Path -LiteralPath "$CP\.venv") (.venv на месте)"
  }
}
WT 'L6 после тестов журнала папка основного прогона на месте (лог основного прогона читается)' { Need ((Test-Path -LiteralPath $global:MAIN_LOG) -and (Test-Path -LiteralPath "$CP\node_modules")) 'нет' } $false '' 'R73'

# ======== Пункт 3. WinHTTP Advanced Proxy (netsh winhttp set advproxy), пользователь и машина ========
$NS = [IO.Path]::Combine([Environment]::GetFolderPath('System'), 'netsh.exe')
$watch = @("HKCU:\$ISK", "HKCU:\$ISK\Connections", 'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings')
$watchM = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\Connections',
  'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM:\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet\ManualProxies')
function Snap73([string]$p) {
  # точный снимок значений ключа (тип + байты), для отката и для данных отчёта
  # rev7.4.4 (AUDIT-005): Windows сама переписывает ключи Internet Settings\Connections; если ключ или значение исчезли
  # между GetValueNames и чтением (IOException с кодом 2 «не найдено» или 1018 «ключ удалён»), снимок повторяется целиком,
  # не больше 5 попыток; другие ошибки (нет доступа и т.п.) и 5-я неудача = исключение, как раньше
  # rev7.6: то же для кода 259 «данных больше нет»: GetValueNames сосчитал значения, а одно исчезло до конца перечисления
  # (№63, W3: «No more data is available»)
  # (найдено: windows-check №49, попытка 2, W3: «GetValueKind … The specified registry key does not exist»)
  $hive = if ($p.StartsWith('HKCU:')) { $HKCU73 } else { $HKLM73 }
  for ($try = 1; ; $try++) {
    $k = $hive.OpenSubKey($p.Substring(6), $false)
    if ($null -eq $k) { return $null }
    try {
      $o = [ordered]@{}
      foreach ($n in $k.GetValueNames()) { $o[$n] = @($k.GetValueKind($n), $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames')) }
      return $o
    } catch {
      $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
      # .NET RegistryKey кладёт в HResult сам код Win32 (2, 1018); принимается и форма HRESULT (0x80070002, 0x800703FA)
      $gone = ($e -is [System.IO.IOException]) -and (@(2, 1018, 259, -2147024894, -2147023878, -2147024637) -contains $e.HResult)
      if (-not $gone -or $try -ge 5) { throw }
      S "    Snap73: $p изменился во время снимка (попытка $try, HRESULT 0x$('{0:X8}' -f $e.HResult)): снимок повторяется"
    } finally { $k.Close() }
    Start-Sleep -Milliseconds 50
  }
}
function Show73($kind, $v) {
  if ($v -is [byte[]]) { return "$kind " + (($v | ForEach-Object { $_.ToString('x2') }) -join '') }
  if ($v -is [array]) { return "$kind " + ($v -join '|') }
  return "$kind $v"
}
function Flat73($snap) { if ($null -eq $snap) { return '<нет ключа>' }; (@($snap.Keys | Sort-Object | ForEach-Object { "[$_] " + (Show73 $snap[$_][0] $snap[$_][1]) }) -join "`n") }
function Restore73([string]$p, $snap) {
  # пишет только если ключ отличается от снимка (ключи, куда обычный пользователь писать не может, не трогаются, если их не меняли)
  if ((Flat73 (Snap73 $p)) -eq (Flat73 $snap)) { return }
  $hive = if ($p.StartsWith('HKCU:')) { $HKCU73 } else { $HKLM73 }; $sub = $p.Substring(6)
  if ($null -eq $snap) { if ($null -ne $hive.OpenSubKey($sub)) { $hive.DeleteSubKeyTree($sub) }; return }
  $k = $hive.CreateSubKey($sub)
  try {
    foreach ($n in @($k.GetValueNames())) { if (-not $snap.Contains($n)) { $k.DeleteValue($n) } }
    foreach ($n in $snap.Keys) { $k.SetValue($n, $snap[$n][1], $snap[$n][0]) }
  } finally { $k.Close() }
}
function Delta73([string]$case, $before, $after, [string[]]$paths) {
  for ($i = 0; $i -lt $paths.Count; $i++) {
    $a = $before[$i]; $b = $after[$i]; $p = $paths[$i]
    if ($null -eq $a -and $null -eq $b) { continue }
    if ($null -eq $a) { D73 "$case | $p | ключ создан" }
    if ($null -eq $b) { D73 "$case | $p | ключ удалён"; continue }
    foreach ($n in $b.Keys) {
      $nv = Show73 $b[$n][0] $b[$n][1]; $ov = if ($null -ne $a -and $a.Contains($n)) { Show73 $a[$n][0] $a[$n][1] } else { $null }
      if ($nv -ne $ov) { D73 "$case | $p [$(if ($n) { $n } else { '(по умолчанию)' })] = $nv$(if ($null -ne $ov) { "   (было $ov)" })" }
    }
    if ($null -ne $a) { foreach ($n in $a.Keys) { if (-not $b.Contains($n)) { D73 "$case | $p [$n] удалено (было $(Show73 $a[$n][0] $a[$n][1]))" } } }
  }
}
function SetAdv73([string]$scope, [string]$json) {
  $js = $json.Replace('"', '\"')      # Windows PowerShell 5.1 снимает кавычки у аргументов внешних программ
  $o = Quiet73 { (& $NS winhttp set advproxy setting-scope=$scope settings=$js 2>&1) -join ' ' }
  if ($LASTEXITCODE -ne 0) { throw "netsh winhttp set advproxy $scope -> код $LASTEXITCODE : $o" }
}
function ShowAdv73 { Quiet73 { ((& $NS winhttp show advproxy 2>&1) -join ' ') -replace '\s+', ' ' } }
$CASES = [ordered]@{
  manual     = '{"Proxy":"127.0.0.1:9","ProxyBypass":"","AutoconfigUrl":"","AutoDetect":false}'
  pac        = '{"Proxy":"","ProxyBypass":"","AutoconfigUrl":"http://127.0.0.1:9/p.pac","AutoDetect":false}'
  autodetect = '{"Proxy":"","ProxyBypass":"","AutoconfigUrl":"","AutoDetect":true}'
  direct     = '{"Proxy":"","ProxyBypass":"","AutoconfigUrl":"","AutoDetect":false}'
}
$allW = @($watch) + $(if ($ADM) { $watchM } else { @() })
$snap0 = @($allW | ForEach-Object { ,(Snap73 $_) })
D73 "advproxy исходно: $(ShowAdv73)"
for ($i = 0; $i -lt $allW.Count; $i++) {
  if ($null -eq $snap0[$i]) { D73 "исходно | $($allW[$i]) | ключа нет" } else { foreach ($n in $snap0[$i].Keys) { D73 "исходно | $($allW[$i]) [$n] = $(Show73 $snap0[$i][$n][0] $snap0[$i][$n][1])" } }
}
function AdvCase73([string]$scope, [string]$case) {
  $before = @($allW | ForEach-Object { ,(Snap73 $_) })
  SetAdv73 $scope $CASES[$case]
  $after = @($allW | ForEach-Object { ,(Snap73 $_) })
  Delta73 "$scope/$case" $before $after $allW
  D73 "$scope/$case | netsh winhttp show advproxy: $(ShowAdv73)"
  $wu = [FiReg74]::WinHttpUser(); $wd = [FiReg74]::WinHttpDefault()
  D73 "$scope/$case | WinHTTP API: пользователь $($wu[0]) автообнаружение $($wu[1]), PAC '$($wu[2])', прокси '$($wu[3])'; по умолчанию тип доступа $($wd[0]) '$($wd[1])'"
}
function NetStop73([string[]]$must) {
  # Assert-NetEnv должна остановиться, и КАЖДЫЙ из независимых источников должен сам увидеть настройку
  $m = Msg73 { Assert-NetEnv }
  # rev7.6: поиск текста как есть. Раньше -notlike понимал [DefaultConnectionSettings] как набор букв и этот источник не находил
  $miss = @($must | Where-Object { $m.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -lt 0 })
  S "    источников увидело: $($must.Count - $miss.Count) из $($must.Count)$(if ($miss.Count) { '; не увидели: ' + ($miss -join ' | ') })"
  Need ($m -like 'СТОП:*' -and $miss.Count -eq 0) "нет СТОП или не все источники: $m"
  throw $m
}
$U73 = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$M73 = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
try {
  WT 'W1 advproxy пользователя (setting-scope=user), ручной прокси -> СТОП; видят реестр HKCU, блобы Connections, API WinHTTP, advproxy и итог .NET' {
    AdvCase73 'user' 'manual'
    NetStop73 @("$U73 (64-бит) ProxyEnable=1 ProxyServer=127.0.0.1:9", "$U73 (64-бит)\Connections [DefaultConnectionSettings]: включён прокси-сервер", 'WinHTTP API, настройки пользователя: прокси 127.0.0.1:9', 'advproxy (пользователь): включён прокси 127.0.0.1:9', 'системный прокси для https://pypi.org/simple/') } $true 'advproxy (пользователь)' 'R73'
  WT 'W2 advproxy пользователя, PAC -> СТОП; видят AutoConfigURL HKCU, блоб Connections (флаг PAC), API WinHTTP, advproxy' {
    AdvCase73 'user' 'pac'
    NetStop73 @("$U73 (64-бит) AutoConfigURL=http://127.0.0.1:9/p.pac", "$U73 (64-бит)\Connections [DefaultConnectionSettings]: включён адрес автонастройки (PAC)", 'WinHTTP API, настройки пользователя: адрес PAC http://127.0.0.1:9/p.pac', 'advproxy (пользователь): включён PAC http://127.0.0.1:9/p.pac') } $true 'advproxy (пользователь)' 'R73'
  WT 'W3 advproxy пользователя, только AutoDetect -> OK (как WPAD Windows по умолчанию), автообнаружение видят блоб, API и advproxy, итог .NET напрямую' {
    AdvCase73 'user' 'autodetect'
    Assert-NetEnv
    $l = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Where-Object { $_ -like '*прокси: прочитано ключей*' })[-1]
    S "    лог: $l"
    Need ($l -like '*WinHTTP API: пользователь ok автообнаружение 1*' -and $l -like '*AutoDetect True*' -and $l -like '*advproxy: автообнаружение*' -and $l -like '*\Connections*' -and $l -like '*итог .NET: напрямую*') 'не все источники' } $false '' 'R73'
  WT 'W4 advproxy пользователя, напрямую (всё выключено) -> OK, автообнаружение выключено во всех источниках' {
    AdvCase73 'user' 'direct'
    Assert-NetEnv
    $l = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Where-Object { $_ -like '*прокси: прочитано ключей*' })[-1]
    S "    лог: $l"
    Need ($l -like '*ProxyIsEnabled False, AutoConfigIsEnabled False, AutoDetect False, PerUserProxySettings True*' -and $l -like '*пользователь ok автообнаружение 0*') 'не напрямую' } $false '' 'R73'
  # вернуть настройки пользователя как было (до машинных случаев)
  for ($i = 0; $i -lt $watch.Count; $i++) { Restore73 $watch[$i] $snap0[$i] }
  if ($ADM) {
    WT 'W5 advproxy машины (setting-scope=machine), ручной прокси -> СТОП; видят HKLM и WOW6432Node, блобы Connections, advproxy (машина), итог .NET (ответ API WinHTTP в строке DATA)' {
      AdvCase73 'machine' 'manual'
      NetStop73 @("$M73 (64-бит) ProxyEnable=1 ProxyServer=127.0.0.1:9", "$M73 (64-бит)\Connections [DefaultConnectionSettings]: включён прокси-сервер", "$M73 (32-бит) ProxyEnable=1", 'advproxy (машина): включён прокси 127.0.0.1:9', 'системный прокси для https://pypi.org/simple/') } $true 'advproxy (машина)' 'R73'
    WT 'W6 advproxy машины, PAC -> СТОП; видят AutoConfigURL HKLM и WOW6432Node, блобы, advproxy (машина)' {
      AdvCase73 'machine' 'pac'
      NetStop73 @("$M73 (64-бит) AutoConfigURL=http://127.0.0.1:9/p.pac", "$M73 (64-бит)\Connections [DefaultConnectionSettings]: включён адрес автонастройки (PAC)", "$M73 (32-бит) AutoConfigURL", 'advproxy (машина): включён PAC') } $true 'advproxy (машина)' 'R73'
    WT 'W7 advproxy машины, только AutoDetect -> OK, автообнаружение видит advproxy (машина), итог .NET напрямую' {
      AdvCase73 'machine' 'autodetect'
      Assert-NetEnv
      $l = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Where-Object { $_ -like '*прокси: прочитано ключей*' })[-1]
      S "    лог: $l"
      Need ($l -like '*AutoDetect True, PerUserProxySettings False*' -and $l -like '*итог .NET: напрямую*') 'не все источники' } $false '' 'R73'
    WT 'W8 advproxy машины, напрямую -> OK' {
      AdvCase73 'machine' 'direct'
      Assert-NetEnv
      $l = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Where-Object { $_ -like '*прокси: прочитано ключей*' })[-1]
      S "    лог: $l"
      Need ($l -like '*ProxyIsEnabled False, AutoConfigIsEnabled False, AutoDetect False, PerUserProxySettings False*') 'не напрямую' } $false '' 'R73'
    WT 'W9 advproxy машины, ручной прокси + HKLM Internet Settings закрыт на чтение -> СТОП «не читается» с кодом 5' {
      AdvCase73 'machine' 'manual'
      DenyReg73 $HKLM73 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' $true
      try {
        D73 "machine/manual + HKLM Internet Settings закрыт | netsh winhttp show advproxy: $(ShowAdv73)"
        $null = Assert-NetEnv
      } finally { DenyReg73 $HKLM73 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' $false } } $true 'код 5' 'R73'
  }
  WT 'W10 advproxy пользователя, ручной прокси + HKCU Internet Settings закрыт на чтение -> СТОП с кодом 5 (netsh в этом случае см. строку DATA)' {
    for ($i = 0; $i -lt $allW.Count; $i++) { Restore73 $allW[$i] $snap0[$i] }
    AdvCase73 'user' 'manual'
    DenyReg73 $HKCU73 $ISK $true
    try {
      D73 "user/manual + HKCU Internet Settings закрыт | netsh winhttp show advproxy: $(ShowAdv73)"
      $wm = Msg73 { [FiReg74]::WinHttpUser() }; D73 "user/manual + HKCU Internet Settings закрыт | WinHTTP API: $(if ($wm) { $wm } else { 'ответил без ошибки' })"
      $null = Assert-NetEnv
    } finally { DenyReg73 $HKCU73 $ISK $false } } $true 'код 5' 'R73'
} finally {
  if ($ADM) { try { SetAdv73 'machine' $CASES['direct'] } catch { S "    netsh machine direct при откате: $_" } }
  for ($i = 0; $i -lt $allW.Count; $i++) { try { Restore73 $allW[$i] $snap0[$i] } catch { S "R73 FAIL | W-откат $($allW[$i]): $_" } }
  D73 "advproxy после отката: $(ShowAdv73)"
}
# Ошибка получения настроек: netsh.exe заменён заглушкой (переменная $NETSHEXE инструкции указывает на неё)
$ns0 = $global:NETSHEXE
$SD = 'D:\wt\ns73'; New-Item -ItemType Directory -Force $SD | Out-Null
function Stub73([string]$name, [string]$body) { [IO.File]::WriteAllText("$SD\$name.cmd", "@echo off`r`n$body`r`n", (New-Object System.Text.UTF8Encoding $false)); return "$SD\$name.cmd" }
$stubs = [ordered]@{
  'N1 netsh вернул код 1 (ошибка получения настроек)' = (Stub73 'exit1' "echo Error reading advanced proxy settings. (5) Access is denied.`r`nexit /b 1")
  'N2 netsh: код 0, но в выводе нет JSON' = (Stub73 'nojson' "echo Current WinHTTP advanced proxy settings:`r`necho     Direct access (no proxy server).`r`nexit /b 0")
  'N3 netsh: JSON без поля ProxyIsEnabled' = (Stub73 'nofield' "echo { `"AutoConfigIsEnabled`": false, `"AutoDetect`": false, `"PerUserProxySettings`": true }`r`nexit /b 0")
  'N4 netsh: поле ProxyIsEnabled не true/false, а строка' = (Stub73 'badtype' "echo { `"ProxyIsEnabled`": `"no`", `"AutoConfigIsEnabled`": false, `"AutoDetect`": false, `"PerUserProxySettings`": true }`r`nexit /b 0")
  'N5 netsh: испорченный JSON' = (Stub73 'badjson' "echo { `"ProxyIsEnabled`": false, `"AutoConfigIsEnabled`": fals`r`nexit /b 0")
}
try {
  foreach ($sn in $stubs.Keys) {
    $global:NETSHEXE = $stubs[$sn]
    WT "$sn -> СТОП «advproxy: проверить не удалось»" { Assert-NetEnv } $true 'netsh winhttp show advproxy: проверить не удалось' 'R73'
  }
  $global:NETSHEXE = Stub73 'okjson' "echo Current WinHTTP advanced proxy settings:`r`necho { `"ProxyIsEnabled`": false, `"AutoConfigIsEnabled`": false, `"AutoDetect`": false, `"PerUserProxySettings`": true }`r`nexit /b 0"
  WT 'N6 контроль: заглушка с правильным JSON «прокси нет» -> OK (СТОП в N1–N5 вызван именно ошибкой)' { Assert-NetEnv } $false '' 'R73'
  $global:NETSHEXE = Stub73 'onjson' "echo { `"ProxyIsEnabled`": true, `"Proxy`": `"10.9.9.9:8080`", `"AutoConfigIsEnabled`": false, `"AutoDetect`": false, `"PerUserProxySettings`": false }`r`nexit /b 0"
  WT 'N7 advproxy сообщает прокси, которого нет в реестре (только этот источник) -> СТОП' { Assert-NetEnv } $true 'advproxy (машина): включён прокси 10.9.9.9:8080' 'R73'
} finally { $global:NETSHEXE = $ns0; Remove-Item -Recurse -Force $SD -ErrorAction SilentlyContinue }
WT 'N8 шаг 0 проверяет подпись netsh.exe: файл не от Microsoft -> СТОП' { $null = Assert-Signed $CHKPY '^CN=Microsoft Windows,' 'netsh.exe' $ROOTS_WINDOWS 'Catalog' } $true 'netsh.exe' 'R73'
WT 'N9 после всех откатов: Assert-NetEnv OK, $NETSHEXE = системный netsh.exe' {
  Need ($global:NETSHEXE -eq $NS) "NETSHEXE = $global:NETSHEXE"; Assert-NetEnv } $false '' 'R73'

$n = @(Select-String -Path "$R\summary.txt" -Pattern '^R73 PASS').Count; $f = @(Select-String -Path "$R\summary.txt" -Pattern '^R73 FAIL').Count
S "ТЕСТЫ РЕДАКЦИИ 7.3: PASS $n, FAIL $f"
