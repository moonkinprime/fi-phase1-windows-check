# Тесты редакции 7.4 на настоящей Windows (НЕ часть инструкции). Тег R74. ID = первое слово названия теста.
# Код инструкции берётся из INSTALL_CHECK.md как есть; «как было» = тот же код из ci/proof/INSTALL_CHECK.rev73.md
# (редакция 7.3 без изменений, SHA-256 c6cae601…). Строки «R74 DATA | …» = данные для отчёта, в счёт тестов не входят.
# Машинная сверка: ci/manifest74.json (какие ID обязательны в каком режиме) + ci/check_manifest74.py.
S "---- Тесты редакции 7.4 (Node 24.24.0, реестр 32/64, снимки без потерь, журнал, WinHTTP, advproxy, сертификаты)"
if (-not (Get-Command WT -ErrorAction SilentlyContinue) -or -not $global:MAIN_OK) { S 'R74 SKIP: основной прогон не дошёл до конца'; return }
$ADM = IsAdmin
$U8B = New-Object System.Text.UTF8Encoding $true
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
function D74([string]$m) { S "R74 DATA | $m" }
function Msg74([scriptblock]$sb) { try { & $sb | Out-Null; return '' } catch { return "$_" } }
function Quiet74([scriptblock]$sb) { $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & $sb } finally { $ErrorActionPreference = $old } }
function Blocks74([string]$md) { @([regex]::Matches($md, '(?s)```powershell\r?\n(.*?)```') | ForEach-Object { $_.Groups[1].Value }) }
$md74 = Get-Content -Raw -Encoding UTF8 "$PAYLOAD\INSTALL_CHECK.md"
$md73 = Get-Content -Raw -Encoding UTF8 "$PSScriptRoot\proof\INSTALL_CHECK.rev73.md"
$b74 = Blocks74 $md74; $b73p = Blocks74 $md73
$os = Get-CimInstance Win32_OperatingSystem
$uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA
$def = try { (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled } catch { "неизвестно ($($_.Exception.Message))" }
D74 ("RUN | ОС {0} {1} сборка {2} ProductType {3} | arch {4} | PS {5} | Defender realtime {6} | UAC EnableLUA {7} | администратор {8} | дата {9} | run {10}/{11} | sha {12}" -f $os.Caption, $os.Version, $os.BuildNumber, $os.ProductType, $env:PROCESSOR_ARCHITECTURE, $PSVersionTable.PSVersion, $def, $uac, $ADM, (Get-Date -Format s), $env:GITHUB_RUN_ID, $env:GITHUB_RUN_ATTEMPT, $env:GITHUB_SHA)
S "  FiReg74 загружен: $([bool]('FiReg74' -as [type])); FiReg73 в окне: $([bool]('FiReg73' -as [type]))"

# Тестовый тип: запись значения с любым типом/длиной в выбранное представление (HKCU или HKLM)
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WtReg74 {
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegCreateKeyExW(IntPtr h, string sub, int reserved, string cls, int opt, int sam, IntPtr sa, out IntPtr res, out int disp);
  // Запись байтов ровно как заданы: NtSetValueKey. RegSetValueExW на Server 2025 дописывал к REG_SZ без нуля два байта 0 (прогон 42: 6 -> 8)
  [StructLayout(LayoutKind.Sequential)] struct US { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
  [DllImport("ntdll.dll")] static extern int NtSetValueKey(IntPtr key, ref US name, int titleIndex, int type, byte[] data, int len);
  [DllImport("ntdll.dll")] static extern int RtlNtStatusToDosError(int status);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegDeleteKeyExW(IntPtr h, string sub, int sam, int reserved);
  [DllImport("advapi32.dll")] static extern int RegCloseKey(IntPtr h);
  static IntPtr Root(string r) { return new IntPtr(unchecked((int)(r == "HKLM" ? 0x80000002 : 0x80000001))); }
  public static int SetRaw(string root, string sub, int view, string name, int type, byte[] data) {
    IntPtr k; int d; int c = RegCreateKeyExW(Root(root), sub, 0, null, 0, 0x20006 | (view == 32 ? 0x0200 : 0x0100), IntPtr.Zero, out k, out d);
    if (c != 0) return c;
    US u = new US(); if (name == null) name = ""; u.Length = (ushort)(name.Length * 2); u.MaximumLength = (ushort)(name.Length * 2 + 2); u.Buffer = Marshal.StringToHGlobalUni(name);
    try { int st = NtSetValueKey(k, ref u, 0, type, data, data.Length); return st == 0 ? 0 : RtlNtStatusToDosError(st); } finally { Marshal.FreeHGlobal(u.Buffer); RegCloseKey(k); }
  }
  public static int DeleteKey(string root, string sub, int view) { return RegDeleteKeyExW(Root(root), sub, view == 32 ? 0x0200 : 0x0100, 0); }
}
'@
function Str74([string]$t) { [Text.Encoding]::Unicode.GetBytes($t) }
function Base74([string]$hive, [int]$view) {
  if ($hive -eq 'HKLM') { [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $(if ($view -eq 32) { 'Registry32' } else { 'Registry64' })) }
  else { [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', $(if ($view -eq 32) { 'Registry32' } else { 'Registry64' })) }
}
function DelTree74([string]$hive, [int]$view, [string]$sub) { $b = Base74 $hive $view; try { if ($null -ne $b.OpenSubKey($sub)) { $b.DeleteSubKeyTree($sub) } } finally { $b.Close() } }
function Deny74([string]$hive, [int]$view, [string]$sub, [bool]$on) {
  $b = Base74 $hive $view
  try {
    $k = $b.OpenSubKey($sub, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ReadPermissions, ChangePermissions')
    $acl = $k.GetAccessControl()
    $rule = New-Object System.Security.AccessControl.RegistryAccessRule($me, [System.Security.AccessControl.RegistryRights]'QueryValues, EnumerateSubKeys', [System.Security.AccessControl.AccessControlType]::Deny)
    if ($on) { $acl.AddAccessRule($rule) } else { [void]$acl.RemoveAccessRule($rule) }
    $k.SetAccessControl($acl); $k.Close()
  } finally { $b.Close() }
}
# Код 7.3 для доказательств «как было» (Compare-Lines, RegState-строки) берётся из файла 7.3 как есть
function Cut74([string]$text, [string]$from, [string]$to) { $i = $text.IndexOf($from); $j = $text.IndexOf($to, $i + 1); if ($i -lt 0 -or $j -lt 0) { throw "нет фрагмента $from" }; $text.Substring($i, $j - $i) }
Invoke-Expression ((Cut74 $b73p[0] '  function global:Compare-Lines(' '  function global:ProductList {').Replace('global:Compare-Lines', 'global:Compare-Lines_r73'))

# ======== NODE: версия, хеши, подпись, npm ========
WT 'NODE-01 node.exe = SHA-256 48d18928… (официальный 24.24.0), node --version v24.24.0, платформа win32 x64' {
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $NODEEXE).Hash.ToLower(); $v = RunOne $NODEEXE --version
  S "    $NODEEXE | $h | $v"; Need ($h -eq '48d1892809ac34d21aed7b21b3fbf6d6a4273b34a6637215e02f2d8fcefcb38e' -and $v -eq 'v24.24.0') "$h $v" } $false '' 'R74'
WT 'NODE-02 подпись node.exe: OpenJS, цепочка до Microsoft Identity Verification Root CA 2020, метка времени до разрешённого корня' {
  $null = Assert-Signed $NODEEXE '^CN=OpenJS Foundation, O=OpenJS Foundation,' 'node.exe (NODE-02)' $ROOTS_OPENJS } $false '' 'R74'
WT 'NODE-03 npm 11.21.3 и все 1927 файлов npm = отпечаток 1bf3a748… (Assert-NodeNpm)' {
  # Assert-NodeNpm вызывает verify_locks.py по относительному пути, как в шаге 3: рабочий каталог = D:\crypto_platform
  Push-Location D:\crypto_platform
  try { Assert-NodeNpm; $v = NpmOne --version @NPMBASE; Need ($v -eq '11.21.3') $v } finally { Pop-Location } } $false '' 'R74'
WT 'NODE-04 npm.cmd, npm.ps1, npm рядом с node.exe = те же SHA-256, что в 24.18.1 (21b46c69…, e8aedc8c…, 13372aa9…)' {
  foreach ($w in 'npm.cmd', 'npm.ps1') { $h = (Get-FileHash -LiteralPath (Join-Path $NODEDIR $w)).Hash.ToLower(); Need ($h -eq $NPMWRAP[$w]) "$w $h" } } $false '' 'R74'
WT 'NODE-05 ДОКАЗАТЕЛЬСТВО: пин 7.3 (24.18.1, ac51903c…) на этом node.exe -> СТОП' {
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $NODEEXE).Hash.ToLower()
  if ($h -ne 'ac51903c4c111815d52280b1fdcc8da067cbb37e2fe1a765097b85c3292c8582') { throw "СТОП: node.exe не из официального Node 24.18.1 win-x64: SHA-256 $h" } } $true 'не из официального Node 24.18.1' 'R74'
WT 'NODE-06 дерево node_modules после npm ci: npm-tree win32/x64/node 24.24.0 с 5 обязательными платформенными пакетами' {
  Push-Location D:\crypto_platform
  try { Run $CHKPY -I -B verify_locks.py npm-tree . --os=win32 --cpu=x64 --node=24.24.0 --require=@next/swc-win32-x64-msvc --require=@next/safe-image-optimization-win32-x64-msvc --require=@tailwindcss/oxide-win32-x64-msvc --require=lightningcss-win32-x64-msvc --require=@img/sharp-win32-x64 } finally { Pop-Location } } $false '' 'R74'

# ======== REG32 / REG64: явные представления ========
# HKCU\Software\Classes\CLSID Windows перенаправляет (32-бит = HKCU\Software\Classes\WOW6432Node\CLSID): так проверка
# 32/64 возможна и обычному пользователю. HKLM\SOFTWARE (перенаправляется) — только администратор.
$G = '{7A4E0C11-74AA-4B4B-9D74-000000000074}'
$CL = "Software\Classes\CLSID\$G"
foreach ($v in 64, 32) { DelTree74 'HKCU' $v $CL }
$null = [WtReg74]::SetRaw('HKCU', "$CL\only64", 64, 'x', 1, (Str74 "v64`0"))
$null = [WtReg74]::SetRaw('HKCU', "$CL\only32", 32, 'x', 1, (Str74 "v32`0"))
$null = [WtReg74]::SetRaw('HKCU', "$CL\both", 64, 'x', 1, (Str74 "B64`0")); $null = [WtReg74]::SetRaw('HKCU', "$CL\both", 32, 'x', 1, (Str74 "B32`0"))
try {
  WT 'REG64-01 HKCU (перенаправляемый CLSID): ключ только в 64-бит -> вид 64 видит, вид 32 = «ключа нет»' {
    $a = RegValuesStrict "HKCU:\$CL\only64" @('x') 64; $b = RegValuesStrict "HKCU:\$CL\only64" @('x') 32
    S "    64: $($a['x']) | 32: $(if ($null -eq $b) { 'нет ключа' } else { $b['x'] })"; Need ($a['x'] -eq 'v64' -and $null -eq $b) 'вид не тот' } $false '' 'R74'
  WT 'REG32-01 HKCU (перенаправляемый CLSID): ключ только в 32-бит -> вид 32 видит, вид 64 = «ключа нет»' {
    $a = RegValuesStrict "HKCU:\$CL\only32" @('x') 32; $b = RegValuesStrict "HKCU:\$CL\only32" @('x') 64
    S "    32: $($a['x']) | 64: $(if ($null -eq $b) { 'нет ключа' } else { $b['x'] })"; Need ($a['x'] -eq 'v32' -and $null -eq $b) 'вид не тот' } $false '' 'R74'
  WT 'REG32-02 HKCU: один путь, разные значения в 32 и 64 -> каждый вид читает своё; снимок RegTreeStrict содержит оба с видом' {
    $a = (RegValuesStrict "HKCU:\$CL\both" @('x') 64)['x']; $b = (RegValuesStrict "HKCU:\$CL\both" @('x') 32)['x']
    $t = @((RegTreeStrict "HKCU:\$CL" 64)) + @((RegTreeStrict "HKCU:\$CL" 32))
    $l64 = @($t | Where-Object { $_ -like 'VAL|64|*\both|x|*' }); $l32 = @($t | Where-Object { $_ -like 'VAL|32|*\both|x|*' })
    S "    64=$a 32=$b | строк снимка: $($t.Count), both 64: $($l64.Count), both 32: $($l32.Count)"
    Need ($a -eq 'B64' -and $b -eq 'B32' -and $l64.Count -eq 1 -and $l32.Count -eq 1 -and $l64[0] -ne $l32[0]) 'виды смешаны' } $false '' 'R74'
  WT 'REG64-02 SubKeys: перечисление в виде 64 и 32 даёт разные наборы подключей (only64/both и only32/both)' {
    $a = @((RegSubKeysStrict "HKCU:\$CL" @() 64) | ForEach-Object { $_.Child } | Sort-Object); $b = @((RegSubKeysStrict "HKCU:\$CL" @() 32) | ForEach-Object { $_.Child } | Sort-Object)
    S "    64: $($a -join ','); 32: $($b -join ',')"; Need (($a -join ',') -eq 'both,only64' -and ($b -join ',') -eq 'both,only32') 'наборы не те' } $false '' 'R74'
  Deny74 'HKCU' 32 "$CL\only32" $true
  try {
    WT 'REGACCESS-01 ключ без доступа только в 32-битном виде -> RegTreeStrict(32) СТОП с кодом 5, RegTreeStrict(64) того же пути OK' {
      $ok64 = Msg74 { RegTreeStrict "HKCU:\$CL" 64 }; S "    вид 64: $(if ($ok64) { $ok64 } else { 'OK' })"
      Need ($ok64 -eq '') "вид 64 не прочитан: $ok64"; $null = RegTreeStrict "HKCU:\$CL" 32 } $true 'код 5' 'R74'
  } finally { Deny74 'HKCU' 32 "$CL\only32" $false }
} finally { foreach ($v in 64, 32) { DelTree74 'HKCU' $v $CL } }
WT 'REGVIEW-01 неверный вид (0, 48) и путь с WOW6432Node -> СТОП, без чтения' {
  $a = Msg74 { RegValuesStrict 'HKCU:\Software' @('x') 0 }; $b = Msg74 { RegTreeStrict 'HKCU:\Software' 48 }; $c = Msg74 { RegTreeStrict 'HKLM:\SOFTWARE\WOW6432Node\Python' 64 }
  S "    0: $a | 48: $b | WOW6432Node: $c"
  Need ($a -like '*неизвестное представление*' -and $b -like '*неизвестное представление*' -and $c -like '*WOW6432Node*') 'не СТОП'; throw "СТОП: $a" } $true 'неизвестное представление' 'R74'
if ($ADM) {
  $LP = 'SOFTWARE\wt74views'
  foreach ($v in 64, 32) { DelTree74 'HKLM' $v $LP }
  $null = [WtReg74]::SetRaw('HKLM', "$LP\only64", 64, 'x', 4, [byte[]](64, 0, 0, 0))
  $null = [WtReg74]::SetRaw('HKLM', "$LP\only32", 32, 'x', 4, [byte[]](32, 0, 0, 0))
  $null = [WtReg74]::SetRaw('HKLM', "$LP\both", 64, 'x', 1, (Str74 "M64`0")); $null = [WtReg74]::SetRaw('HKLM', "$LP\both", 32, 'x', 1, (Str74 "M32`0"))
  try {
    WT 'REG64-03 HKLM\SOFTWARE (администратор): ключ только в 64-бит -> вид 64 видит, вид 32 нет' {
      $a = RegValuesStrict "HKLM:\$LP\only64" @('x') 64; $b = RegValuesStrict "HKLM:\$LP\only64" @('x') 32
      Need ($a['x'] -eq 64 -and $null -eq $b) "64=$($a['x']) 32=$b" } $false '' 'R74'
    WT 'REG32-03 HKLM\SOFTWARE (администратор): ключ только в 32-бит -> вид 32 видит, вид 64 нет' {
      $a = RegValuesStrict "HKLM:\$LP\only32" @('x') 32; $b = RegValuesStrict "HKLM:\$LP\only32" @('x') 64
      Need ($a['x'] -eq 32 -and $null -eq $b) "32=$($a['x']) 64=$b" } $false '' 'R74'
    WT 'REG32-04 HKLM\SOFTWARE (администратор): разные значения в 32 и 64 -> каждый вид своё' {
      $a = (RegValuesStrict "HKLM:\$LP\both" @('x') 64)['x']; $b = (RegValuesStrict "HKLM:\$LP\both" @('x') 32)['x']
      Need ($a -eq 'M64' -and $b -eq 'M32') "64=$a 32=$b" } $false '' 'R74'
  } finally { foreach ($v in 64, 32) { DelTree74 'HKLM' $v $LP } }
  # Python 3.14 только в 32-битной половине HKLM (PEP 514 тег 3.14-32 и запись Uninstall): 7.4 находит
  $PE = 'SOFTWARE\Python\wt74vendor\3.14-32'; $UE = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\wt74py32'
  $null = [WtReg74]::SetRaw('HKLM', $PE, 32, 'SysVersion', 1, (Str74 "3.14`0"))
  $null = [WtReg74]::SetRaw('HKLM', $UE, 32, 'DisplayName', 1, (Str74 "Python 3.14.0 (32-bit)`0"))
  try {
    WT 'PY314-32 HKLM 32-бит: PEP 514 3.14-32 и запись Uninstall «Python 3.14.0 (32-bit)» -> Find-Python314 находит обе (вид 32), ProductList видит UNINSTALL|32' {
      $f = @(Find-Python314); $p = @((ProductList))
      $f1 = @($f | Where-Object { $_ -like 'PEP 514 (32-бит)*wt74vendor\3.14-32' }); $f2 = @($f | Where-Object { $_ -like 'Uninstall (32-бит)*wt74py32*' })
      $p1 = @($p | Where-Object { $_ -ceq 'UNINSTALL|32|Python 3.14.0 (32-bit)|' })
      S "    находки: $($f -join ' || ') | ProductList: $($p1 -join ',')"
      Need ($f1.Count -eq 1 -and $f2.Count -eq 1 -and $p1.Count -eq 1) 'не найдено' } $false '' 'R74'
    WT 'REGSNAP-32 RegState (администратор): 32-битная ветка HKLM\SOFTWARE\Python попадает в снимок строками KEY|32|…' {
      $s = @((RegState)); $k = @($s | Where-Object { $_ -ceq 'KEY|32|HKEY_LOCAL_MACHINE\SOFTWARE\Python\wt74vendor\3.14-32' })
      Need ($k.Count -eq 1) "строк: $($k.Count)" } $false '' 'R74'
    WT 'P74-01 ДОКАЗАТЕЛЬСТВО: в 7.3 то же видно только через путь WOW6432Node; 7.4 этот путь запрещает и читает вид 32 (документация Microsoft: WOW6432Node зарезервирован)' {
      $m = Msg74 { [FiReg74]::Open('HKLM', 'SOFTWARE\WOW6432Node\Python', 64) }; Need ($m -like '*WOW6432Node*') $m } $false '' 'R74'
  } finally { DelTree74 'HKLM' 32 'SOFTWARE\Python\wt74vendor'; DelTree74 'HKLM' 32 $UE }
}
WT 'PY314-33 HKCU: PEP 514 тег 3.14-32 (32-битная установка «для себя») -> Find-Python314 находит' {
  $null = [WtReg74]::SetRaw('HKCU', 'Software\Python\wt74vendor\3.14-32', 64, 'SysVersion', 1, (Str74 "3.14`0"))
  try { $f = @(Find-Python314); $x = @($f | Where-Object { $_ -like 'PEP 514*wt74vendor\3.14-32' }); S "    $($x -join ' || ')"; Need ($x.Count -ge 1) 'не найдено' }
  finally { DelTree74 'HKCU' 64 'Software\Python\wt74vendor' } } $false '' 'R74'

# ======== REGTYPE: типы и длины значений; снимок без потерь ========
$TP = 'Software\wt74types'
DelTree74 'HKCU' 64 $TP
$BIG74 = New-Object byte[] 1048576; for ($i = 0; $i -lt $BIG74.Length; $i++) { $BIG74[$i] = [byte](($i + 1) % 251) }
$vals = [ordered]@{
  'odd_sz'     = @(1, [byte[]](0x41, 0, 0x42))
  'nonul_sz'   = @(1, (Str74 'abc'))
  'innul_sz'   = @(1, (Str74 "ab`0cd`0"))
  'trail_sz'   = @(1, (Str74 "ab`0`0`0"))
  'odd_multi'  = @(7, [byte[]](0x41, 0, 0, 0, 0))
  'multi'      = @(7, (Str74 "a`0`0b`0`0"))
  'big_bin'    = @(3, $BIG74)
  'zero_bin'   = @(3, [byte[]]@())
  'zero_sz'    = @(1, [byte[]]@())
  'none'       = @(0, [byte[]](1, 2))
  'unknown'    = @(0x1234, [byte[]](9, 8, 7))
  'be_dword'   = @(5, [byte[]](0, 0, 1, 2))
  'be_bad'     = @(5, [byte[]](0, 1, 2))
  'qw_bad'     = @(11, [byte[]](1, 2, 3, 4, 5, 6, 7))
  'exp'        = @(2, (Str74 "%SystemRoot%\x`0"))
  "na|m%e`nx"  = @(1, (Str74 "pipe`0"))
  ''           = @(1, (Str74 "default`0"))
}
foreach ($n in $vals.Keys) { $c = [WtReg74]::SetRaw('HKCU', $TP, 64, $n, $vals[$n][0], [byte[]]$vals[$n][1]); if ($c -ne 0) { S "R74 FAIL | REGTYPE-00 запись [$n]: код $c" } }
try {
  $tree = @((RegTreeStrict "HKCU:\$TP" 64))
  WT 'REGTYPE-01 снимок без потерь: для каждого значения тип, длина и байты в строке VAL совпадают с записанным (включая 1 МБ, 0 байт, нечётную длину, неизвестный тип, имя с | % и переводом строки)' {
    $bad = @()
    foreach ($n in $vals.Keys) {
      $l = @($tree | Where-Object { $f = $_.Split('|'); $f[0] -eq 'VAL' -and [FiReg74]::Unesc($f[3]) -ceq $n })
      if ($l.Count -ne 1) { $bad += "[$n] строк $($l.Count)"; continue }
      $f = $l[0].Split('|'); $d = [Convert]::FromBase64String($f[6]); $w = [byte[]]$vals[$n][1]
      if ([int]$f[4] -ne $vals[$n][0] -or [int]$f[5] -ne $w.Length -or $d.Length -ne $w.Length -or [Convert]::ToBase64String($d) -cne [Convert]::ToBase64String($w)) { $bad += "[$n] тип $($f[4]) длина $($f[5])" }
    }
    S "    строк снимка $($tree.Count); расхождений $($bad.Count) $($bad -join '; ')"; Need ($bad.Count -eq 0) ($bad -join '; ') } $false '' 'R74'
  WT 'REGTYPE-02 ни одна строка снимка не содержит перевода строки или лишнего разделителя (7 полей у VAL)' {
    $bad = @($tree | Where-Object { $_ -match "[`r`n]" -or ($_.StartsWith('VAL|') -and $_.Split('|').Count -ne 7) }); Need ($bad.Count -eq 0) ($bad -join ' || ') } $false '' 'R74'
  $cases = @(
    @('REGTYPE-03', 'odd_sz', 'нечётной длины'), @('REGTYPE-04', 'innul_sz', 'нулевым символом внутри'), @('REGTYPE-05', 'odd_multi', 'REG_MULTI_SZ нечётной длины'),
    @('REGTYPE-06', 'be_bad', 'REG_DWORD_BIG_ENDIAN длиной 3'), @('REGTYPE-07', 'qw_bad', 'REG_QWORD длиной 7'))
  foreach ($c in $cases) {
    WT "$($c[0]) RegValuesStrict [$($c[1])] -> СТОП ($($c[2])), а не обрезанное значение" { $null = RegValuesStrict "HKCU:\$TP" @($c[1]) 64 } $true $c[2] 'R74'
  }
  WT 'REGTYPE-08 корректные: строка без завершающего 0, строка с лишними 0 в конце, MULTI_SZ с пустой строкой внутри, 0 байт, REG_NONE, неизвестный тип, big-endian DWORD, REG_EXPAND_SZ без раскрытия, значение по умолчанию' {
    $v = RegValuesStrict "HKCU:\$TP" @('nonul_sz', 'trail_sz', 'multi', 'zero_bin', 'zero_sz', 'none', 'unknown', 'be_dword', 'exp', '') 64
    $r = "$($v['nonul_sz'])|$($v['trail_sz'])|$($v['multi'] -join ',')|$($v['zero_bin'].Length)|[$($v['zero_sz'])]|$($v['none'] -join ',')|$($v['unknown'] -join ',')|$($v['be_dword'])|$($v['exp'])|$($v[''])"
    S "    $r"; Need ($r -ceq 'abc|ab|a,,b|0|[]|1,2|9,8,7|258|%SystemRoot%\x|default') $r } $false '' 'R74'
  WT 'REGTYPE-09 большой REG_BINARY 1 МБ читается целиком (буфер ровно по размеру)' {
    $v = RegValuesStrict "HKCU:\$TP" @('big_bin') 64; Need ($v['big_bin'].Length -eq 1048576 -and $v['big_bin'][1048575] -eq [byte](1048576 % 251)) "длина $($v['big_bin'].Length)" } $false '' 'R74'
  WT 'P74-02 ДОКАЗАТЕЛЬСТВО: 7.3 (FiReg73.Value) у строки нечётной длины молча отбрасывала байт, снимок 7.3 писал значение текстом (тип и байты терялись)' {
    $src = [regex]::Match($b73p[0], "(?s)Add-Type -TypeDefinition @'\r?\n(.*?)\r?\n'@").Groups[1].Value.Replace('FiRegError', 'FiRegError73p').Replace('class FiReg73', 'class FiReg73p')
    if (-not ('FiReg73p' -as [type])) { Add-Type -TypeDefinition $src }
    $h = [FiReg73p]::Open('HKCU', $TP); try { $x = [FiReg73p]::Value($h, 'odd_sz', 'P74-02') } finally { [FiReg73p]::Close($h) }
    S "    7.3: [odd_sz] = '$x' (длина $($x.Length) знак; байт было 3)"; Need ($x -ceq 'A') "7.3 вернула '$x'" } $false '' 'R74'
} finally { DelTree74 'HKCU' 64 $TP }
WT 'REGCLOSE-01 RegCloseKey с ошибкой (неверный дескриптор) -> исключение с кодом 6 (в 7.3 код закрытия не проверялся)' { [FiReg74]::Close([IntPtr]0x7FFF0074, 'REGCLOSE-01') } $true 'код 6' 'R74'

# ======== REGRACE: изменение ключа во время чтения ========
$RP = 'Software\wt74race'
DelTree74 'HKCU' 64 $RP
$kr = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($RP)
for ($i = 0; $i -lt 1500; $i++) { $c = $kr.CreateSubKey("k$i"); $c.SetValue('v', "x$i"); $c.Close() }
function Writer74([string]$mode, [int]$ms) {
  # отдельный поток PowerShell: всё время меняет ветку, пока основной поток её читает
  # $global:SYNC74.n = число уже сделанных изменений: читатель ждёт, пока писатель реально начал (запуск потока бывает дольше 1 с)
  $global:SYNC74 = [hashtable]::Synchronized(@{ n = 0 })
  $ps = [PowerShell]::Create()
  [void]$ps.AddScript({ param($sub, $mode, $ms, $sync)
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($sub, $true); $sw = [Diagnostics.Stopwatch]::StartNew(); $n = 0
    while ($sw.ElapsedMilliseconds -lt $ms) { $sync.n = $n
      if ($mode -eq 'value') { $k.SetValue('tick', $n) } elseif ($mode -eq 'k9') { $c = $k.OpenSubKey('k9', $true); if ($n % 2) { $c.SetValue('w', "$n") } else { $c.DeleteValue('w', $false) }; $c.Close() } elseif ($mode -eq 'deep') { $c = $k.OpenSubKey('k1499', $true); $c.SetValue('tick', $n); $c.Close() } else { $c = $k.CreateSubKey("tmp$($n % 3)"); $c.Close(); $k.DeleteSubKey("tmp$($n % 3)", $false) }
      $n++
    }
    $k.Close(); $n }).AddArgument($RP).AddArgument($mode).AddArgument($ms).AddArgument($global:SYNC74)
  return @($ps, $ps.BeginInvoke())
}
function Race74([string]$mode, [scriptblock]$read) {
  $w = Writer74 $mode 8000; $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($global:SYNC74.n -lt 100 -and -not $w[1].IsCompleted -and $sw.ElapsedMilliseconds -lt 30000) { Start-Sleep -Milliseconds 20 }
  $n0 = $global:SYNC74.n; $t = 0
  # читаем, пока писатель работает (или до первого СТОП); каждая попытка идёт при живой записи
  $msgs = @(); try { while ($msgs.Count -eq 0 -and -not $w[1].IsCompleted) { $t++; $m = Msg74 $read; if ($m) { $msgs += $m } } }
  finally { $n = $w[0].EndInvoke($w[1]); $w[0].Dispose() }
  S "    запись: $mode, изменений $n (до первого чтения $n0); чтений $t; остановок $($msgs.Count): $(@($msgs | Select-Object -First 1) -join '')"
  if ($msgs.Count) { throw $msgs[0] }
}
# rev7.4.4 (AUDIT-005): разбор остановки REGRACE-03 (проверяется тестами TESTFIX-01 на заданных текстах и TESTFIX-03 на
# настоящих остановках Windows). Принимаются ТОЛЬКО полные тексты тех остановок, которые даёт эта гонка: поток создаёт и
# удаляет пустые подключи tmp0..tmp2, остальные ключи не трогает. Текст сверяется целиком, от начала до конца: любой другой код,
# другой ключ или добавка в конце («; кроме того, закрытие ключа …: код 6 …») = неожиданная остановка
$global:OK03_74 = @(
  @('подключ исчез во время чтения', '\AСТОП: реестр HKCU:\\Software\\wt74race \(64-бит\) не читается: HKEY_CURRENT_USER\\Software\\wt74race: подключ \[tmp[0-2]\] исчез во время чтения \(проверить нельзя\)\z'),
  @('ключ изменился во время чтения', '\AСТОП: реестр HKCU:\\Software\\wt74race \(64-бит\) не читается: HKEY_CURRENT_USER\\Software\\wt74race: ключ изменился \(время записи [0-9]+/[0-9]+, подключей [0-9]+/[0-9]+/[0-9]+, значений [0-9]+/[0-9]+\) во время чтения \(проверить нельзя\)\z'),
  @('список подключей изменился во время чтения', '\AСТОП: реестр HKCU:\\Software\\wt74race \(64-бит\) не читается: HKEY_CURRENT_USER\\Software\\wt74race: список подключей изменился во время чтения \(проверить нельзя\)\z'),
  @('код 1018 RegQueryInfoKey, подключ удалён', '\AСТОП: реестр HKCU:\\Software\\wt74race \(64-бит\) не читается: RegQueryInfoKey HKEY_CURRENT_USER\\Software\\wt74race\\tmp[0-2]: код 1018 \([^()]*\)\z'),
  @('код 1018 NtQueryValueKey, подключ удалён', '\AСТОП: реестр HKCU:\\Software\\wt74race \(64-бит\) не читается: чтение размера значения \[v\] \(NTSTATUS 0xC000017C\) HKEY_CURRENT_USER\\Software\\wt74race\\tmp[0-2]: код 1018 \([^()]*\)\z'))
function Verdict03_74([string]$m) {
  foreach ($p in $global:OK03_74) { if ($m -cmatch $p[1]) { return "СТОП: REGRACE-03 остановка принята ($($p[0])): $m" } }
  return "НЕОЖИДАННАЯ ОСТАНОВКА: $m"
}
try {
  WT 'REGRACE-01 значение корня ветки меняется, пока RegTreeStrict читает 1500 подключей -> СТОП «изменился во время чтения»' { Race74 'value' { RegTreeStrict "HKCU:\$RP" 64 } } $true 'во время чтения' 'R74'
  WT 'REGRACE-02 значение глубокого подключа меняется во время обхода -> СТОП «изменился во время чтения»' { Race74 'deep' { RegTreeStrict "HKCU:\$RP" 64 } } $true 'во время чтения' 'R74'
  # rev7.4.4 (AUDIT-005): какую из правильных остановок даст гонка, решает тайминг: ключ «изменился», подключ «исчез во время
  # чтения» или код 1018 (подключ удалён после открытия; FiReg74: «удалённый ключ на своём дескрипторе даёт код 1018 = СТОП»).
  # Полный список текстов в $OK03_74; любая другая остановка и отсутствие остановки = FAIL (найдено: windows-check №49, попытка 1)
  WT 'REGRACE-03 подключи добавляются/удаляются, пока RegSubKeysStrict перечисляет -> СТОП (изменился/исчез во время чтения или код 1018 «ключ удалён»)' {
    try { Race74 'keys' { RegSubKeysStrict "HKCU:\$RP" @('v') 64 } } catch { throw (Verdict03_74 "$_") } } $true 'REGRACE-03 остановка принята' 'R74'
  WT 'REGRACE-04 контроль: та же ветка без записи -> RegTreeStrict и RegSubKeysStrict OK, строк 1+1500*2' {
    $t = @((RegTreeStrict "HKCU:\$RP" 64)); $s = @((RegSubKeysStrict "HKCU:\$RP" @('v') 64)); S "    строк $($t.Count), подключей $($s.Count)"
    Need ($t.Count -ge 3001 -and $s.Count -eq 1500) 'не всё прочитано' } $false '' 'R74'
  # Детерминированные варианты гонки: удаление ровно между перечислением и открытием/чтением (без потока-писателя)
  WT 'REGRACE-05 подключ удалён между RegEnumKeyEx и RegOpenKeyEx -> OpenChild СТОП «исчез во время чтения» (не «ключа нет»)' {
    $h = [FiReg74]::Open('HKCU', $RP, 64); $p = $null
    try { $n = @([FiReg74]::SubKeyNames($h, 'REGRACE-05')); Need ($n -contains 'k7') 'нет k7'
      $kr.DeleteSubKeyTree('k7'); $c = [FiReg74]::OpenChild($h, 'k7', 'REGRACE-05', 64); [FiReg74]::Close($c, 'REGRACE-05') }
    catch { $p = $_.Exception; throw } finally { [FiReg74]::Close($h, 'REGRACE-05', $p) } } $true 'исчез во время чтения' 'R74'
  WT 'REGRACE-06 значение удалено между RegEnumValue и RegQueryValueEx -> Raw = нет значения, время записи ключа изменилось (Tree/Values по любому из двух признаков = СТОП)' {
    $h = [FiReg74]::Open('HKCU', "$RP\k8", 64)
    try { $a = 0; $b = 0; $t1 = [FiReg74]::Stamp($h, 'REGRACE-06', [ref]$a, [ref]$b); $n = @([FiReg74]::ValueNames($h, 'REGRACE-06')); Need ($n -contains 'v') 'нет v'
      $k8 = $kr.OpenSubKey('k8', $true); $k8.DeleteValue('v'); $k8.Close()
      $r = [FiReg74]::Raw($h, 'v', 'REGRACE-06'); $t2 = [FiReg74]::Stamp($h, 'REGRACE-06', [ref]$a, [ref]$b)
      S "    Raw: $(if ($null -eq $r) { 'нет значения' } else { 'тип ' + $r.Type }); время записи $t1 -> $t2; значений $b"
      Need ($null -eq $r -and $t2 -ne $t1 -and $b -eq 0) 'не обнаружено' } finally { [FiReg74]::Close($h, 'REGRACE-06') } } $false '' 'R74'
  WT 'REGRACE-07 то же удаление значения внутри RegValuesStrict (все значения) и RegTreeStrict на этом ключе -> СТОП, когда ключ меняется между двумя чтениями' {
    $k9 = $kr.OpenSubKey('k9', $true); $k9.SetValue('w', 'x'); $k9.Close()
    $w = Writer74 'k9' 4000; $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($global:SYNC74.n -lt 100 -and -not $w[1].IsCompleted -and $sw.ElapsedMilliseconds -lt 30000) { Start-Sleep -Milliseconds 20 }
    $m = @(); try { for ($i = 0; -not $w[1].IsCompleted -and $m.Count -eq 0; $i++) { $x = Msg74 { $null = RegValuesStrict "HKCU:\$RP\k9" @() 64 }; if ($x) { $m += $x } } } finally { $null = $w[0].EndInvoke($w[1]); $w[0].Dispose() }
    S "    остановок $($m.Count): $(@($m | Select-Object -First 1) -join '')"; if ($m.Count) { throw $m[0] } } $true 'во время чтения' 'R74'
} finally { $kr.Close(); DelTree74 'HKCU' 64 $RP }

# ======== SNAPSHOT: RegState/Compare-Lines/ProductList ========
WT 'SNAPSHOT-01 RegState: каждая строка в формате 7.4 (ENV|…, KEY|вид|…, VAL|вид|…|тип|длина|base64, MISSING|вид|…), два снимка подряд совпадают' {
  $a = @((RegState)); $b = @((RegState))
  $bad = @($a | Where-Object { $_ -notmatch '^(ENV\|(User|Machine)\|[^|]+\|(ABSENT|\d+\|\d+\|[A-Za-z0-9+/=]*)|KEY\|(64|32)\|[^|]+|MISSING\|(64|32)\|[^|]+|VAL\|(64|32)\|[^|]+\|[^|]*\|\d+\|\d+\|[A-Za-z0-9+/=]*)$' })
  $d = @(Compare-Object $a $b -CaseSensitive)
  S "    строк $($a.Count), неформатных $($bad.Count), различий между снимками $($d.Count); виды: 64=$(@($a | Where-Object { $_ -like '*|64|*' }).Count) 32=$(@($a | Where-Object { $_ -like '*|32|*' }).Count)"
  Need ($bad.Count -eq 0 -and $d.Count -eq 0 -and $a.Count -gt 20) ($bad | Select-Object -First 2) } $false '' 'R74'
$EV = 'PYTHONSTARTUP'
$evb = [Environment]::GetEnvironmentVariable($EV, 'User')
try {
  [Environment]::SetEnvironmentVariable($EV, 'C:\wt74\start.py', 'User'); $s1 = @((RegState))
  [Environment]::SetEnvironmentVariable($EV, 'C:\WT74\START.PY', 'User'); $s2 = @((RegState))
  WT 'SNAPSHOT-02 изменение только регистра букв переменной (PYTHONSTARTUP пользователя) -> Compare-Lines 7.4 СТОП' { Compare-Lines $s1 $s2 $null $null 'тест SNAPSHOT-02' } $true 'изменилось' 'R74'
  WT 'P74-03 ДОКАЗАТЕЛЬСТВО: Compare-Lines 7.3 (-notcontains без учёта регистра) того же изменения не видит' {
    $t1 = @("ENV User $EV = C:\wt74\start.py"); $t2 = @("ENV User $EV = C:\WT74\START.PY"); Compare-Lines_r73 $t1 $t2 $null $null 'P74-03' } $false '' 'R74'
  $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true); $k.SetValue($EV, 'C:\WT74\START.PY', 'ExpandString'); $k.Close(); $s3 = @((RegState))
  WT 'SNAPSHOT-03 тот же текст, но тип REG_SZ -> REG_EXPAND_SZ -> Compare-Lines 7.4 СТОП (в 7.3 строка «ENV User X = текст» не менялась)' { Compare-Lines $s2 $s3 $null $null 'тест SNAPSHOT-03' } $true 'изменилось' 'R74'
} finally { [Environment]::SetEnvironmentVariable($EV, $evb, 'User') }
$null = [WtReg74]::SetRaw('HKCU', 'Software\Python\wt74ml', 64, 'v', 1, (Str74 "line1`r`nline2`0"))
try {
  WT 'SNAPSHOT-04 значение с переводом строки в ветке Python: снимок 7.4 = одна строка, переживает Set-Content/Get-Content без изменений' {
    $a = @((RegState)); $f = Join-Path $env:TEMP 'wt74snap.txt'; $a | Set-Content -Encoding UTF8 $f; $b = @(Get-Content -Encoding UTF8 $f)
    $d = @(Compare-Object $a $b -CaseSensitive); S "    строк $($a.Count)/$($b.Count), различий $($d.Count)"; Need ($a.Count -eq $b.Count -and $d.Count -eq 0) 'снимок исказился' } $false '' 'R74'
} finally { DelTree74 'HKCU' 64 'Software\Python\wt74ml' }
# ProductList до вставки. rev7.6: разрешённых строк больше нет ($PROD_ADD_OK = $null), поэтому образец, под который подделывалась строка, задан здесь (тот же, что был в 7.4-7.5)
$PRODOK74 = '^(UNINSTALL|MSI)\|(64|32)\|Python 3\.14\.11 '
$p05 = @((ProductList))
$null = [WtReg74]::SetRaw('HKCU', 'Software\Microsoft\Windows\CurrentVersion\Uninstall\wt74inj', 64, 'DisplayName', 1, (Str74 "Evil`r`nUNINSTALL|64|Python 3.14.11 (64-bit)|3.14.11`0"))
try {
  WT 'SNAPSHOT-05 имя программы с переводом строки не может подделать разрешённую строку ProductList (экранирование %000D%000A)' {
    $p = @((ProductList)); $x = @($p | Where-Object { $_ -like 'UNINSTALL|*|Evil*' }); $y = @($p | Where-Object { $_ -match $PRODOK74 -and $p05 -cnotcontains $_ })
    S "    $($x -join ' || ') | новых строк под образец Python 3.14.11: $($y.Count) $($y -join ' || ')"; Need ($x.Count -ge 1 -and $x[0] -like '*%000D%000A*' -and $y.Count -eq 0) 'инъекция' } $false '' 'R74'
} finally { DelTree74 'HKCU' 64 'Software\Microsoft\Windows\CurrentVersion\Uninstall\wt74inj' }

# ======== LOG: одна схема журнала ========
$CP = 'D:\crypto_platform'; $CPM = 'D:\crypto_platform_main74'
function Move74([string]$a, [string]$b) { for ($i = 0; $i -lt 10; $i++) { try { [IO.Directory]::Move($a, $b); return } catch { if ($i -eq 9) { throw }; Start-Sleep -Milliseconds 500 } } }
function Clear74 {
  $it = Quiet74 { Get-Item -LiteralPath $CP -Force -ErrorAction SilentlyContinue }
  if ($it -and ($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) { cmd.exe /c rmdir "$CP" | Out-Null; return }
  if (Test-Path -LiteralPath $CP -PathType Leaf) { Remove-Item -Force -LiteralPath $CP }
  elseif (Test-Path -LiteralPath $CP) { icacls $CP /remove:d $me | Out-Null; Remove-Item -Recurse -Force -LiteralPath $CP }
}
$LD = 'D:\wt\l74'; Remove-Item -Recurse -Force $LD -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $LD | Out-Null
# Блок шага 0 как есть (7.4 и 7.3), запускается в дочернем powershell.exe -NoProfile; HTTP_PROXY задан = СТОП в Assert-NetEnv
[IO.File]::WriteAllText("$LD\s0_74.ps1", $b74[0], $U8B); [IO.File]::WriteAllText("$LD\s0_73.ps1", $b73p[0], $U8B)
function Child74([string]$script, [bool]$noProfile, [hashtable]$env = @{}) {
  $old = @{}; foreach ($k in $env.Keys) { $old[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $env[$k]) }
  $oe = [Console]::OutputEncoding; try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
  try {
    $a = @('-ExecutionPolicy', 'Bypass'); if ($noProfile) { $a = @('-NoProfile') + $a }
    $o = Quiet74 { @(& "$PSHOME\powershell.exe" @a -File $script 2>&1 | ForEach-Object { "$_" }) }
  } finally { try { [Console]::OutputEncoding = $oe } catch { }; foreach ($k in $env.Keys) { [Environment]::SetEnvironmentVariable($k, $old[$k]) } }
  $files = @(); $dirs = @()
  if (Test-Path -LiteralPath $CP -PathType Container) {
    $files = @(Quiet74 { Get-ChildItem -LiteralPath $CP -File -ErrorAction SilentlyContinue } | Where-Object { $_.Name -like 'install_log_*' })
    $dirs = @(Quiet74 { Get-ChildItem -LiteralPath $CP -Directory -ErrorAction SilentlyContinue })
  }
  $txt = if ($files.Count) { [IO.File]::ReadAllText($files[0].FullName) } else { '' }
  S "    экран: $(@($o | Where-Object { $_ -match 'СТОП|STOP|ЖУРНАЛ|crypto_platform' } | Select-Object -First 2) -join ' / ') | журналов: $($files.Count) $(@($files | ForEach-Object Name) -join ','), подкаталогов: $($dirs.Count)"
  return [pscustomobject]@{ Screen = ($o -join "`n"); Files = $files; Dirs = $dirs.Count; Text = $txt }
}
Set-Location D:\; [Environment]::CurrentDirectory = 'D:\'
if (Test-Path -LiteralPath $CPM) { S "R74 FAIL | LOG-00 папка $CPM уже есть, тесты журнала невозможны" }
else {
  Move74 $CP $CPM
  S "  папка основного прогона перенесена: $CP -> $CPM"
  try {
    WT 'LOGCOLD-01 L-COLD-01: D:\crypto_platform нет, шаг 0 7.4 с -NoProfile: .NET создаёт папку ДО первой записи, журнал install_log_<дата>.txt в корне начинается с «ШАГ 0: начало» и кончается «ШАГ 0: OK» (все проверки шага 0 прошли)' {
      Clear74; $r = Child74 "$LD\s0_74.ps1" $true
      Need ($r.Files.Count -eq 1 -and $r.Files[0].Name -match '^install_log_\d{4}-\d\d-\d\d_\d{6}\.txt$' -and $r.Dirs -eq 0 -and $r.Text.StartsWith('ШАГ 0: начало') -and $r.Text.TrimEnd() -match 'ШАГ 0: OK$') "журналов $($r.Files.Count), текст: $($r.Text.Substring(0, [Math]::Min(120, $r.Text.Length)))" } $false '' 'R74'
    WT 'LOGSTOP-02 L-STOP-02: ранняя остановка (без -NoProfile, папки нет) -> тот же формат имени, в журнале «остановлен до начала проверок» и причина' {
      Clear74; $r = Child74 "$LD\s0_74.ps1" $false
      Need ($r.Files.Count -eq 1 -and $r.Files[0].Name -match '^install_log_\d{4}-\d\d-\d\d_\d{6}\.txt$' -and $r.Text -like 'ШАГ 0: остановлен до начала проверок*СТОП:*без -NoProfile*') "журналов $($r.Files.Count): $($r.Text)" } $false '' 'R74'
    WT 'LOGSTOP-03 L-STOP-03: остановка внутри шага 0 (HTTP_PROXY задан), папки не было -> причина «СТОП: заданы переменные окружения» в журнале' {
      Clear74; $r = Child74 "$LD\s0_74.ps1" $true @{ HTTP_PROXY = 'http://127.0.0.1:9' }
      Need ($r.Files.Count -eq 1 -and $r.Text -like '*СТОП: заданы переменные окружения, влияющие на загрузку: HTTP_PROXY*' -and $r.Text -notlike '*ШАГ 0: OK*') "журнал: $($r.Text)" } $false '' 'R74'
    WT 'P74-04 ДОКАЗАТЕЛЬСТВО: 7.3 в том же случае (папки нет, HTTP_PROXY) -> Set-Location падает до журнала, причина нигде не записана' {
      Clear74; $r = Child74 "$LD\s0_73.ps1" $true @{ HTTP_PROXY = 'http://127.0.0.1:9' }
      Need (-not (Test-Path -LiteralPath $CP) -and $r.Files.Count -eq 0) "7.3: журналов $($r.Files.Count)" } $false '' 'R74'
    WT 'LOGFAIL-01 журнал не записывается (D:\crypto_platform = ссылка на несуществующую папку) в обычном шаге 0 -> на экране «СТОП» и «ЖУРНАЛ НЕ ЗАПИСАН» с путём и причиной' {
      Clear74; cmd.exe /c mklink /J "$CP" 'D:\wt\no_such_target_74' | Out-Null; $r = Child74 "$LD\s0_74.ps1" $true
      # экран дочернего окна в кодовой странице консоли: сверка по ASCII (путь журнала и текст ошибки .NET)
      Need ($r.Files.Count -eq 0 -and $r.Screen -match 'D:\\crypto_platform\\install_log_\d{4}-\d\d-\d\d_\d{6}\.txt: \S[^\]]+\]') "экран: $($r.Screen)" } $false '' 'R74'
    WT 'LOGFAIL-02 папка без права записи -> обычный шаг 0: «СТОП … [ЖУРНАЛ НЕ ЗАПИСАН: … denied]» на экране, файлов нет' {
      Clear74; New-Item -ItemType Directory -Force $CP | Out-Null; icacls $CP /deny "${me}:(WD,AD)" | Out-Null
      $r = Child74 "$LD\s0_74.ps1" $true
      Need ($r.Files.Count -eq 0 -and $r.Screen -match 'D:\\crypto_platform\\install_log_\d{4}-\d\d-\d\d_\d{6}\.txt: [^\]]*denied') "экран: $($r.Screen)" } $false '' 'R74'
  } finally {
    Clear74; Move74 $CPM $CP
    S "  папка основного прогона возвращена: $(Test-Path -LiteralPath "$CP\.venv") (.venv на месте)"
  }
}
WT 'LOGCONS-04 L-CONSISTENCY-04: журнал основного прогона: имя по схеме, UTF-8 без BOM, только CRLF, без NUL; в инструкции 8 одинаковых trap и одно имя журнала' {
  $b = [IO.File]::ReadAllBytes($global:MAIN_LOG); $t = [Text.Encoding]::UTF8.GetString($b)
  $bom = ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF); $lf = ([regex]::Matches($t, "(?<!`r)`n")).Count; $nul = $t.Contains([char]0)
  $traps = @([regex]::Matches($md74, '(?m)^  trap \{.*\}$') | ForEach-Object { $_.Value } | Sort-Object -Unique)
  $nt = ([regex]::Matches($md74, '(?m)^  trap \{')).Count
  $names = @([regex]::Matches(($b74 -join "`n"), "install_log_[^'`"\s\)]*") | ForEach-Object { $_.Value } | Sort-Object -Unique)   # только код блоков
  S "    $([IO.Path]::GetFileName($MAIN_LOG)) | BOM $bom | одиночных LF $lf | NUL $nul | trap: $nt, разных $($traps.Count) | имена в инструкции: $($names -join ', ')"
  Need ([IO.Path]::GetFileName($MAIN_LOG) -match '^install_log_\d{4}-\d\d-\d\d_\d{6}\.txt$' -and -not $bom -and $lf -eq 0 -and -not $nul -and $nt -eq 8 -and $traps.Count -eq 1 -and @($names | Where-Object { $_ -like '*STOP*' }).Count -eq 0) 'схема нарушена' } $false '' 'R74'

# ======== WINHTTP и ADVPROXY ========
WT 'WINHTTP-01 API WinHTTP: пользователь ok/none, по умолчанию тип 1 (напрямую), строки освобождены (вызов 2000 раз, рост памяти процесса < 8 МБ)' {
  $p0 = [Diagnostics.Process]::GetCurrentProcess().PrivateMemorySize64
  for ($i = 0; $i -lt 2000; $i++) { $u = [FiReg74]::WinHttpUser(); $d = [FiReg74]::WinHttpDefault() }
  [GC]::Collect(); $p1 = [Diagnostics.Process]::GetCurrentProcess().PrivateMemorySize64
  S "    пользователь $($u -join ' | '); по умолчанию $($d -join ' | '); память +$([int](($p1 - $p0) / 1KB)) КБ"
  Need ($u[0] -in 'ok', 'none' -and $d[0] -eq '1' -and $d[1] -eq '' -and ($p1 - $p0) -lt 8MB) 'не то' } $false '' 'R74'
WT 'WINHTTP-02 журнал шага 0 основного прогона: строка прокси 7.4 с ответом API (пользователь ok/none, тип доступа 1) и advproxy' {
  $l = @(Get-Content -Encoding UTF8 -LiteralPath $global:MAIN_LOG | Where-Object { $_ -like '*прокси: прочитано ключей*' })[0]
  S "    $l"; Need ($l -match 'прочитано ключей \d+ \(64 и 32 бит\).*WinHTTP API: пользователь (ok|none).*по умолчанию тип доступа 1.*advproxy: ProxyIsEnabled False') 'нет строки' } $false '' 'R74'
if ($ADM) {
  $NS = [IO.Path]::Combine([Environment]::GetFolderPath('System'), 'netsh.exe')
  try {
    $o = Quiet74 { (& $NS winhttp set proxy proxy-server="127.0.0.1:9" 2>&1) -join ' ' }; D74 "netsh winhttp set proxy: $LASTEXITCODE $o"
    WT 'WINHTTP-03 netsh winhttp set proxy (администратор) -> WinHttpGetDefaultProxyConfiguration тип 3 -> СТОП «тип 3 (NAMED_PROXY)»' { Assert-NetEnv } $true 'тип 3 (NAMED_PROXY) 127.0.0.1:9' 'R74'
  } finally { $o = Quiet74 { (& $NS winhttp reset proxy 2>&1) -join ' ' }; D74 "netsh winhttp reset proxy: $LASTEXITCODE $o" }
  WT 'WINHTTP-04 после netsh winhttp reset proxy -> Assert-NetEnv OK' { Assert-NetEnv } $false '' 'R74'
}
$H = "Current WinHTTP advanced proxy settings:`n`n"
$AP = [ordered]@{
  'ADVPROXY-01 нормальный ответ (WPAD)' = @($false, ($H + '{ "ProxyIsEnabled": false, "AutoConfigIsEnabled": false, "AutoDetect": true, "PerUserProxySettings": true }'), '')
  'ADVPROXY-02 ручной прокси машины' = @($false, ($H + '{ "ProxyIsEnabled": true, "Proxy": "127.0.0.1:9", "AutoConfigIsEnabled": false, "AutoDetect": false, "PerUserProxySettings": false }'), '')
  'ADVPROXY-03 заголовок на другом языке' = @($false, ("Текущие параметры прокси:`n" + '{ "ProxyIsEnabled": false, "AutoConfigIsEnabled": true, "AutoconfigUrl": "http://x/p.pac", "AutoDetect": false, "PerUserProxySettings": true }'), '')
  'ADVPROXY-04 пустой вывод' = @($true, '', 'пустой вывод')
  'ADVPROXY-05 нет JSON' = @($true, 'Error: something', 'нет JSON')
  'ADVPROXY-06 два объекта' = @($true, ($H + '{ "ProxyIsEnabled": false } { "AutoDetect": true }'), 'второй объект')
  'ADVPROXY-07 вложенный объект' = @($true, ($H + '{ "ProxyIsEnabled": false, "X": { "a": 1 }, "AutoConfigIsEnabled": false, "AutoDetect": true, "PerUserProxySettings": true }'), 'вложенный')
  'ADVPROXY-08 нет обязательного поля' = @($true, ($H + '{ "ProxyIsEnabled": false, "AutoConfigIsEnabled": false, "AutoDetect": true }'), 'нет обязательного поля PerUserProxySettings')
  'ADVPROXY-09 строка вместо true/false' = @($true, ($H + '{ "ProxyIsEnabled": "false", "AutoConfigIsEnabled": false, "AutoDetect": true, "PerUserProxySettings": true }'), 'не true/false')
  'ADVPROXY-10 число вместо true/false' = @($true, ($H + '{ "ProxyIsEnabled": 0, "AutoConfigIsEnabled": false, "AutoDetect": true, "PerUserProxySettings": true }'), 'не true/false')
  'ADVPROXY-11 незнакомое поле' = @($true, ($H + '{ "ProxyIsEnabled": false, "AutoConfigIsEnabled": false, "AutoDetect": true, "PerUserProxySettings": true, "ProxyScript": "x" }'), 'незнакомое поле')
  'ADVPROXY-12 поле дважды' = @($true, ($H + '{ "ProxyIsEnabled": false, "ProxyIsEnabled": true, "AutoConfigIsEnabled": false, "AutoDetect": true, "PerUserProxySettings": true }'), 'дважды')
  'ADVPROXY-13 другой регистр имени поля' = @($true, ($H + '{ "proxyIsEnabled": false, "AutoConfigIsEnabled": false, "AutoDetect": true, "PerUserProxySettings": true }'), 'незнакомое поле')
  'ADVPROXY-14 адрес прокси при выключенном прокси (так отвечает настоящая Windows: адрес остаётся после выключения; не используется, только в лог)' = @($false, ($H + '{ "ProxyIsEnabled": false, "Proxy": "1.2.3.4:8080", "AutoConfigIsEnabled": false, "AutoconfigUrl": "http://127.0.0.1:9/wpad.dat", "AutoDetect": true, "PerUserProxySettings": true }'), '')
  'ADVPROXY-15 испорченный JSON' = @($true, ($H + '{ "ProxyIsEnabled": false, "AutoConfigIsEnabled": false, "AutoDetect": tru, "PerUserProxySettings": true }'), 'не разбирается')
  'ADVPROXY-16 адрес прокси числом' = @($true, ($H + '{ "ProxyIsEnabled": true, "Proxy": 8080, "AutoConfigIsEnabled": false, "AutoDetect": true, "PerUserProxySettings": true }'), 'не строка')
}
foreach ($k in $AP.Keys) { $c = $AP[$k]; WT "$k -> $(if ($c[0]) { 'СТОП' } else { 'разобран' })" { $null = Parse-AdvProxy $c[1] } $c[0] $c[2] 'R74' }
WT 'ADVPROXY-17 настоящий netsh этого компьютера: вывод разбирается строго (4 обязательных поля true/false)' {
  $r = Parse-AdvProxy (@(RunOut $NETSHEXE winhttp show advproxy) -join "`n"); S "    $(@($r.Keys | Sort-Object | ForEach-Object { "$_=$($r[$_])" }) -join ' ')" } $false '' 'R74'
$ns0 = $global:NETSHEXE
try {
  $global:NETSHEXE = 'C:\Windows\System32\wt74_no_such_netsh.exe'
  WT 'ADVPROXY-18 netsh.exe нет по пути -> Assert-NetEnv СТОП «advproxy: проверить не удалось»' { Assert-NetEnv } $true 'netsh winhttp show advproxy: проверить не удалось' 'R74'
} finally { $global:NETSHEXE = $ns0 }

# ======== CERT: цепочки подписей и хранилища сертификатов ========
WT 'CERT-01 netsh.exe: подпись каталога Windows, цепочка до Microsoft Root Certificate Authority 2010 (подтверждение отпечатка 3B1EFD3A…)' { $null = Assert-Signed $NETSHEXE '^CN=Microsoft Windows,' 'netsh.exe (CERT-01)' $ROOTS_WINDOWS 'Catalog' } $false '' 'R74'
WT 'CERT-02 лаунчер py и Python 3.12.10: подпись PSF до разрешённого корня PSF' {
  $null = Assert-Signed $PYL '^CN=Python Software Foundation,' 'py (CERT-02)' $ROOTS_PSF; $null = Assert-Signed $CHKPY '^CN=Python Software Foundation,' 'Python 3.12.10 (CERT-02)' $ROOTS_PSF } $false '' 'R74'
WT 'CERT-03 python.exe 3.14.11 из основного прогона: подпись PSF, корень Microsoft Identity Verification Root CA 2020' { $null = Assert-Signed $PYEXE '^CN=Python Software Foundation,' 'python.exe 3.14.11 (CERT-03)' @($ROOT_MSIDV2020) } $false '' 'R74'
WT 'CERT-04 node.exe с чужим списком корней (только DigiCert) -> СТОП «корень цепочки … не из разрешённых»' { $null = Assert-Signed $NODEEXE '^CN=OpenJS Foundation, O=OpenJS Foundation,' 'node.exe (CERT-04)' @($ROOT_DIGICERTG4) } $true 'не из разрешённых' 'R74'
WT 'CERT-05 netsh.exe с ожидаемым типом Authenticode (а подпись каталожная) -> СТОП «тип подписи»' { $null = Assert-Signed $NETSHEXE '^CN=Microsoft Windows,' 'netsh.exe (CERT-05)' $ROOTS_WINDOWS 'Authenticode' } $true 'тип подписи Catalog' 'R74'
WT 'CERT-06 пустой список корней -> СТОП' { $null = Assert-Signed $NODEEXE '^CN=OpenJS' 'node.exe (CERT-06)' @() } $true 'не задан список' 'R74'
WT 'CERT-07 CertState: два снимка подряд совпадают; строки CERT|…|SHA-1|SHA-256|субъект или CERTSTORE|…|MISSING' {
  $a = @((CertState)); $b = @((CertState)); $d = @(Compare-Object $a $b -CaseSensitive)
  $bad = @($a | Where-Object { $_ -notmatch '^(CERT\|(CurrentUser|LocalMachine)\|\w+\|[0-9A-F]{40}\|[0-9a-f]{64}\|[^|]*|CERTSTORE\|(CurrentUser|LocalMachine)\|\w+\|MISSING)$' })
  D74 "сертификаты: строк $($a.Count); по хранилищам: $(@($a | ForEach-Object { ($_ -split '\|')[1..2] -join '\' } | Group-Object | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ')"
  Need ($d.Count -eq 0 -and $bad.Count -eq 0 -and $a.Count -gt 10) "различий $($d.Count), неформатных $($bad.Count)" } $false '' 'R74'
$cert = New-SelfSignedCertificate -Subject 'CN=wt74 test CA' -CertStoreLocation 'Cert:\CurrentUser\My' -KeyUsage CertSign -NotAfter (Get-Date).AddDays(1)
# New-SelfSignedCertificate кладёт копию и в CurrentUser\CA (промежуточные ЦС): убираем её до снимка «до» (прогон 41: CERT-08 не видел добавления)
$st = New-Object System.Security.Cryptography.X509Certificates.X509Store('CA', 'CurrentUser'); $st.Open('ReadWrite')
$inCA = @($st.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }).Count; $st.Remove($cert); $st.Close()
D74 "сертификат wt74 после New-SelfSignedCertificate в CurrentUser\CA: $inCA (убран перед снимком)"
$c0 = @((CertState))
$st = New-Object System.Security.Cryptography.X509Certificates.X509Store('CA', 'CurrentUser'); $st.Open('ReadWrite'); $st.Add($cert); $st.Close()
try {
  WT 'CERT-08 сертификат добавлен в CurrentUser\CA -> Compare-Lines хранилищ СТОП (так же, как в шагах 4 и 7)' { Compare-Lines $c0 @((CertState)) $null $null 'хранилища сертификатов' } $true 'хранилища сертификатов изменилось' 'R74'
} finally { $st = New-Object System.Security.Cryptography.X509Certificates.X509Store('CA', 'CurrentUser'); $st.Open('ReadWrite'); $st.Remove($cert); $st.Close() }
WT 'CERT-09 после удаления сертификата -> хранилища как до теста (OK)' { Compare-Lines $c0 @((CertState)) $null $null 'хранилища сертификатов' } $false '' 'R74'
if ($ADM) {
  $st = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine'); $st.Open('ReadWrite'); $st.Add($cert); $st.Close()
  try { WT 'CERT-10 (администратор) сертификат добавлен в LocalMachine\Root -> СТОП' { Compare-Lines $c0 @((CertState)) $null $null 'хранилища сертификатов' } $true 'хранилища сертификатов изменилось' 'R74' }
  finally { $st = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine'); $st.Open('ReadWrite'); $st.Remove($cert); $st.Close() }
}
Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -Force -ErrorAction SilentlyContinue
WT 'CERT-11 основной прогон: сравнение хранилищ сертификатов в шагах 4 и 7 выполнено и изменений не было' {
  # Только основной прогон: до первой строки «ШАГ 7: OK». Повторные прогоны тестов отказов дописывают тот же журнал позже.
  $t = Get-Content -Raw -Encoding UTF8 -LiteralPath $global:MAIN_LOG; $e = $t.IndexOf('ШАГ 7: OK'); Need ($e -ge 0) 'нет ШАГ 7: OK'; $t = $t.Substring(0, $e + 9); $n = ([regex]::Matches($t, 'сертификаты: \d+ строк в снимке')).Count
  Need ($n -eq 1 -and $t -like '*ШАГ 7: OK*' -and $t -notlike '*хранилища сертификатов изменилось*') "снимков $n" } $false '' 'R74'

$n = @(Select-String -Path "$R\summary.txt" -Pattern '^R74 PASS').Count; $f = @(Select-String -Path "$R\summary.txt" -Pattern '^R74 FAIL').Count
S "ТЕСТЫ РЕДАКЦИИ 7.4: PASS $n, FAIL $f"
