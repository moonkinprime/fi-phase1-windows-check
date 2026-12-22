# Тесты редакции 7.4.1 на настоящей Windows (НЕ часть инструкции). Тег R741. ID = первое слово названия теста.
# Код инструкции берётся из INSTALL_CHECK.md как есть. Гонки воспроизводятся детерминированно: копия C# инструкции, где
# комментарии /*HOOK:точка:переменная*/ заменены вызовом делегата Hook (в работе инструкции это просто комментарии),
# класс переименован в FiReg741H; функции-обёртки берутся из текста инструкции с заменой [FiReg74] на [FiReg741H].
# В блоки шагов (TOCTOU) тестовый код вставляется перед найденной строкой инструкции (строка ищется точно, ровно 1 раз).
# «Как было» = тот же код из ci/proof/INSTALL_CHECK.rev74.md (редакция 7.4 без изменений, SHA-256 5d4dcfcf…).
# Строки «R741 DATA | …» = данные для отчёта, в счёт тестов не входят. Машинная сверка: ci/manifest741.json + ci/check_manifest741.py.
S "---- Тесты редакции 7.4.1 (REGRACE подключей, строгие типы DisplayName/ProductName, EnvRawLine одним дескриптором, TOCTOU входных файлов, CI-AUDIT)"
if (-not (Get-Command WT -ErrorAction SilentlyContinue) -or -not $global:MAIN_OK) { S 'R741 SKIP: основной прогон не дошёл до конца'; return }
$ADM = IsAdmin
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
function global:D741([string]$m) { S "R741 DATA | $m" }
function global:Msg741([scriptblock]$sb) { try { & $sb | Out-Null; return '' } catch { return "$_" } }
function global:Quiet741([scriptblock]$sb) { $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; try { & $sb } finally { $ErrorActionPreference = $old } }
function Blocks741([string]$md) { @([regex]::Matches($md, '(?s)```powershell\r?\n(.*?)```') | ForEach-Object { $_.Groups[1].Value }) }
function Cut741([string]$text, [string]$from, [string]$to) { $i = $text.IndexOf($from); if ($i -lt 0) { throw "нет фрагмента $from" }; $j = $text.IndexOf($to, $i + 1); if ($j -lt 0) { throw "нет конца фрагмента $to" }; $text.Substring($i, $j - $i) }
function Once741([string]$text, [string]$what) { $n = ([regex]::Matches($text, [regex]::Escape($what))).Count; if ($n -ne 1) { throw "строка инструкции «$what» встречается $n раз (нужно 1)" } }
$md741 = Get-Content -Raw -Encoding UTF8 "$PAYLOAD\INSTALL_CHECK.md"
$md74p = Get-Content -Raw -Encoding UTF8 "$PSScriptRoot\proof\INSTALL_CHECK.rev74.md"
$b741 = Blocks741 $md741; $b74p = Blocks741 $md74p
$os = Get-CimInstance Win32_OperatingSystem
$meta = if (Test-Path -LiteralPath "$PSScriptRoot\run_meta.txt") { ((Get-Content -Encoding UTF8 "$PSScriptRoot\run_meta.txt") | Where-Object { $_ }) -join ' ; ' } else { 'нет ci/run_meta.txt' }
$def = try { $ms = Get-MpComputerStatus -ErrorAction Stop; "realtime $($ms.RealTimeProtectionEnabled), on-access $($ms.OnAccessProtectionEnabled), IOAV $($ms.IoavProtectionEnabled), служба $($ms.AMServiceEnabled), режим $($ms.AMRunningMode)" } catch { "неизвестно ($($_.Exception.Message))" }
$excl = try { (@((Get-MpPreference -ErrorAction Stop).ExclusionPath) | Where-Object { $_ }) -join ',' } catch { "не прочитано ($($_.Exception.Message))" }
D741 ("RUN | ОС {0} {1} сборка {2} ProductType {3} | PS {4} | администратор {5} | Defender {6} | исключения Defender [{7}] | {8}" -f $os.Caption, $os.Version, $os.BuildNumber, $os.ProductType, $PSVersionTable.PSVersion, $ADM, $def, $excl, $meta)
S "  FiReg74: $([bool]('FiReg74' -as [type])); FiInput741: $([bool]('FiInput741' -as [type])); поле Hook в рабочем классе: $([bool]([FiReg74].GetField('Hook')))"

# ---- вспомогательные типы тестов
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WtReg741 {
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegCreateKeyExW(IntPtr h, string sub, int reserved, string cls, int opt, int sam, IntPtr sa, out IntPtr res, out int disp);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegOpenKeyExW(IntPtr h, string sub, int opt, int sam, out IntPtr res);
  [StructLayout(LayoutKind.Sequential)] struct US { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
  [DllImport("ntdll.dll")] static extern int NtSetValueKey(IntPtr key, ref US name, int titleIndex, int type, byte[] data, int len);
  [DllImport("ntdll.dll")] static extern int RtlNtStatusToDosError(int status);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegDeleteValueW(IntPtr h, string name);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegDeleteKeyExW(IntPtr h, string sub, int sam, int reserved);
  [DllImport("advapi32.dll")] static extern int RegCloseKey(IntPtr h);
  static IntPtr Root(string r) { return new IntPtr(unchecked((int)(r == "HKLM" ? 0x80000002 : 0x80000001))); }
  static int V(int view) { return view == 32 ? 0x0200 : 0x0100; }
  public static int SetRaw(string root, string sub, int view, string name, int type, byte[] data) {
    IntPtr k; int d; int c = RegCreateKeyExW(Root(root), sub, 0, null, 0, 0x20006 | V(view), IntPtr.Zero, out k, out d);
    if (c != 0) return c;
    US u = new US(); if (name == null) name = ""; u.Length = (ushort)(name.Length * 2); u.MaximumLength = (ushort)(name.Length * 2 + 2); u.Buffer = Marshal.StringToHGlobalUni(name);
    try { int st = NtSetValueKey(k, ref u, 0, type, data, data.Length); return st == 0 ? 0 : RtlNtStatusToDosError(st); } finally { Marshal.FreeHGlobal(u.Buffer); RegCloseKey(k); }
  }
  public static int DelValue(string root, string sub, int view, string name) {
    IntPtr k; int c = RegOpenKeyExW(Root(root), sub, 0, 0x20006 | V(view), out k); if (c != 0) return c;
    try { return RegDeleteValueW(k, name); } finally { RegCloseKey(k); }
  }
  public static int DelKey(string root, string sub, int view) { return RegDeleteKeyExW(Root(root), sub, V(view), 0); }
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegQueryInfoKeyW(IntPtr h, IntPtr c, IntPtr cl, IntPtr r, out int sk, IntPtr msk, IntPtr mc, out int vc, IntPtr mvn, IntPtr mvl, IntPtr sd, out long lw);
  // Для отчёта: сколько раз из n время записи ключа НЕ изменилось при правке значения сразу после предыдущей правки
  public static int StampSame(string sub, int n) {
    IntPtr k; int d; int c = RegCreateKeyExW(Root("HKCU"), sub, 0, null, 0, 0x20006 | 0x20019 | V(64), IntPtr.Zero, out k, out d); if (c != 0) return -c;
    int same = 0;
    try {
      for (int i = 0; i < n; i++) {
        US u = new US(); string name = "v"; u.Length = 2; u.MaximumLength = 4; u.Buffer = Marshal.StringToHGlobalUni(name);
        try {
          int sk, vc; long a, b;
          NtSetValueKey(k, ref u, 0, 4, BitConverter.GetBytes(i), 4); RegQueryInfoKeyW(k, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sk, IntPtr.Zero, IntPtr.Zero, out vc, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out a);
          NtSetValueKey(k, ref u, 0, 4, BitConverter.GetBytes(i + 1000000), 4); RegQueryInfoKeyW(k, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sk, IntPtr.Zero, IntPtr.Zero, out vc, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out b);
          if (a == b) same++;
        } finally { Marshal.FreeHGlobal(u.Buffer); }
      }
    } finally { RegCloseKey(k); }
    return same;
  }
}
public static class WtIn741 {
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateFileW(string p, uint acc, uint share, IntPtr sa, uint disp, uint flags, IntPtr t);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
  public static bool Close(IntPtr h) { return CloseHandle(h); }
  // те же флаги, что у FiInput741.Lock (только для имитации обхода в тесте)
  public static IntPtr OpenLike(string p) { IntPtr h = CreateFileW(p, 0x80000000, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero); if (h == new IntPtr(-1)) throw new Exception("OpenLike " + p + ": код " + Marshal.GetLastWin32Error()); return h; }
}
'@
function global:Str741([string]$t) { [Text.Encoding]::Unicode.GetBytes($t) }
function global:SetRaw741([string]$hive, [string]$sub, [int]$view, [string]$name, [int]$type, [byte[]]$data) { $c = [WtReg741]::SetRaw($hive, $sub, $view, $name, $type, $data); if ($c -ne 0) { throw "тест: запись $hive\$sub [$name] ($view-бит): код $c" } }
function global:SetSz741([string]$hive, [string]$sub, [int]$view, [string]$name, [string]$text) { SetRaw741 $hive $sub $view $name 1 (Str741 "$text`0") }
function global:Base741([string]$hive, [int]$view) { [Microsoft.Win32.RegistryKey]::OpenBaseKey($(if ($hive -eq 'HKLM') { 'LocalMachine' } else { 'CurrentUser' }), $(if ($view -eq 32) { 'Registry32' } else { 'Registry64' })) }
function global:DelTree741([string]$hive, [int]$view, [string]$sub) { $b = Base741 $hive $view; try { if ($null -ne $b.OpenSubKey($sub)) { $b.DeleteSubKeyTree($sub) } } finally { $b.Close() } }
function global:KeyExists741([string]$hive, [int]$view, [string]$sub) { $b = Base741 $hive $view; try { $k = $b.OpenSubKey($sub); if ($k) { $k.Close(); $true } else { $false } } finally { $b.Close() } }
function global:Full741([string]$hive, [string]$sub) { $(if ($hive -eq 'HKLM') { 'HKEY_LOCAL_MACHINE' } else { 'HKEY_CURRENT_USER' }) + '\' + $sub }

# ---- копия C# инструкции с точками внедрения (класс FiReg741H)
$src741 = [regex]::Match($b741[0], "(?s)Add-Type -TypeDefinition @'\r?\n(.*?)\r?\n'@").Groups[1].Value
$hk = @([regex]::Matches($src741, '/\*HOOK:([A-Za-z.]+):(\w+)\*/') | ForEach-Object { $_.Groups[1].Value })
D741 "точки внедрения в C# инструкции ($($hk.Count)): $($hk -join ', ')"
$hsrc = [regex]::Replace($src741, '/\*HOOK:([A-Za-z.]+):(\w+)\*/', 'if (Hook != null) Hook("$1", $2);')
$hsrc = $hsrc.Replace('public static class FiReg74 {', "public static class FiReg741H {`n  public static Action<string, string> Hook;").Replace('FiRegError', 'FiRegErrorH').Replace('FiRegRaw', 'FiRegRawH').Replace('FiInput741', 'FiInput741H')
if (-not ('FiReg741H' -as [type])) { Add-Type -TypeDefinition $hsrc }
$diffLines = @(Compare-Object @($src741 -split "`n") @($hsrc -split "`n") | Where-Object { $_.SideIndicator -eq '<=' })
D741 "копия FiReg741H: строк C# инструкции, отличающихся в копии: $($diffLines.Count) (только строки с /*HOOK*/, объявления классов и имена типов)"
$wrapSeg = Cut741 $b741[0] '  function global:RegSubKeysStrict(' '  # ---- rev7.4.1: входные файлы'
$prodSeg = Cut741 $b741[0] '  function global:ProductList {' '  $global:PROD_ADD_OK'
$findSeg = Cut741 $b741[0] '  function global:Py314Texts(' "`n  # rev7.6: установщика нет, поэтому в реестре"
function global:Use-Hooked741 { foreach ($t in $wrapSeg, $prodSeg, $findSeg) { Invoke-Expression ($t.Replace('[FiReg74]', '[FiReg741H]')) } }
function global:Use-Real741 { foreach ($t in $wrapSeg, $prodSeg, $findSeg) { Invoke-Expression $t }; [FiReg741H]::Hook = $null
  if ("${function:RegSubKeysRaw}${function:EnvRawLine}${function:ProductList}" -like '*FiReg741H*') { throw 'функции инструкции не восстановлены' } }
$global:H741 = @{ point = ''; match = ''; mode = ''; fired = 0; calls = 0; code = 0 }
function global:Arm741([string]$point, [string]$match, [string]$mode, [string]$hive = '', [string]$sub = '', [int]$view = 64, [string]$name = '', [int]$type = 1, [byte[]]$bytes = $null) {
  $global:H741 = @{ point = $point; match = $match; mode = $mode; hive = $hive; sub = $sub; view = $view; name = $name; type = $type; bytes = $bytes; fired = 0; calls = 0; code = 0 }
  [FiReg741H]::Hook = [Action[string, string]]{ param($pt, $w)
    $h = $global:H741; $h.calls++
    if ($h.fired -eq 0 -and $h.point -and $pt -ceq $h.point -and $w -like $h.match) {
      $h.fired = 1
      if ($h.mode -eq 'change') { $h.code = [WtReg741]::SetRaw($h.hive, $h.sub, $h.view, $h.name, $h.type, $h.bytes) }
      elseif ($h.mode -eq 'delete') { $h.code = [WtReg741]::DelValue($h.hive, $h.sub, $h.view, $h.name) }
    } }
}
function global:Disarm741 { [FiReg741H]::Hook = $null }

# ======== REGRACE: подключ меняется во время чтения (дефект 1) ========
$U = 'Software\Microsoft\Windows\CurrentVersion\Uninstall'; $UL = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$IP = 'Software\Microsoft\Installer\Products'; $IPL = 'SOFTWARE\Classes\Installer\Products'
$G741 = '{7A4E0C11-741A-4B4B-9D74-000000000741}'; $CL741 = "Software\Classes\CLSID\$G741"
$PK741 = '00000000000000000000000000F7410A'   # имя ключа как у упакованного кода продукта MSI (32 знака)
$hadU = KeyExists741 'HKCU' 64 $U; $hadInst = KeyExists741 'HKCU' 64 'Software\Microsoft\Installer'
D741 "до тестов: HKCU\$U есть: $hadU; HKCU\Software\Microsoft\Installer есть: $hadInst"
function global:RS741([string]$hive, [string]$parent, [int]$view, [string]$val) { [scriptblock]::Create("`$null = RegSubKeysRaw '${hive}:\$parent' @('$val') $view") }
$global:READFIND741 = { $f = @(Find-Python314); $x = @($f | Where-Object { $_ -like '*во время чтения*' }); if ($x.Count) { throw "СТОП (находка Find-Python314): $($x[0])" } }
$global:READPROD741 = { $null = ProductList }
function global:Race741([hashtable]$c) {
  $sub = if ($c.child) { "$($c.parent)\$($c.child)" } else { $c.parent }   # без child = значение прямо в ключе (Environment): удаляется только значение
  $m0 = if ($c.match) { $c.match } else { '*\' + $c.child }
  SetSz741 $c.hive $sub $c.view $c.val 'Wt741 Race Program 1.0'
  if ($c.val -eq 'DisplayName') { SetSz741 $c.hive $sub $c.view 'DisplayVersion' '1.0' }
  # Запись уже существовала до начала чтения (как у настоящей программы): пауза 40 мс, чтобы время записи ключа при
  # правке во время чтения отличалось от времени создания (diag741b: правка в пределах ~2 мс время записи не меняет).
  # REGRACE-13 проверяет правку БЕЗ паузы: её ловит только повторное чтение байтов.
  if (-not $c.nosleep) { Start-Sleep -Milliseconds 40 }
  Arm741 $c.point $m0 $c.mode $c.hive $sub $c.view $c.val 1 (Str741 "Wt741 Race Program 2.0`0")
  $m = ''
  try { $m = Msg741 $c.read } finally { $fired = $global:H741.fired; $code = $global:H741.code; Disarm741; if ($c.child) { DelTree741 $c.hive $c.view $sub } else { $null = [WtReg741]::DelValue($c.hive, $sub, $c.view, $c.val) } }
  $want = if ($c.want) { $c.want } else { '*во время чтения*' }
  $ok = ($fired -eq 1 -and $code -eq 0 -and $m -like $want)
  $mm = if ($m) { $m.Substring(0, [Math]::Min(230, $m.Length)) } else { 'OK (без СТОП)' }
  S "    [$($c.label)] $($c.hive) $($c.view)-бит, точка $($c.point), $($c.mode): сработала $fired (код $code); итог: $mm -> $(if ($ok) { 'как ожидалось' } else { 'НЕ КАК ОЖИДАЛОСЬ' })"
  return $ok
}
function global:Cases741([object[]]$cases, [string]$what) {
  $bad = @($cases | Where-Object { -not (Race741 $_) })
  if ($bad.Count) { throw "не остановились как ожидалось: $(@($bad | ForEach-Object { $_.label }) -join ', ')" }
  throw "СТОП: все $($cases.Count) случаев ($what) остановлены «во время чтения»"
}
function global:Std741([string]$label, [string]$hive, [string]$parent, [string]$child, [int]$view, [string]$val, [string]$point, [string]$mode, [scriptblock]$read, [string]$match = '') {
  @{ label = $label; hive = $hive; parent = $parent; child = $child; view = $view; val = $val; point = $point; mode = $mode; read = $read; match = $match }
}
Use-Hooked741
try {
  WT 'REGRACE-08 DisplayName меняется между первым штампом подключа и чтением: RegSubKeysRaw (HKCU 64 и 32, CLSID только в 32-бит), настоящие ProductList и Find-Python314 -> СТОП «во время чтения»' {
    Cases741 @(
      (Std741 'RegSubKeysRaw' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.child.stamped' 'change' (RS741 'HKCU' $U 64 'DisplayName')),
      (Std741 'RegSubKeysRaw' 'HKCU' $U 'wt741_race' 32 'DisplayName' 'SubKeys.child.stamped' 'change' (RS741 'HKCU' $U 32 'DisplayName')),
      (Std741 'RegSubKeysRaw CLSID' 'HKCU' $CL741 'race32' 32 'DisplayName' 'SubKeys.child.stamped' 'change' (RS741 'HKCU' $CL741 32 'DisplayName')),
      (Std741 'ProductList' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.child.stamped' 'change' $READPROD741),
      (Std741 'Find-Python314' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.child.stamped' 'change' $READFIND741)) 'DisplayName' } $true 'все 5 случаев' 'R741'
  WT 'REGRACE-09 ProductName меняется во время чтения: RegSubKeysRaw HKCU Installer\Products (64 и 32), CLSID 32-бит, настоящие ProductList и Find-Python314 -> СТОП' {
    Cases741 @(
      (Std741 'RegSubKeysRaw' 'HKCU' $IP $PK741 64 'ProductName' 'SubKeys.child.stamped' 'change' (RS741 'HKCU' $IP 64 'ProductName')),
      (Std741 'RegSubKeysRaw' 'HKCU' $IP $PK741 32 'ProductName' 'SubKeys.child.stamped' 'change' (RS741 'HKCU' $IP 32 'ProductName')),
      (Std741 'RegSubKeysRaw CLSID' 'HKCU' $CL741 'race32' 32 'ProductName' 'SubKeys.child.stamped' 'change' (RS741 'HKCU' $CL741 32 'ProductName')),
      (Std741 'ProductList' 'HKCU' $IP $PK741 64 'ProductName' 'SubKeys.child.stamped' 'change' $READPROD741),
      (Std741 'Find-Python314' 'HKCU' $IP $PK741 64 'ProductName' 'SubKeys.child.stamped' 'change' $READFIND741)) 'ProductName' } $true 'все 5 случаев' 'R741'
  WT 'REGRACE-10 значение удалено после штампа подключа, до чтения: RegSubKeysRaw (HKCU 64/32, CLSID 32), RegSubKeysStrict, RegValuesStrict, ProductList, Find-Python314 -> СТОП, а не «значения нет»' {
    Cases741 @(
      (Std741 'RegSubKeysRaw' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.child.stamped' 'delete' (RS741 'HKCU' $U 64 'DisplayName')),
      (Std741 'RegSubKeysRaw' 'HKCU' $U 'wt741_race' 32 'DisplayName' 'SubKeys.child.stamped' 'delete' (RS741 'HKCU' $U 32 'DisplayName')),
      (Std741 'RegSubKeysRaw CLSID' 'HKCU' $CL741 'race32' 32 'DisplayName' 'SubKeys.child.stamped' 'delete' (RS741 'HKCU' $CL741 32 'DisplayName')),
      (Std741 'RegSubKeysStrict' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.child.stamped' 'delete' ([scriptblock]::Create("`$null = RegSubKeysStrict 'HKCU:\$U' @('DisplayName') 64"))),
      (Std741 'RegValuesStrict' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'Values.stamped' 'delete' ([scriptblock]::Create("`$null = RegValuesStrict 'HKCU:\$U\wt741_race' @('DisplayName') 64"))),
      (Std741 'RegValuesStrict CLSID' 'HKCU' $CL741 'race32' 32 'DisplayName' 'Values.stamped' 'delete' ([scriptblock]::Create("`$null = RegValuesStrict 'HKCU:\$CL741\race32' @('DisplayName') 32"))),
      (Std741 'ProductList' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.child.stamped' 'delete' $READPROD741),
      (Std741 'Find-Python314' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.child.stamped' 'delete' $READFIND741)) 'удаление' } $true 'все 8 случаев' 'R741'
  # Для отчёта: удаление ДО первого штампа подключа (сразу после перечисления родителя) = состояние на момент чтения, не гонка
  $c = Std741 'RegSubKeysRaw' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.listed' 'delete' ([scriptblock]::Create("`$global:LISTED741 = @(RegSubKeysRaw 'HKCU:\$U' @('DisplayName') 64)")) '*\Uninstall'
  $c.want = ''; $null = Race741 $c
  $e = @($global:LISTED741 | Where-Object { $_['Child'] -eq 'wt741_race' })
  D741 "удаление DisplayName до первого RegQueryInfoKey подключа: прочитано без СТОП, DisplayName = $(if ($e.Count -and $null -eq $e[0]['DisplayName']) { 'нет значения (согласованное состояние на момент чтения)' } else { "? ($($e.Count))" })"
  WT 'REGRACE-11 значение меняется ПОСЛЕ своего чтения, до конца проверки: перед вторым штампом подключа, после чтения всех подключей (повторный штамп тех же дескрипторов), RegValuesStrict, RegTreeStrict (оба места) -> СТОП' {
    $null = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\wt741tree')
    try {
      for ($i = 0; $i -lt 5; $i++) { SetSz741 'HKCU' "Software\wt741tree\k$i" 64 'v' "x$i" }
      Cases741 @(
        (Std741 'RegSubKeysRaw' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.child.read' 'change' (RS741 'HKCU' $U 64 'DisplayName')),
        (Std741 'RegSubKeysRaw' 'HKCU' $U 'wt741_race' 32 'DisplayName' 'SubKeys.child.read' 'change' (RS741 'HKCU' $U 32 'DisplayName')),
        (Std741 'RegSubKeysRaw CLSID' 'HKCU' $CL741 'race32' 32 'DisplayName' 'SubKeys.child.read' 'change' (RS741 'HKCU' $CL741 32 'DisplayName')),
        (Std741 'RegSubKeysRaw' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.children.done' 'change' (RS741 'HKCU' $U 64 'DisplayName') ('*\' + $U.Split('\')[-1])),
        (Std741 'RegSubKeysRaw CLSID' 'HKCU' $CL741 'race32' 32 'DisplayName' 'SubKeys.children.done' 'change' (RS741 'HKCU' $CL741 32 'DisplayName') ('*\' + $G741)),
        (Std741 'ProductList' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.children.done' 'change' $READPROD741 ('HKEY_CURRENT_USER\*\Uninstall')),
        (Std741 'Find-Python314' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.child.read' 'change' $READFIND741),
        (Std741 'RegValuesStrict' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'Values.read' 'change' ([scriptblock]::Create("`$null = RegValuesStrict 'HKCU:\$U\wt741_race' @('DisplayName') 64"))),
        (Std741 'RegTreeStrict (Tree.read)' 'HKCU' 'Software\wt741tree' 'k3' 64 'v' 'Tree.read' 'change' ([scriptblock]::Create("`$null = RegTreeStrict 'HKCU:\Software\wt741tree' 64"))),
        (Std741 'RegTreeStrict (Tree.walked)' 'HKCU' 'Software\wt741tree' 'k1' 64 'v' 'Tree.walked' 'change' ([scriptblock]::Create("`$null = RegTreeStrict 'HKCU:\Software\wt741tree' 64")) '*')) 'изменение после чтения'
    } finally { DelTree741 'HKCU' 64 'Software\wt741tree' } } $true 'все 10 случаев' 'R741'
  if ($ADM) {
    WT 'REGRACE-08M (администратор) HKLM Uninstall: DisplayName меняется во время чтения, 64 и 32 бит (WOW6432Node), ProductList, Find-Python314 -> СТОП' {
      Cases741 @(
        (Std741 'RegSubKeysRaw' 'HKLM' $UL 'wt741_race' 64 'DisplayName' 'SubKeys.child.stamped' 'change' (RS741 'HKLM' $UL 64 'DisplayName')),
        (Std741 'RegSubKeysRaw' 'HKLM' $UL 'wt741_race' 32 'DisplayName' 'SubKeys.child.stamped' 'change' (RS741 'HKLM' $UL 32 'DisplayName')),
        (Std741 'ProductList' 'HKLM' $UL 'wt741_race' 32 'DisplayName' 'SubKeys.child.stamped' 'change' $READPROD741),
        (Std741 'Find-Python314' 'HKLM' $UL 'wt741_race' 64 'DisplayName' 'SubKeys.child.stamped' 'change' $READFIND741)) 'HKLM DisplayName' } $true 'все 4 случаев' 'R741'
    WT 'REGRACE-09M (администратор) HKLM\SOFTWARE\Classes\Installer\Products: ProductName меняется во время чтения, 64 и 32 бит, ProductList, Find-Python314 -> СТОП' {
      Cases741 @(
        (Std741 'RegSubKeysRaw' 'HKLM' $IPL $PK741 64 'ProductName' 'SubKeys.child.stamped' 'change' (RS741 'HKLM' $IPL 64 'ProductName')),
        (Std741 'RegSubKeysRaw' 'HKLM' $IPL $PK741 32 'ProductName' 'SubKeys.child.stamped' 'change' (RS741 'HKLM' $IPL 32 'ProductName')),
        (Std741 'ProductList' 'HKLM' $IPL $PK741 64 'ProductName' 'SubKeys.child.stamped' 'change' $READPROD741),
        (Std741 'Find-Python314' 'HKLM' $IPL $PK741 64 'ProductName' 'SubKeys.child.stamped' 'change' $READFIND741)) 'HKLM ProductName' } $true 'все 4 случаев' 'R741'
    WT 'REGRACE-10M (администратор) HKLM Uninstall: значение удалено после штампа подключа, 64 и 32 бит -> СТОП, а не «значения нет»' {
      Cases741 @(
        (Std741 'RegSubKeysRaw' 'HKLM' $UL 'wt741_race' 64 'DisplayName' 'SubKeys.child.stamped' 'delete' (RS741 'HKLM' $UL 64 'DisplayName')),
        (Std741 'RegSubKeysRaw' 'HKLM' $UL 'wt741_race' 32 'DisplayName' 'SubKeys.child.stamped' 'delete' (RS741 'HKLM' $UL 32 'DisplayName')),
        (Std741 'ProductList' 'HKLM' $UL 'wt741_race' 32 'DisplayName' 'SubKeys.child.stamped' 'delete' $READPROD741)) 'HKLM удаление' } $true 'все 3 случаев' 'R741'
    WT 'REGRACE-11M (администратор) HKLM Uninstall: изменение после чтения всех подключей (повторный штамп тех же дескрипторов), 64 и 32 бит -> СТОП' {
      Cases741 @(
        (Std741 'RegSubKeysRaw' 'HKLM' $UL 'wt741_race' 64 'DisplayName' 'SubKeys.children.done' 'change' (RS741 'HKLM' $UL 64 'DisplayName') 'HKEY_LOCAL_MACHINE\*\Uninstall'),
        (Std741 'RegSubKeysRaw' 'HKLM' $UL 'wt741_race' 32 'DisplayName' 'SubKeys.children.done' 'change' (RS741 'HKLM' $UL 32 'DisplayName') 'HKEY_LOCAL_MACHINE\*\Uninstall')) 'HKLM после чтения' } $true 'все 2 случаев' 'R741'
  }
  WT 'REGRACE-13 правка без паузы (время записи ключа не меняется в пределах ~2 мс): значение меняется сразу после создания, между чтением и проверкой: RegSubKeysRaw, RegValuesStrict, RegTreeStrict, EnvRawLine -> СТОП по повторному чтению байтов на том же дескрипторе' {
    $null = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\wt741tree')
    try {
      $cs = @(
        (Std741 'RegSubKeysRaw' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'SubKeys.child.read' 'change' (RS741 'HKCU' $U 64 'DisplayName')),
        (Std741 'RegValuesStrict' 'HKCU' $U 'wt741_race' 64 'DisplayName' 'Values.read' 'change' ([scriptblock]::Create("`$null = RegValuesStrict 'HKCU:\$U\wt741_race' @('DisplayName') 64"))),
        (Std741 'RegTreeStrict' 'HKCU' 'Software\wt741tree' 'k0' 64 'v' 'Tree.read' 'change' ([scriptblock]::Create("`$null = RegTreeStrict 'HKCU:\Software\wt741tree' 64"))),
        (Std741 'EnvRawLine' 'HKCU' 'Environment' '' 64 'WT741R13' 'EnvRaw.read' 'change' ([scriptblock]::Create("`$null = EnvRawLine 'WT741R13' 'User'")) '*\Environment'))
      foreach ($x in $cs) { $x.nosleep = $true }
      $cs[2].want = '*изменилось*'; $cs[0].want = '*изменилось*'; $cs[1].want = '*изменилось*'; $cs[3].want = '*изменилось*'
      Cases741 $cs 'правка без паузы'
    } finally { DelTree741 'HKCU' 64 'Software\wt741tree' } } $true 'все 4 случаев' 'R741'
  WT 'REGRACE-12 контроль: точки внедрения срабатывают, но ничего не меняют -> копия с точками даёт ровно тот же результат, что рабочий FiReg74 (RegSubKeysRaw, RegTreeStrict, ProductList, Find-Python314, EnvRawLine)' {
    SetSz741 'HKCU' "$U\wt741_ctl" 64 'DisplayName' 'Wt741 Control Program'
    try {
      Use-Real741
      $a1 = @((RegSubKeysRaw "HKCU:\$U" @('DisplayName', 'DisplayVersion') 64) | ForEach-Object { "$($_['Name'])|$(if ($_['DisplayName']) { "$($_['DisplayName'].Type):$([Convert]::ToBase64String($_['DisplayName'].Data))" })" })
      $p1 = @((ProductList)); $f1 = @(Find-Python314); $t1 = @((RegTreeStrict 'HKCU:\Software\Python' 64)); $e1 = EnvRawLine 'Path' 'User'
      Use-Hooked741; Arm741 'none' '*' 'none'
      $a2 = @((RegSubKeysRaw "HKCU:\$U" @('DisplayName', 'DisplayVersion') 64) | ForEach-Object { "$($_['Name'])|$(if ($_['DisplayName']) { "$($_['DisplayName'].Type):$([Convert]::ToBase64String($_['DisplayName'].Data))" })" })
      $p2 = @((ProductList)); $f2 = @(Find-Python314); $t2 = @((RegTreeStrict 'HKCU:\Software\Python' 64)); $e2 = EnvRawLine 'Path' 'User'
      $calls = $global:H741.calls; Disarm741
      $d = @((Compare-Object $a1 $a2 -CaseSensitive), (Compare-Object $p1 $p2 -CaseSensitive), (Compare-Object $f1 $f2 -CaseSensitive), (Compare-Object $t1 $t2 -CaseSensitive) | Where-Object { $_ })
      S "    подключей $($a1.Count)/$($a2.Count), ProductList $($p1.Count)/$($p2.Count), находок $($f1.Count)/$($f2.Count), строк ветки $($t1.Count)/$($t2.Count), EnvRawLine равны: $($e1 -ceq $e2); вызовов точек внедрения: $calls; различий: $($d.Count)"
      Need ($d.Count -eq 0 -and $e1 -ceq $e2 -and $calls -gt 100 -and $a1.Count -ge 1) 'результаты различаются'
    } finally { Disarm741; DelTree741 'HKCU' 64 "$U\wt741_ctl" } } $false '' 'R741'
} finally {
  Use-Real741
  DelTree741 'HKCU' 64 $CL741; DelTree741 'HKCU' 32 $CL741
  if (-not $hadInst) { DelTree741 'HKCU' 64 'Software\Microsoft\Installer' } else { DelTree741 'HKCU' 64 "$IP\$PK741" }
  if (-not $hadU) { DelTree741 'HKCU' 64 $U }
}
# Доказательство: тот же сценарий в коде 7.4 (подключ не проверялся)
$s74 = [regex]::Match($b74p[0], "(?s)Add-Type -TypeDefinition @'\r?\n(.*?)\r?\n'@").Groups[1].Value
$anchor74 = 'IntPtr c = OpenChild(h, n, full, view); Exception cp = null;'
Once741 $s74 $anchor74
$s74h = $s74.Replace($anchor74, $anchor74 + ' if (Hook != null) Hook("SubKeys.child.stamped", cf);').Replace('public static class FiReg74 {', "public static class FiReg74pH {`n  public static Action<string, string> Hook;").Replace('FiRegError', 'FiRegErrorP').Replace('FiRegRaw', 'FiRegRawP')
if (-not ('FiReg74pH' -as [type])) { Add-Type -TypeDefinition $s74h }
WT 'P741-01 ДОКАЗАТЕЛЬСТВО: 7.4 SubKeys, то же удаление DisplayName после открытия подключа -> без СТОП, «значения нет»; то же изменение -> без СТОП, новое значение (смесь состояний)' {
  $out = @()
  foreach ($mode in 'delete', 'change') {
    SetSz741 'HKCU' "$U\wt741_p74" 64 'DisplayName' 'Wt741 Race Program 1.0'
    try {
      Arm741 'SubKeys.child.stamped' '*\wt741_p74' $mode 'HKCU' "$U\wt741_p74" 64 'DisplayName' 1 (Str741 "Wt741 Race Program 2.0`0")
      [FiReg74pH]::Hook = [FiReg741H]::Hook
      $r = @([FiReg74pH]::SubKeys('HKCU', $U, 64, [string[]]@('DisplayName')) | Where-Object { $_['Child'] -eq 'wt741_p74' })
      $out += "$mode -> DisplayName = $(if ($null -eq $r[0]['DisplayName']) { 'нет значения' } else { $r[0]['DisplayName'] }) (сработала $($global:H741.fired))"
    } finally { [FiReg74pH]::Hook = $null; Disarm741; DelTree741 'HKCU' 64 "$U\wt741_p74" }
  }
  S "    7.4: $($out -join ' | ')"
  Need ($out[0] -like 'delete -> DisplayName = нет значения (сработала 1)' -and $out[1] -like 'change -> DisplayName = Wt741 Race Program 2.0 (сработала 1)') 'не воспроизведено' } $false '' 'R741'
if (-not $hadU -and (KeyExists741 'HKCU' 64 $U)) { DelTree741 'HKCU' 64 $U }
# Для отчёта: шаг времени записи ключа на этой машине (почему одного штампа мало)
$same = [WtReg741]::StampSame('Software\wt741lw', 400); DelTree741 'HKCU' 64 'Software\wt741lw'
D741 "время записи ключа НЕ изменилось при правке значения сразу после предыдущей правки: $same из 400 (штамп 7.4 такую правку не видит; 7.4.1 сравнивает байты повторного чтения)"

# ======== PY314-TYPE: строгие типы DisplayName/ProductName (дефект 2), настоящие Find-Python314 и ProductList ========
# Каждый случай: одна тестовая запись, затем Find-Python314 и ProductList, затем запись удаляется (ветка с ошибкой
# читается до первой ошибки, поэтому по одному случаю за раз).
$hadU = KeyExists741 'HKCU' 64 $U; $hadInst = KeyExists741 'HKCU' 64 'Software\Microsoft\Installer'
function global:TypeCase741([string]$hive, [string]$sub, [int]$view, [string]$name, [int]$type, [byte[]]$data, [hashtable]$extra = @{}) {
  SetRaw741 $hive $sub $view $name $type $data
  foreach ($k in $extra.Keys) { SetRaw741 $hive $sub $view $k $extra[$k][0] $extra[$k][1] }
  try {
    $f = @(Find-Python314)
    $leaf = $sub.Split('\')[-1]
    $mine = @($f | Where-Object { $_ -like "*$leaf*" -or ($_ -like '*проверить не удалось*' -and $_ -notlike 'Windows Installer*') })
    $pm = Msg741 { $global:PL741 = @(ProductList) }
    return [pscustomobject]@{ Find = $mine; All = $f; Prod = $pm; Lines = @($global:PL741 | ForEach-Object { $_ }) }   # плоский список строк
  } finally { DelTree741 $hive $view $sub }
}
function global:ShowCase741([string]$label, $r) { S "    [$label] Find-Python314: $(if ($r.Find.Count) { $r.Find -join ' || ' } else { 'нет находок по записи' }) | ProductList: $(if ($r.Prod) { $r.Prod } else { 'OK' })" }
$BAD741 = [ordered]@{
  'REG_BINARY с текстом «Python 3.14.0»' = @(3, (Str741 "Python 3.14.0 (wt741 bin)`0"), 'типа 3 (REG_BINARY)')
  'REG_DWORD' = @(4, [byte[]](0x14, 3, 0, 0), 'типа 4 (REG_DWORD)')
  'REG_SZ нечётной длины' = @(1, [byte[]]((Str741 'Python 3.14.0') + [byte]0x41), 'нечётной длины')
  'REG_SZ с 0 внутри' = @(1, (Str741 "Python 3.14`0x`0"), 'нулевым символом внутри')
  'REG_MULTI_SZ «Python 3.14.0»' = @(7, (Str741 "Python 3.14.0`0`0"), 'типа 7 (REG_MULTI_SZ)')
}
try {
  WT 'PY314-TYPE-01 DisplayName REG_SZ «Python 3.14.0 …» в HKCU Uninstall -> Find-Python314 находит (64 и 32 бит), ProductList: строка UNINSTALL с именем и версией' {
    $r = TypeCase741 'HKCU' "$U\wt741t_01" 64 'DisplayName' 1 (Str741 "Python 3.14.0 (wt741 type 01)`0") @{ DisplayVersion = @(1, (Str741 "3.14.0`0")) }
    ShowCase741 'REG_SZ' $r
    $l = @($r.Lines | Where-Object { $_ -ceq 'UNINSTALL|64|Python 3.14.0 (wt741 type 01)|3.14.0' })
    Need (@($r.Find | Where-Object { $_ -like 'Uninstall (64-бит): *\wt741t_01 = Python 3.14.0 (wt741 type 01)' }).Count -eq 1 -and @($r.Find | Where-Object { $_ -like 'Uninstall (32-бит): *\wt741t_01 = Python 3.14.0 (wt741 type 01)' }).Count -eq 1 -and -not $r.Prod -and $l.Count -eq 1) 'не найдено' } $false '' 'R741'
  WT 'PY314-TYPE-02 DisplayName REG_EXPAND_SZ (политика: принимается; сравнивается как записано и после подстановки переменных окна) -> «Python 3.14.0 …» и «%WT741PY%» = Python 3.14 находятся; ProductList хранит текст как записан' {
    $env:WT741PY = 'Python 3.14.0 (wt741 expand)'
    try {
      $a = TypeCase741 'HKCU' "$U\wt741t_02a" 64 'DisplayName' 2 (Str741 "Python 3.14.0 (wt741 type 02)`0")
      $b = TypeCase741 'HKCU' "$U\wt741t_02b" 64 'DisplayName' 2 (Str741 "%WT741PY%`0") @{ DisplayVersion = @(2, (Str741 "v%WT741PY%`0")) }
    } finally { Remove-Item Env:WT741PY }
    ShowCase741 'REG_EXPAND_SZ как есть' $a; ShowCase741 'REG_EXPAND_SZ с %VAR%' $b
    $lb = @($b.Lines | Where-Object { $_ -ceq 'UNINSTALL|64|%0025WT741PY%0025|v%0025WT741PY%0025' })
    Need (@($a.Find | Where-Object { $_ -like 'Uninstall (64-бит): *\wt741t_02a = Python 3.14.0 (wt741 type 02)' }).Count -eq 1 -and @($b.Find | Where-Object { $_ -like 'Uninstall (64-бит): *\wt741t_02b = Python 3.14.0 (wt741 expand)' }).Count -eq 1 -and -not $a.Prod -and -not $b.Prod -and $lb.Count -eq 1) 'не так' } $false '' 'R741'
  # rev7.6: требование изменилось (22.12 чужая запись Roblox остановила установку): испорченное имя ЧУЖОЙ программы не СТОП.
  # Сохраняется то, ради чего был СТОП: байты не превращаются в текст, запись не теряется, её изменение видно. RawLine741 =
  # строка ProductList с точным типом и всеми байтами; OWNPY-12 проверяет, что смена типа или одного бита = СТОП сравнения.
  function global:RawLine741([string]$kind, [int]$type, [byte[]]$data) { return "$kind|%0000type=$type;$([Convert]::ToBase64String($data))" }
  function global:Raw741($r, [string]$kind, [int]$view, $c, [string]$tail) {   # $null = всё верно, иначе что не так
    if ($r.Prod) { return "ProductList остановился: $($r.Prod)" }
    $w = "$(RawLine741 "$kind|$view" $c[0] $c[1])$tail"; $n = @($r.Lines | Where-Object { $_ -ceq $w }).Count
    if ($n -ne 1) { return "строк «$w» в ProductList: $n" }
    if (@($r.Lines | Where-Object { $_ -like "$kind|$view|Python 3.14*wt741*" -or $_ -like "$kind|$view|80 0 121*" }).Count) { return 'байты превращены в текст' }
    return $null
  }
  function global:Bad741([string]$k) {
    $c = $BAD741[$k]; $r = TypeCase741 'HKCU' "$U\wt741t_$($c[0])" 64 'DisplayName' $c[0] $c[1]
    ShowCase741 $k $r
    Need (@($r.Find | Where-Object { $_ -like "Uninstall: *проверить не удалось*$($c[2])*" }).Count -ge 1) "нет находки «проверить не удалось»: $($r.Find -join ' || ')"
    $x = Raw741 $r 'UNINSTALL' 64 $c '|'; Need ($null -eq $x) "$k`: $x"
  }
  WT 'PY314-TYPE-03 DisplayName REG_BINARY с текстом «Python 3.14.0» -> Find-Python314: «проверить не удалось» с типом; ProductList хранит тип и байты как есть (байты не превращаются в текст)' { Bad741 'REG_BINARY с текстом «Python 3.14.0»' } $false '' 'R741'
  WT 'PY314-TYPE-04 DisplayName REG_DWORD -> Find-Python314: «проверить не удалось» с типом; ProductList хранит тип и байты как есть' { Bad741 'REG_DWORD' } $false '' 'R741'
  WT 'PY314-TYPE-05 DisplayName: REG_SZ нечётной длины и REG_SZ с 0 внутри -> Find-Python314 «проверить не удалось», ProductList хранит тип и байты как есть (оба случая)' {
    $n = 0
    foreach ($k in 'REG_SZ нечётной длины', 'REG_SZ с 0 внутри') {
      $c = $BAD741[$k]; $r = TypeCase741 'HKCU' "$U\wt741t_05" 64 'DisplayName' $c[0] $c[1]
      ShowCase741 $k $r
      $x = Raw741 $r 'UNINSTALL' 64 $c '|'
      Need (@($r.Find | Where-Object { $_ -like "Uninstall: *проверить не удалось*$($c[2])*" }).Count -ge 1 -and $null -eq $x) "$k`: $x"
      $n++
    }
    Need ($n -eq 2) "случаев $n" } $false '' 'R741'
  WT 'PY314-TYPE-06 ProductName (HKCU Installer\Products): REG_BINARY, REG_DWORD, нечётная длина, 0 внутри, REG_MULTI_SZ -> «проверить не удалось», ProductList хранит тип и байты как есть; REG_SZ «Python 3.14.0» -> находка' {
    $msgs = @()
    foreach ($k in $BAD741.Keys) {
      $c = $BAD741[$k]; $r = TypeCase741 'HKCU' "$IP\$PK741" 64 'ProductName' $c[0] $c[1]
      ShowCase741 "ProductName $k" $r
      $x = Raw741 $r 'MSI' 64 $c ''
      Need (@($r.Find | Where-Object { $_ -like "Installer\Products: *проверить не удалось*$($c[2])*" }).Count -ge 1 -and $null -eq $x) "ProductName $k`: $x"
      $msgs += $k
    }
    $r = TypeCase741 'HKCU' "$IP\$PK741" 64 'ProductName' 1 (Str741 "Python 3.14.0 (wt741 type 06)`0"); ShowCase741 'ProductName REG_SZ' $r
    Need (@($r.Find | Where-Object { $_ -like "Installer\Products (64-бит): *\$PK741 = Python 3.14.0 (wt741 type 06)" }).Count -eq 1 -and @($r.Lines | Where-Object { $_ -ceq 'MSI|64|Python 3.14.0 (wt741 type 06)' }).Count -eq 1) 'REG_SZ ProductName не найден'
    Need ($msgs.Count -eq 5) "неверных типов $($msgs.Count)" } $false '' 'R741'
  WT 'PY314-TYPE-07 законно без значения (не ложный СТОП): запись Uninstall без DisplayName (как AddressBook), запись с DisplayName REG_EXPAND_SZ не Python (как Service Fabric), ключ Installer\Products без ProductName -> нет находок по ним, ProductList OK' {
    $a = TypeCase741 'HKCU' "$U\wt741t_07a" 64 'DisplayVersion' 1 (Str741 "1.0`0")
    $b = TypeCase741 'HKCU' "$U\wt741t_07b" 64 'DisplayName' 2 (Str741 "Wt741 Expand Program`0") @{ DisplayVersion = @(2, (Str741 "11.7.157.1`0")) }
    $c = TypeCase741 'HKCU' "$IP\$PK741" 64 'PackageCode' 1 (Str741 "0000`0")
    ShowCase741 'нет DisplayName' $a; ShowCase741 'REG_EXPAND_SZ не Python' $b; ShowCase741 'нет ProductName' $c
    $wi = @($c.All | Where-Object { $_ -like 'Windows Installer*' -and $_ -like "*F7410A*" })
    D741 "Windows Installer API (источник 3) о тестовом ключе без ProductName: $(if ($wi.Count) { $wi -join ' || ' } else { 'ничего' })"
    Need ($a.Find.Count -eq 0 -and $b.Find.Count -eq 0 -and $c.Find.Count -eq 0 -and -not $a.Prod -and -not $b.Prod -and -not $c.Prod -and @($b.Lines | Where-Object { $_ -ceq 'UNINSTALL|64|Wt741 Expand Program|11.7.157.1' }).Count -eq 1 -and @($a.Lines | Where-Object { $_ -like '*wt741t_07a*' }).Count -eq 0) 'ложная находка или СТОП' } $false '' 'R741'
  WT 'PY314-TYPE-08 настоящие по виду записи Python 3.14 в HKCU: Uninstall «Python 3.14.11 (64-bit)», Installer\Products «Python 3.14.11 Core Interpreter (64-bit)», PEP 514 -> все найдены, каждая в обоих представлениях (HKCU не перенаправляется)' {
    SetSz741 'HKCU' "$U\wt741t_08" 64 'DisplayName' 'Python 3.14.11 (64-bit)'; SetSz741 'HKCU' "$U\wt741t_08" 64 'DisplayVersion' '3.14.11150.0'
    SetSz741 'HKCU' "$IP\$PK741" 64 'ProductName' 'Python 3.14.11 Core Interpreter (64-bit)'
    SetSz741 'HKCU' 'Software\Python\Wt741Vendor\3.14' 64 'SysVersion' '3.14'
    try {
      $f = @(Find-Python314)
      $want = @("Uninstall (64-бит): *\wt741t_08 = Python 3.14.11 (64-bit)", "Uninstall (32-бит): *\wt741t_08 = Python 3.14.11 (64-bit)",
                "Installer\Products (64-бит): *\$PK741 = Python 3.14.11 Core Interpreter (64-bit)", "Installer\Products (32-бит): *\$PK741 = Python 3.14.11 Core Interpreter (64-bit)",
                'PEP 514 (64-бит): *\Wt741Vendor\3.14', 'PEP 514 (32-бит): *\Wt741Vendor\3.14')
      $miss = @($want | Where-Object { $w = $_; @($f | Where-Object { $_ -like $w }).Count -ne 1 })
      foreach ($x in @($f | Where-Object { $_ -like '*wt741*' -or $_ -like '*Wt741*' -or $_ -like "*$PK741*" })) { S "    найдено: $x" }
      Need ($miss.Count -eq 0) "не найдено: $($miss -join ' || ')"
    } finally { DelTree741 'HKCU' 64 "$U\wt741t_08"; DelTree741 'HKCU' 64 "$IP\$PK741"; DelTree741 'HKCU' 64 'Software\Python\Wt741Vendor' } } $false '' 'R741'
  if ($ADM) {
    WT 'PY314-TYPE-08M (администратор) HKLM: Uninstall 64-бит и отдельная запись в 32-бит (WOW6432Node), Installer\Products -> каждая найдена в своём представлении (64-битная только как 64, 32-битная только как 32)' {
      SetSz741 'HKLM' "$UL\wt741t_08m64" 64 'DisplayName' 'Python 3.14.11 (64-bit)'
      SetSz741 'HKLM' "$UL\wt741t_08m32" 32 'DisplayName' 'Python 3.14.11 (32-bit)'
      SetSz741 'HKLM' "$IPL\$PK741" 64 'ProductName' 'Python 3.14.11 Executables (64-bit)'
      try {
        $f = @(Find-Python314)
        $want = @('Uninstall (64-бит): *\wt741t_08m64 = Python 3.14.11 (64-bit)', 'Uninstall (32-бит): *\wt741t_08m32 = Python 3.14.11 (32-bit)', "Installer\Products (64-бит): *\$PK741 = Python 3.14.11 Executables (64-bit)")
        $wrong = @($f | Where-Object { $_ -like 'Uninstall (32-бит): *\wt741t_08m64 *' -or $_ -like 'Uninstall (64-бит): *\wt741t_08m32 *' })
        $miss = @($want | Where-Object { $w = $_; @($f | Where-Object { $_ -like $w }).Count -ne 1 })
        foreach ($x in @($f | Where-Object { $_ -like '*wt741t_08m*' -or $_ -like "*$PK741*" })) { S "    найдено: $x" }
        Need ($miss.Count -eq 0 -and $wrong.Count -eq 0) "не найдено: $($miss -join ' || '); не в том представлении: $($wrong -join ' || ')"
      } finally { DelTree741 'HKLM' 64 "$UL\wt741t_08m64"; DelTree741 'HKLM' 32 "$UL\wt741t_08m32"; DelTree741 'HKLM' 64 "$IPL\$PK741" } } $false '' 'R741'
    WT 'PY314-TYPE-06M (администратор) HKLM: DisplayName REG_BINARY в 32-битной Uninstall и ProductName REG_DWORD в HKLM Installer\Products -> «проверить не удалось», ProductList хранит тип и байты как есть' {
      $r1 = TypeCase741 'HKLM' "$UL\wt741t_06m" 32 'DisplayName' 3 (Str741 "Python 3.14.0 (wt741 bin)`0"); ShowCase741 'HKLM 32 DisplayName REG_BINARY' $r1
      $r2 = TypeCase741 'HKLM' "$IPL\$PK741" 64 'ProductName' 4 ([byte[]](1, 0, 0, 0)); ShowCase741 'HKLM ProductName REG_DWORD' $r2
      Need (@($r1.Find | Where-Object { $_ -like 'Uninstall: *(32-бит) проверить не удалось*типа 3 (REG_BINARY)*' }).Count -eq 1 -and @($r2.Find | Where-Object { $_ -like 'Installer\Products: *проверить не удалось*типа 4 (REG_DWORD)*' }).Count -ge 1) 'нет находки'
      $x1 = Raw741 $r1 'UNINSTALL' 32 @(3, (Str741 "Python 3.14.0 (wt741 bin)`0")) '|'; $x2 = Raw741 $r2 'MSI' 64 @(4, [byte[]](1, 0, 0, 0)) ''
      Need ($null -eq $x1 -and $null -eq $x2) "$x1 $x2" } $false '' 'R741'
  }
  # Доказательство: 7.4 (Find-Python314 и ProductList из файла 7.4, обёртки RegSubKeysStrict/Decode) на том же REG_BINARY
  Invoke-Expression ((Cut741 $b74p[0] '  function global:Find-Python314 {' "`n  # Единственное ожидаемое изменение реестра").Replace('global:Find-Python314', 'global:Find-Python314_r74'))
  Invoke-Expression ((Cut741 $b74p[0] '  function global:ProductList {' '  $global:PROD_ADD_OK').Replace('global:ProductList', 'global:ProductList_r74'))
  WT 'P741-02 ДОКАЗАТЕЛЬСТВО: 7.4 на DisplayName REG_BINARY с текстом «Python 3.14.0» -> находки нет (байты в строке стали числами через пробел: «80 0 121 0 …»), ProductList пишет это как имя программы' {
    SetRaw741 'HKCU' "$U\wt741t_p02" 64 'DisplayName' 3 (Str741 "Python 3.14.0 (wt741 bin)`0")
    try { $f = @(Find-Python314_r74 | Where-Object { $_ -like '*wt741t_p02*' -or ($_ -like 'Uninstall*' -and $_ -like '*проверить не удалось*') }); $p = @(ProductList_r74 | Where-Object { $_ -like 'UNINSTALL|64|80 0 121 0 116 0 104 0 111 0 110 0 32 0 51 0 46 0 49 0 52 0*' }) }
    finally { DelTree741 'HKCU' 64 "$U\wt741t_p02" }
    S "    7.4: находок по записи $($f.Count); строки ProductList с «80 0 121 0 …» (= байты «Python 3.14»): $($p -join ' ; ')"
    Need ($f.Count -eq 0 -and $p.Count -ge 1) 'не воспроизведено' } $false '' 'R741'
  # Данные для отчёта: какие типы DisplayName/ProductName реально встречаются на этой машине (рабочий FiReg74, без записи)
  foreach ($q in @(@('HKLM', $UL, 'DisplayName'), @('HKCU', $U, 'DisplayName'), @('HKLM', $UL, 'DisplayVersion'), @('HKLM', $IPL, 'ProductName'), @('HKCU', $IP, 'ProductName'))) {
    foreach ($v in 64, 32) {
      $m = Msg741 { $global:SCAN741 = RegSubKeysRaw "$($q[0]):\$($q[1])" @($q[2]) $v }
      if ($m) { D741 "типы $($q[0])\$($q[1]) [$($q[2])] ($v-бит): не прочитано: $m"; continue }
      if ($null -eq $global:SCAN741) { D741 "типы $($q[0])\$($q[1]) [$($q[2])] ($v-бит): ключа нет"; continue }
      $g = @($global:SCAN741 | ForEach-Object { if ($null -eq $_[$q[2]]) { 'нет значения' } else { [FiReg74]::TypeName($_[$q[2]].Type) } } | Group-Object | ForEach-Object { "$($_.Name)=$($_.Count)" })
      D741 "типы $($q[0])\$($q[1]) [$($q[2])] ($v-бит): ключей $(@($global:SCAN741).Count): $($g -join ', ')"
    }
  }
} finally {
  if (-not $hadInst) { DelTree741 'HKCU' 64 'Software\Microsoft\Installer' } else { DelTree741 'HKCU' 64 "$IP\$PK741" }
  if (-not $hadU) { DelTree741 'HKCU' 64 $U }
}

# ======== ENV-RACE: EnvRawLine и EnvRegStrict на одном дескрипторе (дефект 3) ========
$EU = 'Environment'; $EM = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'; $EV = 'WT741ENV'
function global:EnvLine741([string]$scope, [string]$name, [int]$type, [byte[]]$b) { "ENV|$scope|$name|$type|$($b.Length)|$([Convert]::ToBase64String($b))" }
function global:EnvSet741([string]$hive, [int]$type, [byte[]]$b) { SetRaw741 $hive $(if ($hive -eq 'HKLM') { $EM } else { $EU }) 64 $EV $type $b }
function global:EnvDel741([string]$hive) { $c = [WtReg741]::DelValue($hive, $(if ($hive -eq 'HKLM') { $EM } else { $EU }), 64, $EV); if ($c -ne 0 -and $c -ne 2) { throw "тест: удаление $hive $EV код $c" } }
# 7.4 EnvRawLine как была (два открытия ключа: Values, потом RawOne), на классе 7.4 (FiReg74pH из ci/proof)
$env74 = (Cut741 $b74p[0] '  function global:EnvRawLine(' "`n  }`n") + "`n  }`n"
Invoke-Expression ($env74.Replace('global:EnvRawLine', 'global:EnvRawLine_r74').Replace('[FiReg74]', '[FiReg74pH]'))
# Та же функция 7.4.1 с несуществующим ключом машины (ключ Session Manager\Environment не удаляется даже на одноразовой VM)
$envSeg = Cut741 $b741[0] '  function global:EnvRegStrict(' '  # ---- rev7.4.1: входные файлы'
$mk = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
Need (([regex]::Matches($envSeg, [regex]::Escape($mk))).Count -eq 2) 'путь ключа машины в EnvRegStrict/EnvRawLine не найден ровно 2 раза'
Invoke-Expression ($envSeg.Replace($mk, 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Wt741NoEnvironment').Replace('global:EnvRegStrict', 'global:EnvRegStrict_nokey').Replace('global:EnvRawLine', 'global:EnvRawLine_nokey'))
EnvDel741 'HKCU'
try {
  WT 'ENV-RACE-01 ключа Environment нет -> СТОП в EnvRawLine и EnvRegStrict (не «переменной нет»): HKCU\Environment удаляется на время теста (все значения сохранены байт в байт и восстановлены); машина: та же функция с несуществующим путём ключа' {
    Use-Real741
    $bk = @((RegTreeStrict "HKCU:\$EU" 64))
    Need ($bk.Count -ge 1 -and @($bk | Where-Object { $_ -like 'KEY|*' }).Count -eq 1) "HKCU\Environment не подходит для теста (строк $($bk.Count), подключи?)"
    $msgs = [ordered]@{}
    try {
      $c = [WtReg741]::DelKey('HKCU', $EU, 64); Need ($c -eq 0) "тест: удаление HKCU\Environment код $c"
      Need (-not (KeyExists741 'HKCU' 64 $EU)) 'тест: ключ не удалён'
      $msgs['EnvRawLine User'] = Msg741 { EnvRawLine 'Path' 'User' }
      $msgs['EnvRegStrict User'] = Msg741 { EnvRegStrict 'Path' 'User' }
      $msgs['RegState'] = Msg741 { $null = RegState }
      $global:P74ENV = try { EnvRawLine_r74 'Path' 'User' } catch { "исключение: $_" }
    } finally {
      foreach ($l in @($bk | Where-Object { $_ -like 'VAL|*' })) { $f = $l.Split('|'); SetRaw741 'HKCU' $EU 64 ([FiReg74]::Unesc($f[3])) ([int]$f[4]) ([Convert]::FromBase64String($f[6])) }
      if (-not (KeyExists741 'HKCU' 64 $EU)) { $null = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($EU) }
    }
    $after = @((RegTreeStrict "HKCU:\$EU" 64))
    Need (-not (Compare-Object $bk $after -CaseSensitive)) "HKCU\Environment восстановлен не так (строк было $($bk.Count), стало $($after.Count))"
    S "    HKCU\Environment восстановлен: $($after.Count) строк снимка совпали байт в байт"
    $msgs['EnvRawLine Machine (нет ключа)'] = Msg741 { EnvRawLine_nokey 'Path' 'Machine' }
    $msgs['EnvRegStrict Machine (нет ключа)'] = Msg741 { EnvRegStrict_nokey 'Path' 'Machine' }
    foreach ($k in $msgs.Keys) { S "    [$k] $(if ($msgs[$k]) { $msgs[$k] } else { 'БЕЗ СТОП' })" }
    $bad = @($msgs.Keys | Where-Object { $msgs[$_] -notlike '*не найден*' })
    Need ($bad.Count -eq 0) "не остановились: $($bad -join ', ')"
    throw "СТОП: все $($msgs.Count) случая «ключа нет» остановлены" } $true 'все 5 случая' 'R741'
  WT 'P741-03 ДОКАЗАТЕЛЬСТВО: 7.4 EnvRawLine при удалённом HKCU\Environment -> «ENV|User|Path|ABSENT» (ложное «переменной нет»)' {
    S "    7.4: $global:P74ENV"
    Need ($global:P74ENV -ceq 'ENV|User|Path|ABSENT') 'не воспроизведено' } $false '' 'R741'
  WT 'ENV-RACE-02 ключ есть, значения нет -> EnvRawLine «ABSENT», EnvRegStrict $null (пользователь и машина), без СТОП' {
    Use-Real741
    $u = EnvRawLine $EV 'User'; $m = EnvRawLine $EV 'Machine'; $us = EnvRegStrict $EV 'User'; $ms2 = EnvRegStrict $EV 'Machine'
    S "    $u ; $m ; EnvRegStrict: $($null -eq $us)/$($null -eq $ms2)"
    Need ($u -ceq "ENV|User|$EV|ABSENT" -and $m -ceq "ENV|Machine|$EV|ABSENT" -and $null -eq $us -and $null -eq $ms2) 'не ABSENT' } $false '' 'R741'
  Use-Hooked741
  WT 'ENV-RACE-03 переменная меняется во время чтения (после первого RegQueryInfoKey и после чтения значения): EnvRawLine, EnvRegStrict, настоящий RegState (меняется другая переменная того же ключа) -> СТОП' {
    Cases741 @(
      (Std741 'EnvRawLine' 'HKCU' $EU '' 64 $EV 'EnvRaw.stamped' 'change' ([scriptblock]::Create("`$null = EnvRawLine '$EV' 'User'")) '*\Environment'),
      (Std741 'EnvRawLine' 'HKCU' $EU '' 64 $EV 'EnvRaw.read' 'change' ([scriptblock]::Create("`$null = EnvRawLine '$EV' 'User'")) '*\Environment'),
      (Std741 'EnvRegStrict' 'HKCU' $EU '' 64 $EV 'EnvRaw.stamped' 'change' ([scriptblock]::Create("`$null = EnvRegStrict '$EV' 'User'")) '*\Environment'),
      (Std741 'EnvRegStrict' 'HKCU' $EU '' 64 $EV 'EnvRaw.read' 'change' ([scriptblock]::Create("`$null = EnvRegStrict '$EV' 'User'")) '*\Environment'),
      (Std741 'RegState' 'HKCU' $EU '' 64 $EV 'EnvRaw.stamped' 'change' ([scriptblock]::Create('$null = RegState')) 'HKEY_CURRENT_USER\Environment')) 'изменение переменной' } $true 'все 5 случаев' 'R741'
  WT 'ENV-RACE-04 переменная удалена во время чтения (после первого RegQueryInfoKey; после чтения значения): EnvRawLine, EnvRegStrict -> СТОП, а не «ABSENT»' {
    Cases741 @(
      (Std741 'EnvRawLine' 'HKCU' $EU '' 64 $EV 'EnvRaw.stamped' 'delete' ([scriptblock]::Create("`$null = EnvRawLine '$EV' 'User'")) '*\Environment'),
      (Std741 'EnvRawLine' 'HKCU' $EU '' 64 $EV 'EnvRaw.read' 'delete' ([scriptblock]::Create("`$null = EnvRawLine '$EV' 'User'")) '*\Environment'),
      (Std741 'EnvRegStrict' 'HKCU' $EU '' 64 $EV 'EnvRaw.stamped' 'delete' ([scriptblock]::Create("`$null = EnvRegStrict '$EV' 'User'")) '*\Environment')) 'удаление переменной' } $true 'все 3 случаев' 'R741'
  if ($ADM) {
    WT 'ENV-RACE-03M (администратор) переменная машины (Session Manager\Environment) меняется во время чтения: EnvRawLine (две точки), EnvRegStrict -> СТОП' {
      Cases741 @(
        (Std741 'EnvRawLine' 'HKLM' $EM '' 64 $EV 'EnvRaw.stamped' 'change' ([scriptblock]::Create("`$null = EnvRawLine '$EV' 'Machine'")) '*\Environment'),
        (Std741 'EnvRawLine' 'HKLM' $EM '' 64 $EV 'EnvRaw.read' 'change' ([scriptblock]::Create("`$null = EnvRawLine '$EV' 'Machine'")) '*\Environment'),
        (Std741 'EnvRegStrict' 'HKLM' $EM '' 64 $EV 'EnvRaw.stamped' 'change' ([scriptblock]::Create("`$null = EnvRegStrict '$EV' 'Machine'")) '*\Environment')) 'машина: изменение' } $true 'все 3 случаев' 'R741'
    WT 'ENV-RACE-04M (администратор) переменная машины удалена во время чтения -> СТОП, а не «ABSENT»' {
      Cases741 @(
        (Std741 'EnvRawLine' 'HKLM' $EM '' 64 $EV 'EnvRaw.stamped' 'delete' ([scriptblock]::Create("`$null = EnvRawLine '$EV' 'Machine'")) '*\Environment'),
        (Std741 'EnvRawLine' 'HKLM' $EM '' 64 $EV 'EnvRaw.read' 'delete' ([scriptblock]::Create("`$null = EnvRawLine '$EV' 'Machine'")) '*\Environment')) 'машина: удаление' } $true 'все 2 случаев' 'R741'
  }
  Use-Real741
  WT 'ENV-RACE-05 REG_SZ -> строка снимка с типом 1, длиной и байтами как в реестре; EnvRegStrict = тот же текст' {
    $b = Str741 "C:\wt741 sz`0"; EnvSet741 'HKCU' 1 $b
    try { $l = EnvRawLine $EV 'User'; $t = EnvRegStrict $EV 'User' } finally { EnvDel741 'HKCU' }
    S "    $l ; EnvRegStrict «$t»"
    Need ($l -ceq (EnvLine741 'User' $EV 1 $b) -and $t -ceq 'C:\wt741 sz') 'не так' } $false '' 'R741'
  WT 'ENV-RACE-06 REG_EXPAND_SZ «%USERPROFILE%\wt741» -> тип 2, байты как записаны, %USERPROFILE% не раскрыт (ни в строке снимка, ни в EnvRegStrict)' {
    $b = Str741 "%USERPROFILE%\wt741`0"; EnvSet741 'HKCU' 2 $b
    try { $l = EnvRawLine $EV 'User'; $t = EnvRegStrict $EV 'User' } finally { EnvDel741 'HKCU' }
    S "    $l ; EnvRegStrict «$t»"
    Need ($l -ceq (EnvLine741 'User' $EV 2 $b) -and $t -ceq '%USERPROFILE%\wt741') 'раскрыто или не так' } $false '' 'R741'
  WT 'ENV-RACE-07 REG_BINARY, неизвестный тип 0x7741 с нечётной длиной, REG_SZ нечётной длины -> EnvRawLine: точные тип и байты (снимок без потерь, без СТОП); EnvRegStrict на REG_BINARY = СТОП (байты не становятся текстом)' {
    $cases = @(@(3, [byte[]](1, 2, 3, 0, 255)), @(0x7741, [byte[]](0x41, 0, 0x42)), @(1, [byte[]]((Str741 'ab') + [byte]0x43)))
    foreach ($c in $cases) {
      EnvSet741 'HKCU' $c[0] $c[1]
      try { $l = EnvRawLine $EV 'User' } finally { EnvDel741 'HKCU' }
      S "    тип $($c[0]), $($c[1].Length) байт: $l"
      Need ($l -ceq (EnvLine741 'User' $EV $c[0] $c[1])) "тип $($c[0]) не так"
    }
    EnvSet741 'HKCU' 3 ([byte[]](0x50, 0, 0x41, 0))
    try { $m = Msg741 { EnvRegStrict $EV 'User' } } finally { EnvDel741 'HKCU' }
    S "    EnvRegStrict REG_BINARY: $m"
    Need ($m -like '*типа 3 (REG_BINARY)*') 'EnvRegStrict не остановился' } $false '' 'R741'
  if ($ADM) {
    WT 'ENV-RACE-05M (администратор) машина: REG_SZ и REG_EXPAND_SZ в Session Manager\Environment -> точные тип и байты, %SystemRoot% не раскрыт' {
      $b1 = Str741 "C:\wt741 m`0"; $b2 = Str741 "%SystemRoot%\wt741`0"
      EnvSet741 'HKLM' 1 $b1; try { $l1 = EnvRawLine $EV 'Machine' } finally { EnvDel741 'HKLM' }
      EnvSet741 'HKLM' 2 $b2; try { $l2 = EnvRawLine $EV 'Machine'; $t2 = EnvRegStrict $EV 'Machine' } finally { EnvDel741 'HKLM' }
      S "    $l1 ; $l2 ; EnvRegStrict «$t2»"
      Need ($l1 -ceq (EnvLine741 'Machine' $EV 1 $b1) -and $l2 -ceq (EnvLine741 'Machine' $EV 2 $b2) -and $t2 -ceq '%SystemRoot%\wt741') 'не так' } $false '' 'R741'
  }
  WT 'ENV-RACE-08 стабильное окружение: 16 переменных снимка (8 имён x пользователь/машина) два раза подряд и через копию с точками внедрения без изменений -> одинаковые строки; RegState два раза подряд -> одинаковый' {
    $names = 'Path', 'PATHEXT', 'PYTHONPATH', 'PYTHONHOME', 'PYTHONSTARTUP', 'PIP_CONFIG_FILE', 'NODE_OPTIONS', 'NODE_PATH'
    $get = { foreach ($sc in 'User', 'Machine') { foreach ($n in $names) { EnvRawLine $n $sc } } }
    $a = @(& $get); $b = @(& $get)
    Use-Hooked741; Arm741 'none' '*' 'none'
    try { $c = @(& $get); $calls = $global:H741.calls } finally { Disarm741; Use-Real741 }
    $r1 = @((RegState)); $r2 = @((RegState))
    $d = @((Compare-Object $a $b -CaseSensitive), (Compare-Object $a $c -CaseSensitive), (Compare-Object $r1 $r2 -CaseSensitive) | Where-Object { $_ })
    S "    строк: $($a.Count)/$($b.Count)/$($c.Count), вызовов точек внедрения $calls, RegState $($r1.Count)/$($r2.Count) строк, различий $($d.Count)"
    Need ($a.Count -eq 16 -and $d.Count -eq 0 -and $calls -ge 32) 'различаются' } $false '' 'R741'
} finally { Disarm741; Use-Real741; EnvDel741 'HKCU'; if ($ADM) { EnvDel741 'HKLM' } }

# ======== INPUT-HASH: входные файлы между проверкой и использованием (дефект 4), настоящие блоки шагов ========
# Блок шага выполняется как есть (копия текста), перед найденной строкой инструкции вставлен вызов тестовой функции.
# Защита (не только обнаружение): пока шаг держит файлы, другой процесс не может их записать, дописать, удалить,
# переименовать (и переименовать папку) — проверяется дочерним powershell.exe в каждой точке (INPUT-HASH-08).
# Обнаружение: обход защиты имитируется изнутри теста (дескриптор шага закрывается через отражение, файл меняется,
# дескриптор открывается заново с теми же флагами) — так проверяется, что Assert-Inputs/Unlock-Inputs ловят и то,
# что защита не должна была пропустить.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WtLn741 {
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateHardLinkW(string link, string existing, IntPtr sa);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern byte CreateSymbolicLinkW(string link, string target, int flags);
  public static void Hard(string link, string existing) { if (!CreateHardLinkW(link, existing, IntPtr.Zero)) throw new Exception("CreateHardLink " + link + ": код " + Marshal.GetLastWin32Error()); }
  public static void Sym(string link, string target) { if (CreateSymbolicLinkW(link, target, 0) == 0) throw new Exception("CreateSymbolicLink " + link + ": код " + Marshal.GetLastWin32Error()); }
}
'@
$CP741 = 'D:\crypto_platform'
$IN741 = @('requirements-py314.lock', 'package.json', 'package-lock.json', 'verify_locks.py')
function global:Fresh741([string]$name) {
  $d = "D:\wt\ih_$name"; if (Test-Path -LiteralPath $d) { Remove-Item -Recurse -Force -LiteralPath $d }
  New-Item -ItemType Directory -Force $d | Out-Null
  foreach ($f in $IN741) { Copy-Item -LiteralPath "$CP741\$f" -Destination $d }
  return $d
}
# дочерний процесс: попытки изменить закреплённые файлы (вывод ASCII: OK = прошло, DENIED 0x... = отказ)
@'
param([string]$Dir, [string]$Names, [int]$DirRename)
foreach ($n in $Names.Split('|')) {
  $p = Join-Path $Dir $n
  foreach ($op in 'write', 'append', 'truncate', 'delete', 'rename') {
    try {
      switch ($op) {
        'write' { $s = [IO.File]::Open($p, 'Open', 'Write', 'ReadWrite'); $s.Close() }
        'append' { [IO.File]::AppendAllText($p, ' ') }
        'truncate' { $s = [IO.File]::Open($p, 'Truncate', 'Write', 'ReadWrite'); $s.Close() }
        'delete' { [IO.File]::Delete($p) }
        'rename' { [IO.File]::Move($p, $p + '.wt741') }
      }
      "$op | $n | OK"
    } catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; "$op | $n | DENIED 0x{0:X8}" -f $e.HResult }
  }
}
if ($DirRename) { try { [IO.Directory]::Move($Dir, $Dir + '_wt741'); "rename-dir | $Dir | OK" } catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; "rename-dir | $Dir | DENIED 0x{0:X8}" -f $e.HResult } }
'@ | Set-Content -Encoding UTF8 D:\wt\prevent741.ps1
$global:PREV741 = @()
function global:Prevent741([string]$tag, [bool]$dirRename) {
  $here = (Get-Location -PSProvider FileSystem).ProviderPath
  $o = @(& "$PSHOME\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File D:\wt\prevent741.ps1 -Dir $here -Names ($IN741 -join '|') -DirRename ([int]$dirRename))
  $global:PREV741 += @($o | ForEach-Object { "$tag | $_" })
}
function global:Held741([string]$name) {
  $list = [FiInput741].GetField('held', [Reflection.BindingFlags]'NonPublic,Static').GetValue($null)
  foreach ($x in $list) { if ($x.GetType().GetField('Name').GetValue($x) -eq $name) { return $x } }
  throw "тест: $name не удерживается"
}
# Имитация обхода защиты: закрыть дескриптор шага, изменить файл, открыть заново с теми же флагами
function global:Bypass741([string]$name, [string]$how) {
  $x = Held741 $name; $hf = $x.GetType().GetField('H'); $p = $x.GetType().GetField('Path').GetValue($x)
  if ($how -eq 'hardlink') { [WtLn741]::Hard("$p.wt741link", $p); return }   # жёсткая ссылка создаётся и при закреплённом файле (diag741)
  if (-not [WtIn741]::Close($hf.GetValue($x))) { throw "тест: закрытие $p" }
  if ($how -eq 'append') { [IO.File]::AppendAllText($p, ' ') }
  elseif ($how -eq 'samesize') { $b = [IO.File]::ReadAllBytes($p); $b[0] = $b[0] -bxor 0x20; [IO.File]::WriteAllBytes($p, $b) }
  elseif ($how -eq 'symlink') { Copy-Item -LiteralPath $p -Destination "$p.wt741real"; [IO.File]::Delete($p); [WtLn741]::Sym($p, "$p.wt741real") }
  else { throw "тест: неизвестный способ $how" }
  $hf.SetValue($x, [WtIn741]::OpenLike($p))
}
function global:Inj741([string]$tag, [string]$name, [string]$how, [bool]$dirRename) { Prevent741 $tag $dirRename; if ($name) { Bypass741 $name $how } }
# Выполнить блок $i в папке $dir со вставкой $code перед строкой $anchor; вернуть текст ошибки и новые строки лога
function global:RunInj741([string]$dir, [int]$i, [string]$anchor, [string]$code) {
  $b = $b741[$i]; Once741 $b $anchor
  $b = $b.Replace($anchor, $code + "`n" + $anchor)
  $n0 = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG).Count
  $m = ''
  # rev7.6: Assert-PyPath требует, чтобы текущей была именно D:\crypto_platform; тест выполняет шаг в своей копии папки, поэтому
  # на время теста в этой функции заменена одна строка: имя рабочей папки. После теста возвращается настоящая
  $pp = ${function:global:Assert-PyPath}
  if ($dir -ine $CP741) { $w = '$sp[0] -ieq ''D:\crypto_platform'''; Once741 "$pp" $w; ${function:global:Assert-PyPath} = [scriptblock]::Create("$pp".Replace($w, "`$sp[0] -ieq '$dir'")) }
  Push-Location -LiteralPath $dir
  try { Invoke-Expression $b } catch { $m = "$_" } finally { Pop-Location; ${function:global:Assert-PyPath} = $pp }
  $new = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Select-Object -Skip $n0)
  $held = [FiInput741]::Count
  if ($held -ne 0) { $null = [FiInput741]::ReleaseAll() }
  return [pscustomobject]@{ Msg = $m; New = $new; Held = $held }
}
# Общая проверка остановки: СТОП в исключении и в логе, файлы освобождены trap, не было ШАГ OK и запрещённой команды
# $pinned = $false: остановка при самом закреплении. Lock-Inputs закрывает уже открытое сама, поэтому trap освобождать нечего
function global:StopCheck741($r, [string]$like, [string]$forbid, [bool]$pinned = $true) {
  $stopLine = @($r.New | Where-Object { $_ -like 'СТОП:*' })
  foreach ($l in @($r.New | Where-Object { $_ -like 'СТОП:*' -or $_ -like '  вход*' })) { S "    лог: $($l.Substring(0, [Math]::Min(260, $l.Length)))" }
  Need ($r.Msg -like "*$like*") "нет ожидаемой остановки «$like»: $($r.Msg)"
  Need ($stopLine.Count -ge 1 -and $stopLine[-1] -like "*$like*") 'СТОП не записан в лог'
  Need (($stopLine[-1] -like '*(входные файлы освобождены:*') -eq $pinned -and ($pinned -or $stopLine[-1] -notlike '*освобожден*')) "освобождение файлов: в логе не то, что ожидалось (закреплены: $pinned)"
  Need ($r.Held -eq 0) "после остановки удерживается файлов: $($r.Held)"
  Need (-not @($r.New | Where-Object { $_ -match '^ШАГ \d: OK' }).Count) 'после остановки появилась строка ШАГ OK'
  if ($forbid) { Need (-not @($r.New | Where-Object { $_ -like $forbid }).Count) "после остановки выполнилось: $forbid" }
  throw $r.Msg
}

$A5DRY = "  Assert-Inputs 'pip dry-run'`n"; $A5INS = "  Assert-Inputs 'pip install'`n"; $A6CI = "  Assert-Inputs 'npm ci'"; $A2REG = '  VL registry '
WT 'INPUT-HASH-01 requirements-py314.lock меняется после закрепления в шаге 5, до pip dry-run (обход защиты) -> СТОП в Assert-Inputs перед dry-run, pip не запускался' {
  $d = Fresh741 '01'
  $r = RunInj741 $d 5 $A5DRY "  Inj741 'IH01 шаг 5 до dry-run' 'requirements-py314.lock' 'append' `$true"
  StopCheck741 $r 'requirements-py314.lock перед pip dry-run: SHA-256' '> *pip*--dry-run*' } $true 'перед pip dry-run: SHA-256' 'R741'
WT 'INPUT-HASH-01b входной файл изменён МЕЖДУ шагами (после шага 1, файлы между шагами не удерживаются) -> СТОП уже при закреплении в начале шага 5' {
  $d = Fresh741 '01b'; [IO.File]::AppendAllText("$d\requirements-py314.lock", ' ')
  $r = RunInj741 $d 5 $A5DRY '  # (без вставки)'
  StopCheck741 $r 'при закреплении: SHA-256' '> *-m venv*' $false } $true 'при закреплении: SHA-256' 'R741'
WT 'INPUT-HASH-02 requirements-py314.lock меняется после pip dry-run, до pip install (обход; та же длина, другой байт) -> СТОП перед pip install, установки не было' {
  $d = Fresh741 '02'
  $r = RunInj741 $d 5 $A5INS "  Inj741 'IH02 шаг 5 после dry-run' 'requirements-py314.lock' 'samesize' `$false"
  Need (Test-Path -LiteralPath "$d\pip_dryrun_report.json") 'dry-run не выполнялся (вставка не в том месте)'
  Need (-not (Test-Path -LiteralPath "$d\pip_install.log")) 'pip install запускался'
  StopCheck741 $r 'requirements-py314.lock перед pip install: SHA-256' '> *pip*--log pip_install.log*' } $true 'перед pip install: SHA-256' 'R741'
$plBytes = [IO.File]::ReadAllBytes("$CP741\package-lock.json")
WT 'INPUT-HASH-03 package-lock.json меняется перед npm ci (шаг 6 в D:\crypto_platform, обход) -> СТОП перед npm ci, npm ci не запускался; файл потом восстановлен' {
  try {
    $r = RunInj741 $CP741 6 $A6CI "  Inj741 'IH03 шаг 6 до npm ci' 'package-lock.json' 'append' `$false"
  } finally { [IO.File]::WriteAllBytes("$CP741\package-lock.json", $plBytes) }
  Need ((Get-FileHash -Algorithm SHA256 "$CP741\package-lock.json").Hash.ToLower() -eq $INPUTSHA['package-lock.json']) 'package-lock.json не восстановлен'
  StopCheck741 $r 'package-lock.json перед npm ci: SHA-256' '> *npm-cli.js ci *' } $true 'перед npm ci: SHA-256' 'R741'
WT 'INPUT-HASH-04 verify_locks.py меняется между двумя запусками в шаге 2 (после locks, до registry; обход) -> СТОП перед вторым запуском' {
  $d = Fresh741 '04'
  $r = RunInj741 $d 2 $A2REG "  Inj741 'IH04 шаг 2 между запусками' 'verify_locks.py' 'append' `$true"
  Need (@($r.New | Where-Object { $_ -like '> *verify_locks.py locks *' }).Count -eq 1) 'первый запуск (locks) не выполнен'
  StopCheck741 $r 'verify_locks.py перед verify_locks.py registry: SHA-256' '> *verify_locks.py registry *' } $true 'перед verify_locks.py registry: SHA-256' 'R741'
WT 'INPUT-HASH-05 вместо входных файлов ссылки: папка шага = junction; у файла заранее вторая жёсткая ссылка; жёсткая ссылка создана, пока файл закреплён -> СТОП во всех трёх случаях' {
  $msgs = @()
  # a) папка — junction на другую папку с правильными файлами
  $real = Fresh741 '05real'; $j = 'D:\wt\ih_05j'; if (Test-Path $j) { cmd /c rmdir $j | Out-Null }
  $null = cmd /c mklink /J $j $real
  Need (Test-Path -LiteralPath "$j\package.json") 'тест: junction не создан'
  $r = RunInj741 $j 2 $A2REG '  # (без вставки)'
  Need ($r.Msg -like '*на самом деле*' -and $r.Held -eq 0) "junction не остановлен: $($r.Msg)"; $msgs += "junction: $($r.Msg)"
  cmd /c rmdir $j | Out-Null
  # b) у package.json вторая жёсткая ссылка (тот же файл доступен под другим именем)
  $d = Fresh741 '05h'; [WtLn741]::Hard('D:\wt\ih_05h_other.json', "$d\package.json")
  $r = RunInj741 $d 2 $A2REG '  # (без вставки)'
  Remove-Item -Force 'D:\wt\ih_05h_other.json'
  Need ($r.Msg -like '*жёстких ссылок 2*' -and $r.Held -eq 0) "жёсткая ссылка не остановлена: $($r.Msg)"; $msgs += "жёсткая ссылка заранее: $($r.Msg)"
  # c) жёсткая ссылка создана, пока шаг держит файл (это Windows разрешает), до второго запуска verify_locks.py
  $d = Fresh741 '05hl'
  $r = RunInj741 $d 2 $A2REG "  Inj741 'IH05 шаг 2 ссылка' 'requirements-py314.lock' 'hardlink' `$false"
  Need ($r.Msg -like '*жёстких ссылок 2*' -and $r.Held -eq 0 -and -not @($r.New | Where-Object { $_ -like '> *verify_locks.py registry *' }).Count) "ссылка во время шага не остановлена: $($r.Msg)"; $msgs += "жёсткая ссылка во время шага: $($r.Msg)"
  foreach ($m in $msgs) { S "    $($m.Substring(0, [Math]::Min(240, $m.Length)))" }
  throw "СТОП: все 3 случая ссылок остановлены" } $true 'все 3 случая ссылок' 'R741'
if ($ADM) {
  WT 'INPUT-HASH-05S (администратор: symlink на файл требует права) package.json = символическая ссылка на правильный файл: заранее и подменён во время шага (обход) -> СТОП «reparse point»' {
    $d = Fresh741 '05s'; Move-Item -LiteralPath "$d\package.json" -Destination 'D:\wt\ih_05s_real.json'; [WtLn741]::Sym("$d\package.json", 'D:\wt\ih_05s_real.json')
    $r1 = RunInj741 $d 2 $A2REG '  # (без вставки)'
    $d2 = Fresh741 '05s2'
    $r2 = RunInj741 $d2 2 $A2REG "  Inj741 'IH05S шаг 2 symlink' 'package.json' 'symlink' `$false"
    S "    заранее: $($r1.Msg)"; S "    во время шага: $($r2.Msg)"
    Need ($r1.Msg -like '*reparse point*' -and $r2.Msg -like '*reparse point*' -and $r1.Held -eq 0 -and $r2.Held -eq 0) 'symlink не остановлен'
    throw 'СТОП: оба случая symlink остановлены' } $true 'оба случая symlink' 'R741'
}
WT 'INPUT-HASH-06 контроль: файлы не меняются -> шаг 2 в чистой папке проходит до «ШАГ 2: OK»; закреплены 4 файла, перед каждым запуском verify_locks.py проверка, после шага 4 строки «после использования» с ожидаемыми SHA-256' {
  $d = Fresh741 '06'
  $r = RunInj741 $d 2 $A2REG "  Inj741 'IH06 шаг 2 контроль' '' '' `$true"
  Need (-not $r.Msg) "остановка: $($r.Msg)"
  $lock = @($r.New | Where-Object { $_ -like '  вход закреплён: *' }); $after = @($r.New | Where-Object { $_ -like '  вход после использования: *' })
  $chk = @($r.New | Where-Object { $_ -like '  входы перед verify_locks.py *: 4 файла, SHA-256 и путь те же' })
  $shaOk = @($IN741 | Where-Object { $n = $_; @($after | Where-Object { $_ -like "*: $n $($INPUTSHA[$n]) (* байт, ссылок 1, \\?\$d\$n)" }).Count -eq 1 })
  S "    закреплено $($lock.Count), проверок перед verify_locks.py $($chk.Count), после использования $($after.Count) (с верным SHA и путём $($shaOk.Count)), удерживается после шага $($r.Held)"
  Need ($lock.Count -eq 4 -and $chk.Count -eq 2 -and $after.Count -eq 4 -and $shaOk.Count -eq 4 -and $r.Held -eq 0 -and @($r.New | Where-Object { $_ -eq 'ШАГ 2: OK' }).Count -eq 1) 'не так' } $false '' 'R741'
WT 'INPUT-HASH-07 основной прогон (лог до «ШАГ 7: OK»): шаги 1,2,3,5,6,7 закрепляют и освобождают 4 файла; КАЖДОМУ запуску verify_locks.py, pip dry-run, pip install и npm ci предшествует проверка входов, после pip и npm ci контрольная проверка; хеши после использования = ожидаемые' {
  $lg = Get-CurrentMainLog -MainLog $global:MAIN_LOG -RunStart $global:RUN_START
  $all = @(Get-Content -Encoding UTF8 -LiteralPath $lg); $end = [array]::IndexOf($all, 'ШАГ 7: OK'); Need ($end -gt 0) 'нет ШАГ 7: OK'
  $L = $all[0..$end]
  $ev = @(); $bad = @()
  for ($i = 0; $i -lt $L.Count; $i++) {
    if ($L[$i] -like '  вход закреплён: *') { $ev += 'L' } elseif ($L[$i] -like '  вход после использования: *') { $ev += 'U' }
    if ($L[$i] -like '  вход после использования: *') { $ok = $false; foreach ($n in $IN741) { if ($L[$i] -like "*: $n $($INPUTSHA[$n]) (*") { $ok = $true } }; if (-not $ok) { $bad += "хеш: $($L[$i])" } }
  }
  $pairs = (($ev -join '') -replace 'LLLLUUUU', 'P')
  # для каждой команды: ближайшая проверка входов выше (до предыдущей команды) и, для pip/npm ci, контроль ниже
  $cmd = @(for ($i = 0; $i -lt $L.Count; $i++) { if ($L[$i].StartsWith('> ')) { $i } })
  # строка команды = $ln: имя $l было бы той же переменной, что $L (PowerShell не различает регистр)
  $nVL = 0; $nPip = 0; $nCi = 0
  for ($k = 0; $k -lt $cmd.Count; $k++) {
    $i = $cmd[$k]; $ln = $L[$i]; $prev = if ($k -gt 0) { $cmd[$k - 1] } else { -1 }; $next = if ($k + 1 -lt $cmd.Count) { $cmd[$k + 1] } else { $L.Count }
    $above = if ($i - 1 -gt $prev) { $L[($prev + 1)..($i - 1)] } else { @() }
    $below = if ($next - 1 -gt $i) { $L[($i + 1)..($next - 1)] } else { @() }
    if ($ln -match ' verify_locks\.py (\S+) ') { $nVL++; $w = $Matches[1]; if (-not @($above | Where-Object { $_ -eq "  входы перед verify_locks.py ${w}: 4 файла, SHA-256 и путь те же" }).Count) { $bad += "нет проверки перед: $($ln.Substring(0, [Math]::Min(120, $ln.Length)))" } }
    elseif ($ln -match ' -m pip .* install .*--dry-run') { $nPip++; if (-not @($above | Where-Object { $_ -like '  входы перед pip dry-run: 4 файла*' }).Count -or -not @($below | Where-Object { $_ -like '  входы перед pip dry-run (после): 4 файла*' }).Count) { $bad += 'pip dry-run без проверки до/после' } }
    elseif ($ln -match ' -m pip .* install .*--log pip_install\.log') { $nPip++; if (-not @($above | Where-Object { $_ -like '  входы перед pip install: 4 файла*' }).Count -or -not @($below | Where-Object { $_ -like '  входы перед pip install (после): 4 файла*' }).Count) { $bad += 'pip install без проверки до/после' } }
    elseif ($ln -match 'npm-cli\.js ci ') {
      $nCi++
      # между «входы перед npm ci» и npm ci допускается только проверка npm (Assert-NodeNpm: verify_locks.py npm-self)
      $j = $i - 1; while ($j -ge 0 -and $L[$j] -notlike '  входы перед npm ci: 4 файла*') { $j-- }
      $mid = @(if ($j -ge 0) { $L[$j..$i] | Where-Object { $_.StartsWith('> ') -and $_ -ne $ln } })
      if ($j -lt 0 -or @($mid | Where-Object { $_ -notmatch ' verify_locks\.py npm-self ' }).Count -or -not @($below | Where-Object { $_ -like '  входы перед npm ci (после): 4 файла*' }).Count) { $bad += "npm ci: проверка до/после не та ($($mid.Count) команд между)" }
    }
  }
  S "    закрепление/освобождение: $pairs; запусков verify_locks.py $nVL, pip $nPip, npm ci $nCi; нарушений $($bad.Count)"
  foreach ($x in $bad | Select-Object -First 5) { S "    нарушение: $x" }
  Need ($pairs -eq 'PPPPPP' -and $nVL -ge 15 -and $nPip -eq 2 -and $nCi -eq 1 -and $bad.Count -eq 0) 'последовательность не та' } $false '' 'R741'
WT 'INPUT-HASH-09 Lock-Inputs, Assert-Inputs, Unlock-Inputs и VL ничего не возвращают в конвейер; NpmPrefix (Assert-NodeNpm -> VL npm-self) возвращает ровно одну строку = папку node.exe (первый CI-прогон 7.4.1 остановился здесь: строка «входы перед …» стала результатом NpmPrefix)' {
  $d = Fresh741 '09'
  Push-Location -LiteralPath $d
  try {
    $o1 = @(& { Lock-Inputs; Assert-Inputs 'IH09'; Unlock-Inputs })
    $o2 = @(& { VL locks . "--req=$REQ" })
  } finally { if ([FiInput741]::Count -gt 0) { try { Unlock-Inputs } catch { } }; Pop-Location }
  Push-Location -LiteralPath 'D:\crypto_platform'
  try { $o3 = @((NpmPrefix)) } finally { Pop-Location }
  S "    вывод в конвейер: Lock/Assert/Unlock $($o1.Count), VL $($o2.Count); NpmPrefix строк $($o3.Count): $($o3 -join ' | '); удерживается $([FiInput741]::Count)"
  Need ($o1.Count -eq 0 -and $o2.Count -eq 0 -and $o3.Count -eq 1 -and "$($o3[0])".TrimEnd('\') -ieq $NODEDIR.TrimEnd('\') -and [FiInput741]::Count -eq 0) 'в конвейер попали лишние строки' } $false '' 'R741'
WT 'INPUT-HASH-08 защита, а не только обнаружение: в каждой точке (шаг 2 между запусками, шаг 5 до dry-run, шаг 5 после dry-run, шаг 6 до npm ci) другой процесс НЕ смог записать, дописать, обрезать, удалить, переименовать ни один из 4 файлов и переименовать папку шага' {
  $ok = @($global:PREV741 | Where-Object { $_ -like '*| OK' })
  $den = @($global:PREV741 | Where-Object { $_ -like '*| DENIED 0x*' })
  $tags = @($global:PREV741 | ForEach-Object { ($_ -split ' \| ')[0] } | Sort-Object -Unique)
  $codes = @($den | ForEach-Object { ($_ -split 'DENIED ')[1] } | Group-Object | ForEach-Object { "$($_.Name) x$($_.Count)" })
  S "    точек $($tags.Count) ($($tags -join '; ')); попыток $($global:PREV741.Count), отказов $($den.Count) (коды: $($codes -join ', ')), прошло $($ok.Count)"
  foreach ($x in $ok) { S "    ПРОШЛО: $x" }
  $perTag = @($tags | ForEach-Object { $t = $_; @($global:PREV741 | Where-Object { $_ -like "$t | *" }).Count })
  Need ($tags.Count -ge 5 -and $ok.Count -eq 0 -and $den.Count -eq $global:PREV741.Count -and @($perTag | Where-Object { $_ -lt 20 }).Count -eq 0) 'защита не сработала' } $false '' 'R741'
# rev7.4.3 (AUDIT-004): CloseHandle вернул ошибку. Недействительный дескриптор подставляется через отражение,
# настоящий дескриптор сохраняется и закрывается самим тестом. Список unconfirmed в конце очищается через отражение
# (то же, что новое окно PowerShell), чтобы следующие тесты этого процесса шли как обычно.
$global:IH10BAD = [IntPtr]::new(0x7FFFFFF4)   # не -1 и не -2 (псевдодескрипторы процесса и потока)
$global:IH10REAL = @()
function global:Bad741([string]$name) { $x = Held741 $name; $hf = $x.GetType().GetField('H'); $global:IH10REAL += $hf.GetValue($x); $hf.SetValue($x, $global:IH10BAD) }
# очистка списка через отражение (= новое окно). Список не возвращается из функции: PowerShell развернул бы его в элементы
# (первый CI-прогон 7.4.3: «[FiInput741+Held] does not contain a method named 'Clear'»)
function global:ClearUnconf741 { [FiInput741].GetField('unconfirmed', [Reflection.BindingFlags]'NonPublic,Static').GetValue($null).Clear() }
WT 'INPUT-HASH-10 (AUDIT-004) CloseHandle вернул ошибку: файл не теряется, а уходит в «освобождение НЕ подтверждено» (trap шага и Unlock пишут это с советом закрыть окно PowerShell); следующий Lock-Inputs в том же окне -> СТОП; повторного CloseHandle нет (второй ReleaseAll/Unlock не даёт новой строки «закрытие … код»)' {
  $res = @()
  try {
    # a) остановка внутри настоящего блока шага 2: trap -> ReleaseAll, у package.json закрытие не удаётся
    $d = Fresh741 '10a'
    $r = RunInj741 $d 2 $A2REG "  Bad741 'package.json'; throw 'СТОП: тест IH10 остановка внутри шага'"
    $stop = @($r.New | Where-Object { $_ -like 'СТОП:*' })
    $u1 = [FiInput741]::Unconfirmed
    S "    a) лог: $(if ($stop.Count) { $stop[-1] } else { 'нет строки СТОП' })"
    Need ($stop.Count -ge 1 -and $stop[-1] -like '*тест IH10 остановка внутри шага (входные файлы: 4; освобождение НЕ подтверждено: закрытие *\package.json: код 6 (*); закройте окно PowerShell перед следующим шагом)') 'a) текст trap не тот'
    Need ($stop[-1] -notlike '*входные файлы освобождены*' -and $r.Held -eq 0 -and $u1 -eq 1 -and [FiInput741]::Unconfirmed -eq 1) "a) удерживается $($r.Held), не подтверждено $u1"
    $res += 'a'
    # b) следующий шаг в том же окне: Lock-Inputs = СТОП, ни один файл не открыт
    $d2 = Fresh741 '10b'; $m = ''
    Push-Location -LiteralPath $d2
    try { Lock-Inputs } catch { $m = "$_" } finally { Pop-Location }
    S "    b) Lock-Inputs: $m"
    Need ($m -like 'СТОП: освобождение входных файлов не подтверждено (*\package.json): закройте окно PowerShell и начните шаг заново в новом окне' -and [FiInput741]::Count -eq 0) 'b) Lock-Inputs не остановлен'
    $s = [IO.File]::Open("$d2\package.json", 'Open', 'ReadWrite', 'None'); $s.Close()   # файл свободен: Lock его не открывал
    $res += 'b'
    # c) повторного закрытия нет: ReleaseAll и Unlock ничего не закрывают, список тот же (1 файл)
    $ra = [FiInput741]::ReleaseAll(); $m = ''
    try { Unlock-Inputs } catch { $m = "$_" }
    S "    c) ReleaseAll: «$ra»; Unlock-Inputs: $m; не подтверждено $([FiInput741]::Unconfirmed)"
    Need ($ra -eq '' -and $m -like '*входные файлы не удерживаются*' -and $m -notlike '*закрытие*' -and [FiInput741]::Unconfirmed -eq 1) 'c) повторная попытка закрытия или другой текст'
    $res += 'c'
    # d) путь Unlock (конец шага): новое окно (список очищен), закрепление, у verify_locks.py закрытие не удаётся
    ClearUnconf741
    $d3 = Fresh741 '10d'; $m = ''
    Push-Location -LiteralPath $d3
    try { Lock-Inputs; Bad741 'verify_locks.py'; Unlock-Inputs } catch { $m = "$_" } finally { Pop-Location }
    S "    d) Unlock-Inputs: $m"
    Need ($m -like '*verify_locks.py: GetFileInformationByHandle код 6*кроме того, освобождение НЕ подтверждено: закрытие *\verify_locks.py: код 6 (*); закройте окно PowerShell перед следующим шагом' -and [FiInput741]::Count -eq 0 -and [FiInput741]::Unconfirmed -eq 1) 'd) текст Unlock не тот'
    $res += 'd'
  } finally {
    foreach ($h in $global:IH10REAL) { if (-not [WtIn741]::Close($h)) { S "    тест: настоящий дескриптор $h не закрыт" } }
    $global:IH10REAL = @(); ClearUnconf741
  }
  # e) после очистки (новое окно) обычный путь работает
  $d4 = Fresh741 '10e'
  Push-Location -LiteralPath $d4
  try { Lock-Inputs; Unlock-Inputs } finally { Pop-Location }
  Need ([FiInput741]::Count -eq 0 -and [FiInput741]::Unconfirmed -eq 0) 'e) обычный путь после очистки не работает'
  S "    пройдено: $($res -join ', '), e"
  throw "СТОП: AUDIT-004 a-e проверены" } $true 'AUDIT-004 a-e проверены' 'R741'
Remove-Item -Recurse -Force D:\wt\ih_* -ErrorAction SilentlyContinue

# ======== TESTFIX (rev7.4.4, AUDIT-005): устойчивость старых тестов к гонкам, детерминированно ========
# TESTFIX-01: разбор остановки REGRACE-03 (Verdict03_74 из ci/rev74_tests.ps1) на заданных текстах
WT 'TESTFIX-01 REGRACE-03 принимает только полные тексты правильных остановок гонки (5 видов); «во время чтения» вместе с кодом 5, добавка «закрытие ключа: код 6», чужой ключ, код 5, код 10180, 1018 без СТОП, пусто = неожиданная остановка' {
  $r = 'СТОП: реестр HKCU:\Software\wt74race (64-бит) не читается: '; $f = 'HKEY_CURRENT_USER\Software\wt74race'; $e = ' во время чтения (проверить нельзя)'
  $d = 'Illegal operation attempted on a registry key that has been marked for deletion'
  $chg = "${r}${f}: ключ изменился (время записи 134423514417785108/134423514418120261, подключей 1500/1501/1500, значений 1/1)$e"   # настоящий, windows-check №50
  $van = "${r}${f}: подключ [tmp1] исчез$e"                                                                                          # настоящий, win11 №19
  $del = "${r}чтение размера значения [v] (NTSTATUS 0xC000017C) $f\tmp0: код 1018 ($d)"                                             # настоящий, windows-check №49, попытка 1
  $sfx = "; кроме того, закрытие ключа ${f}: код 6 (The handle is invalid)"
  $cases = @(
    @($chg, 'ключ изменился во время чтения'), @($van, 'подключ исчез во время чтения'), @("${r}${f}: список подключей изменился$e", 'список подключей изменился во время чтения'),
    @("${r}RegQueryInfoKey $f\tmp2: код 1018 ($d)", 'код 1018 RegQueryInfoKey, подключ удалён'), @($del, 'код 1018 NtQueryValueKey, подключ удалён'),
    @("${r}открытие подключа (64-бит) $f\tmp1: код 5 (Access is denied) во время чтения", ''), @("${r}${f}: код 5 (Access is denied)$e", ''),
    @("${r}${f}: подключ [tmp1] исчез: код 5 (Access is denied)$e", ''), @("$chg код 5 (Access is denied)", ''),
    @("$chg$sfx", ''), @("$van$sfx", ''), @("$del$sfx", ''), @("$chg`n", ''),
    @("${r}${f}: подключ [k7] исчез$e", ''), @($van.Replace('wt74race', 'wt74other'), ''), @($del.Replace('\tmp0', ''), ''),
    @($del.Replace('0xC000017C', '0xC0000022').Replace('код 1018', 'код 5'), ''), @($del.Replace('0xC000017C', '0xC0000022'), ''), @($del.Replace('код 1018', 'код 5'), ''), @($del.Replace('код 1018', 'код 10180'), ''),
    @("${r}RegQueryInfoKey $f\tmp2: код 5 (Access is denied)", ''), @("${r}RegQueryInfoKey ${f}: код 1018 ($d)", ''),
    @($del.Substring(6), ''), @($van.Substring(6), ''), @('СТОП: во время чтения', ''), @('', ''))
  $bad = @()
  foreach ($c in $cases) { $v = Verdict03_74 $c[0]; $want = if ($c[1]) { "СТОП: REGRACE-03 остановка принята ($($c[1])): $($c[0])" } else { "НЕОЖИДАННАЯ ОСТАНОВКА: $($c[0])" }; if ($v -cne $want) { $bad += "$($c[0]) -> $v" } }
  S "    случаев $($cases.Count): принимаются $(@($cases | Where-Object { $_[1] }).Count), отклоняются $(@($cases | Where-Object { -not $_[1] }).Count), расхождений $($bad.Count)"; foreach ($x in $bad) { S "    расхождение: $x" }
  Need ($bad.Count -eq 0 -and $cases.Count -eq 26) 'разбор не тот' } $false '' 'R741'
# TESTFIX-03: те же остановки настоящие, от Windows, без гонки: подключ удаляется ровно в нужный момент
WT 'TESTFIX-03 настоящие остановки: подключ удалён до открытия (OpenChild), после открытия до RegQueryInfoKey (код 1018), до чтения значения (NtQueryValueKey 0xC000017C, код 1018) -> RegFail даёт текст, который REGRACE-03 принимает как свой вид' {
  $sub = 'Software\wt74race'; $f = 'HKEY_CURRENT_USER\Software\wt74race'; $res = @()
  DelTree741 'HKCU' 64 $sub
  $kr3 = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($sub); $h = [IntPtr]::Zero
  try {
    $h = [FiReg74]::Open('HKCU', $sub, 64)
    foreach ($c in @(@('tmp0', 'подключ исчез во время чтения'), @('tmp1', 'код 1018 RegQueryInfoKey, подключ удалён'), @('tmp2', 'код 1018 NtQueryValueKey, подключ удалён'))) {
      $n = $c[0]; $kr3.CreateSubKey($n).Close(); $ch = [IntPtr]::Zero; $m = ''
      try {
        if ($n -ne 'tmp0') { $ch = [FiReg74]::OpenChild($h, $n, $f, 64) }
        $kr3.DeleteSubKey($n)
        $a = 0; $b = 0
        if ($n -eq 'tmp0') { $ch = [FiReg74]::OpenChild($h, $n, $f, 64) } elseif ($n -eq 'tmp1') { $null = [FiReg74]::Stamp($ch, "$f\$n", [ref]$a, [ref]$b) } else { $null = [FiReg74]::Raw($ch, 'v', "$f\$n") }
      } catch { $m = RegFail "HKCU:\$sub" 64 $_ } finally { [FiReg74]::Close($ch, "$f\$n") }
      $v = Verdict03_74 $m; $ok = $m -and ($v -ceq "СТОП: REGRACE-03 остановка принята ($($c[1])): $m")
      $res += "${n}: $v$(if (-not $ok) { ' НЕ ТАК' })"
    }
  } finally { [FiReg74]::Close($h, $f); $kr3.Close(); DelTree741 'HKCU' 64 $sub }
  foreach ($x in $res) { S "    $x" }
  Need ($res.Count -eq 3 -and -not @($res | Where-Object { $_ -like '*НЕ ТАК' }).Count) 'настоящая остановка не принята' } $false '' 'R741'
# TESTFIX-02: Snap73 (ci/rev73_tests.ps1) на подставном ключе: исчезновение (код 2/1018) = повтор снимка, не больше 5 попыток;
# другая ошибка = исключение сразу. Подставной объект вместо $HKCU73 на время теста, потом настоящий возвращается
function global:FakeHive744([int]$failTimes, $ex, [bool]$inNames = $false) {   # $inNames: ошибка в GetValueNames, иначе в GetValueKind
  $st = [hashtable]::Synchronized(@{ opens = 0; fail = $failTimes; ex = $ex; names = $inNames })
  $hive = New-Object psobject -Property @{ St = $st }
  $hive | Add-Member ScriptMethod OpenSubKey {
    param($sub, $w) $this.St.opens++
    $k = New-Object psobject -Property @{ St = $this.St }
    $k | Add-Member ScriptMethod GetValueNames { if ($this.St.names -and $this.St.fail -gt 0) { $this.St.fail--; throw $this.St.ex }; @('a', 'b') }
    $k | Add-Member ScriptMethod GetValueKind { param($n) if ($n -eq 'b' -and $this.St.fail -gt 0) { $this.St.fail--; throw $this.St.ex }; 'String' }
    $k | Add-Member ScriptMethod GetValue { param($n, $d, $o) "v_$n" }
    $k | Add-Member ScriptMethod Close { }
    return $k }
  return $hive
}
WT 'TESTFIX-02 Snap73: ключ/значение исчезли во время снимка (IOException код 2, 1018 или 259) -> снимок повторяется и удаётся; исчезает 5 раз подряд -> исключение после 5 попыток; нет доступа -> исключение сразу, без повтора' {
  $real = $HKCU73; $res = @()
  try {
    foreach ($c in @(
        @('код 2, 2 раза', 2, [System.IO.IOException]::new('The specified registry key does not exist.', 2), 'OK', 3),
        @('код 1018, 1 раз', 1, [System.IO.IOException]::new('Illegal operation attempted on a registry key that has been marked for deletion.', 1018), 'OK', 2),
        @('0x80070002, 1 раз', 1, [System.IO.IOException]::new('not found', -2147024894), 'OK', 2),
        @('код 259 при перечислении, 2 раза', 2, [System.IO.IOException]::new('No more data is available.', 259), 'OK', 3, $true),
        @('0x80070103 при перечислении, 1 раз', 1, [System.IO.IOException]::new('No more data is available.', -2147024637), 'OK', 2, $true),
        @('код 2, всегда', 99, [System.IO.IOException]::new('The specified registry key does not exist.', 2), 'THROW', 5),
        @('нет доступа', 99, [System.UnauthorizedAccessException]::new('Access is denied.'), 'THROW', 1),
        @('другая IOException (код 5)', 99, [System.IO.IOException]::new('Access is denied.', 5), 'THROW', 1))) {
      $script:HKCU73 = FakeHive744 $c[1] $c[2] ([bool]$c[5]); $st = $script:HKCU73.St
      $got = 'OK'; $snap = $null
      try { $snap = Snap73 'HKCU:\Software\wt744fake' } catch { $got = 'THROW' }
      $ok = ($got -eq $c[3] -and $st.opens -eq $c[4] -and ($got -eq 'THROW' -or ($snap['a'][1] -eq 'v_a' -and $snap['b'][1] -eq 'v_b')))
      $res += "$($c[0]): $got, открытий $($st.opens) (ожидалось $($c[3]), $($c[4]))$(if (-not $ok) { ' НЕ ТАК' })"
    }
  } finally { $script:HKCU73 = $real }
  foreach ($x in $res) { S "    $x" }
  Need ((-not @($res | Where-Object { $_ -like '*НЕ ТАК' }).Count) -and ($HKCU73 -is [Microsoft.Win32.RegistryKey]) -and ($HKCU73.Name -eq 'HKEY_CURRENT_USER')) 'Snap73 ведёт себя не так' } $false '' 'R741'

# TESTFIX-04 (rev7.6, AUDIT-010): сама функция WT. «Ожидается СТОП» засчитывается только по ожидаемой причине: провал проверки
# теста, посторонняя ошибка кода теста и незаданная причина = FAIL. Строки вложенных WT идут в список, а не в сводку
function global:Log76([string]$t) { $null = "  $t" | Log }
function global:Marker76([string]$t) { $null = "  добавлено: $t" | Log }
function global:Helper76([string]$like) { Need $false "нет ожидаемой остановки «$like»: СТОП: другая причина" }
WT 'TESTFIX-04 WT при ожидаемом СТОП: провал проверки теста, незаданная причина, любая ошибка с посторонним текстом (код теста, Invoke-Expression, функция инструкции), даже если образец есть в логе = FAIL; причина в тексте ошибки или в строках лога, которые написала сама остановившаяся Invoke-Checked либо Compare-Lines = PASS; поддельные функции с этими именами = FAIL' {
  $keepS = ${function:global:S}; $global:CAP76 = @(); $m = 'образец76: SHA-256'; $rows = @(); $trap = @($b741[2] -split '\r?\n' | Where-Object { $_ -match '^  trap \{ \$m = ' })[0]
  try {
    ${function:global:S} = { param($t) $global:CAP76 += "$t" }
    WT 'a' { Need $false $m } $true $m 'T'
    WT 'b' { Helper76 $m } $true $m 'T'
    WT 'c' { "  $m" | Log; Need $false 'не то' } $true $m 'T'
    WT 'd' { throw "тест: $m" } $true $m 'T'
    WT 'e' { Compare-Lines @('a') @('b') $null $null $m } $true $m 'T'
    WT 'f' { Invoke-Expression "Need `$false '$m'" } $true $m 'T'
    WT 'g' { throw "СТОП: $m" } $true $m 'T'
    WT 'h' { Compare-Lines @('a') @('b') $null $null 'другое' } $true $m 'T'
    WT 'i' { Need $false $m } $false '' 'T'
    WT 'j' { Need $true $m } $false '' 'T'
    WT 'k' { throw 'посторонняя ошибка теста' } $true '' 'T'
    WT 'l' { throw 'посторонняя ошибка теста' } $true $m 'T'
    WT 'm' { "  $m" | Log; throw 'посторонняя ошибка теста' } $true $m 'T'
    WT 'n' { "  $m" | Log; $null = [int]::Parse('x') } $true $m 'T'
    WT 'o' { Compare-Lines @('a') @('b') $null $null $m } $true '' 'T'
    WT 'p' { Compare-Lines @('a') @($m) $null $null 'другое' } $true $m 'T'
    WT 'q' { } $true $m 'T'
    WT 'r' { "  $m" | Log; Invoke-Expression "throw 'посторонняя ошибка'" } $true $m 'T'
    WT 's' { Invoke-Expression "throw 'посторонняя ошибка'" } $true '' 'T'
    WT 't' { "  $m" | Log; Invoke-Expression "Need `$false 'посторонняя ошибка'" } $true $m 'T'
    WT 'u' { "  $m" | Log; Invoke-Expression "`$null = [int]::Parse('x')" } $true $m 'T'
    WT 'v' { "  $m" | Log; throw 'СТОП: cmd.exe /c exit 3 -> код 3' } $true $m 'T'
    WT 'w' { "  $m" | Log; Invoke-Expression "throw 'СТОП: cmd.exe /c exit 3 -> код 3'" } $true $m 'T'
    WT 'x' { "  $m" | Log; Invoke-Expression "Need `$false 'реестр изменилось (см. строки выше)'" } $true $m 'T'
    WT 'y' { Run cmd.exe /c 'set /a 7*1111&exit 3' } $true '7777' 'T'
    WT 'z' { Run cmd.exe /c 'set W=only-in-command&exit 3' } $true 'only-in-command' 'T'
    WT '1' { function VL { throw 'СТОП: fake command -> код 3' }; $m | Log; VL } $true $m 'T'
    WT '2' { Log76 $m; Invoke-Expression "function VL { throw 'СТОП: fake command -> код 3' }; VL" } $true $m 'T'
    WT '3' { Log76 $m; Invoke-Expression "function Invoke-Checked { throw 'СТОП: fake command -> код 3' }; Invoke-Checked" } $true $m 'T'
    WT '4' { Log76 $m; Invoke-Expression "function Compare-Lines { Need `$false 'реестр изменилось (см. строки выше)' }; Compare-Lines" } $true $m 'T'
    WT '5' { Log76 $m; Run cmd.exe /c 'exit 3' } $true $m 'T'
    WT '6' { Log76 $m; Compare-Lines @('a') @('b') $null $null 'другое' } $true $m 'T'
    WT '7' { try { Run cmd.exe /c 'exit 3' } finally { "  $m" | Log } } $true $m 'T'
    WT '8' { Run cmd.exe /c 'set /a 7*1111'; Run cmd.exe /c 'exit 3' } $true '7777' 'T'
    WT '9' { Invoke-Expression ("& {`n" + $trap + "`n  Run cmd.exe /c 'set /a 7*1111&exit 3'`n}") } $true '7777' 'T'   # как в блоке инструкции, с её trap
    WT 'A' { Marker76 $m; Compare-Lines @('a') @('b') $null $null 'другое' } $true $m 'T'
    WT 'B' { try { Compare-Lines @('a') @('b') $null $null 'другое' } finally { Marker76 $m } } $true $m 'T'
    WT 'C' { try { Run cmd.exe /c 'exit 3' } finally { Log76 $m } } $true $m 'T'
    WT 'D' { Invoke-Expression "function Invoke-Checked { LogW '> C:\x.exe a'; LogW '$m'; throw 'СТОП: C:\x.exe a -> код 3' }; Invoke-Checked" } $true $m 'T'
    WT 'E' { Compare-Lines @() @($m) '.' $null 'первое'; Compare-Lines @('a') @('b') $null $null 'другое' } $true $m 'T'
    WT 'F' { Compare-Lines @() @($m) '.' $null 'разрешено' } $false $m 'T'
    WT 'G' { Compare-Lines @() @('a') '.' $null 'разрешено' } $false $m 'T'
    WT 'H' { Compare-Lines @('a') @($m) $null $null 'другое' } $false $m 'T'
  } finally { ${function:global:S} = $keepS }
  $rows = @($global:CAP76 | Where-Object { $_ -match '^T (PASS|FAIL) ' }); foreach ($x in $rows) { S "    вложенный: $($x -replace '^T (PASS|FAIL) \|', '$1:')" }
  $got = @($rows | ForEach-Object { $_ -replace '^T (PASS|FAIL) \| (\w) \|.*$', '$2=$1' }) -join ' '
  $want = 'a=FAIL b=FAIL c=FAIL d=FAIL e=PASS f=PASS g=PASS h=FAIL i=FAIL j=PASS k=FAIL l=FAIL m=FAIL n=FAIL o=FAIL p=PASS q=FAIL r=FAIL s=FAIL t=FAIL u=FAIL v=FAIL w=FAIL x=FAIL y=PASS z=FAIL 1=FAIL 2=FAIL 3=FAIL 4=FAIL 5=FAIL 6=FAIL 7=FAIL 8=FAIL 9=PASS A=FAIL B=FAIL C=FAIL D=FAIL E=FAIL F=PASS G=FAIL H=FAIL'
  Need ($got -ceq $want) "получено $got, ожидается $want" } $false '' 'R741'

# ======== SEPNODE (rev7.5): у платформы своя копия Node 24.24.0, общий Node ПК (на VM 24.18.1, как у kaneki) не участвует ========
# Install-OwnNode и Set-StepPath берутся из текста инструкции как есть. В копии Install-OwnNode заменена ровно одна строка:
# вместо скачивания архив берётся из файла (настоящее скачивание и распаковку выполнил шаг 1 основного прогона).
$ownSeg = Cut741 $b741[0] '  function global:Install-OwnNode {' '  function global:Open-OwnPyZip {'   # rev7.6: дальше идут функции своей копии Python
$dlLine = 'Invoke-WebRequest -UseBasicParsing -Uri $NODEURL -OutFile $NODEZIP'
$main75 = @(Get-Content -Encoding UTF8 -LiteralPath $global:MAIN_LOG)
$e75 = -1; for ($i = 0; $i -lt $main75.Count; $i++) { if ($main75[$i] -like '*ШАГ 7: OK*') { $e75 = $i; break } }
$main75 = if ($e75 -gt 0) { @($main75[0..$e75]) } else { @() }
D741 "общий Node: $SHARED_CI; в PATH окна до шага 0 папок с node/npm: $(@($NODESHARED).Count) ($(@($NODESHARED) -join ' ; ')); своя копия: $NODEEXE"
Add-Type -AssemblyName System.IO.Compression
function global:Zip75([string]$path, $entries) {   # $entries = массив пар (имя в архиве, текст); имя с / на конце = папка
  if (Test-Path -LiteralPath $path) { Remove-Item -Force -LiteralPath $path }
  $fs = [IO.File]::Open($path, 'CreateNew'); $z = New-Object System.IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)
  try { foreach ($e in $entries) { $x = $z.CreateEntry($e[0]); if (-not $e[0].EndsWith('/')) { $s = $x.Open(); $b = [Text.Encoding]::UTF8.GetBytes($e[1]); $s.Write($b, 0, $b.Length); $s.Dispose() } } }
  finally { $z.Dispose(); $fs.Dispose() }
  return (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower()
}
# Выполнить копию Install-OwnNode с архивом $src в папке D:\wt\own_<name>; $anchor/$code = вставка кода теста перед строкой инструкции
function global:Own75([string]$name, [string]$src, [string]$sha, [string]$anchor = '', [string]$code = '') {
  $d = "D:\wt\own_$name"; if (Test-Path -LiteralPath $d) { Remove-Item -Recurse -Force -LiteralPath $d }; New-Item -ItemType Directory -Force $d | Out-Null
  $b = $ownSeg.Replace("`r`n", "`n"); Once741 $b $dlLine; $b = $b.Replace($dlLine, "Copy-Item -LiteralPath '$src' -Destination `$NODEZIP")
  if ($anchor) { Once741 $b $anchor; $b = $b.Replace($anchor, "$code`n$anchor") }
  $b = $b.Replace('function global:Install-OwnNode', 'function global:Install-OwnNode75')
  $keep = @($global:NODEDIR, $global:NODEZIP, $global:NODEZIPSHA); $m = ''
  try {
    $global:NODEDIR = "$d\node-v24.24.0-win-x64"; $global:NODEZIP = "$d\node.zip"; if ($sha) { $global:NODEZIPSHA = $sha }
    Invoke-Expression $b
    try { $null = Install-OwnNode75 } catch { $m = "$_" }
  } finally { $global:NODEDIR = $keep[0]; $global:NODEZIP = $keep[1]; $global:NODEZIPSHA = $keep[2] }
  $files = if (Test-Path -LiteralPath "$d\node-v24.24.0-win-x64") { @([IO.Directory]::GetFiles("$d\node-v24.24.0-win-x64", '*', 'AllDirectories')).Count } else { -1 }
  $lock = ''; if (Test-Path -LiteralPath "$d\node.zip") { try { ([IO.File]::Open("$d\node.zip", 'Open', 'ReadWrite', 'None')).Dispose() } catch { $lock = "архив остался открыт: $($_.Exception.Message)" } }
  return [pscustomobject]@{ Msg = $m; Files = $files; Dir = "$d\node-v24.24.0-win-x64"; Root = $d; Lock = $lock }
}
$T75 = 'node-v24.24.0-win-x64/'
$good75 = @(@($T75, ''), @("${T75}node.exe", 'fake node'), @("${T75}npm.cmd", '@echo x'), @("${T75}node_modules/", ''), @("${T75}node_modules/npm/bin/npm-cli.js", '// x'), @("${T75}LICENSE", 'text'))
$gz75 = 'D:\wt\good75.zip'; $gs75 = Zip75 $gz75 $good75

WT 'SEPNODE-01 основной прогон: шаг 1 скачал официальный архив Node 24.24.0 (SHA-256 97cde0e6…), распаковал 1995 файлов в D:\crypto_platform, node.exe подписан OpenJS; все запуски node в шагах 0-7 только из своей копии' {
  $a = @($main75 | Where-Object { $_ -like '  архив Node: *' -or $_ -like '  своя копия Node: *' -or $_ -like '  node.exe: *' }); foreach ($x in $a) { S "    $($x.Trim().Substring(0, [Math]::Min(230, $x.Trim().Length)))" }
  Need (@($main75 | Where-Object { $_ -ceq '  архив Node: https://nodejs.org/dist/v24.24.0/node-v24.24.0-win-x64.zip | SHA-256 97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc (официальный)' }).Count -eq 1) 'нет строки об официальном архиве'
  Need (@($main75 | Where-Object { $_ -ceq '  своя копия Node: D:\crypto_platform\node-v24.24.0-win-x64 | файлов 1995, каждый совпал с архивом' }).Count -eq 1) 'нет строки о распаковке 1995 файлов'
  $runs = @($main75 | Where-Object { $_ -match '^> (\S*node(\.exe)?|.*\\node\.exe) ' }); $own = @($runs | Where-Object { $_.StartsWith('> D:\crypto_platform\node-v24.24.0-win-x64\node.exe ') })
  $sharedRuns = @($main75 | Where-Object { $_.StartsWith('> ') -and $_.Substring(2).StartsWith($SHARED_CI, [StringComparison]::OrdinalIgnoreCase) })
  S "    запусков node: $($runs.Count), из своей копии: $($own.Count); запусков чего-либо из папки общего Node: $($sharedRuns.Count)"
  Need ($runs.Count -ge 17 -and $own.Count -eq $runs.Count -and $sharedRuns.Count -eq 0) 'запускался не тот node' } $false '' 'R741'
WT 'SEPNODE-02 независимая сверка (Python zipfile, не код инструкции): файлы своей копии на диске = файлы архива, лишних и пропущенных нет, SHA-256 архива официальный' {
  [IO.File]::WriteAllText('D:\wt\zipcmp75.py', @"
import hashlib, os, sys, zipfile
z, d = sys.argv[1], sys.argv[2]
top = 'node-v24.24.0-win-x64/'
print('zip', hashlib.sha256(open(z, 'rb').read()).hexdigest())
a = {}
with zipfile.ZipFile(z) as f:
    for i in f.infolist():
        if not i.is_dir():
            assert i.filename.startswith(top), i.filename
            a[i.filename[len(top):]] = hashlib.sha256(f.read(i)).hexdigest()
b = {}
for r, _, fs in os.walk(d):
    for n in fs:
        p = os.path.join(r, n)
        b[os.path.relpath(p, d).replace(os.sep, '/')] = hashlib.sha256(open(p, 'rb').read()).hexdigest()
print('files', len(a), len(b), 'diff', len(set(a.items()) ^ set(b.items())))
"@, (New-Object System.Text.UTF8Encoding $false))
  $o = @(& $CHKPY -I -B D:\wt\zipcmp75.py $NODEZIP $NODEDIR); foreach ($x in $o) { S "    $x" }
  Need ($o.Count -eq 2 -and $o[0] -ceq 'zip 97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc' -and $o[1] -ceq 'files 1995 1995 diff 0') 'не совпало' } $false '' 'R741'
WT 'SEPNODE-03 общий Node ПК под контролем: его папка в обязательном снимке шага 3, глобальные пакеты (%APPDATA%\npm, в том числе по его встроенному npmrc) в снимке, SHA-256 и версия 24.18.1 его node.exe в shared_node_before.txt' {
  $rq = @(Get-Content -Encoding UTF8 "$CP741\snapshot_required.txt"); $op = @(Get-Content -Encoding UTF8 "$CP741\snapshot_optional.txt"); $sn = @(Get-Content -Encoding UTF8 "$CP741\shared_node_before.txt")
  foreach ($x in $sn) { S "    $x" }
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath "$SHARED_CI\node.exe").Hash.ToLower()
  Need ($rq -contains $SHARED_CI -and $rq -contains $NODEDIR) "в обязательных нет общего Node или своей копии: $($rq -join ' ; ')"
  Need ($op -contains "$env:APPDATA\npm") "в необязательных нет $env:APPDATA\npm: $($op -join ' ; ')"
  Need ($sn -contains "FILE|$SHARED_CI\node.exe|$h|24.18.1") 'нет строки node.exe 24.18.1'
  # снимок: JSON, по строке на путь, обратная коса записана двумя
  $snap = [IO.File]::ReadAllText("$CP741\snapshot_before.json", [Text.Encoding]::UTF8); $q = { param($p) [regex]::Escape($p.Replace('\', '\\')) }
  $ks = [regex]::Matches($snap, '(?im)^"' + (& $q "$SHARED_CI\") + '[^"]+": ').Count; $kg = [regex]::Matches($snap, '(?im)^"' + (& $q "$env:APPDATA\npm\node_modules\wt-global\package.json") + '": ').Count
  $disk = @([IO.Directory]::GetFiles($SHARED_CI, '*', 'AllDirectories')).Count
  S "    в снимке путей внутри общего Node: $ks (файлов на диске $disk); глобальный пакет wt-global: $kg"
  Need ($ks -ge $disk -and $kg -eq 1) 'снимок неполный'
  if (Test-Path -LiteralPath "$SHARED_CI\node_modules\npm\npmrc") {
    $r = @($main75 | Where-Object { $_ -like "> $NODEEXE $NPMCLI config get prefix --userconfig=$SHARED_CI\node_modules\npm\npmrc *" }); S "    запусков своего npm с npmrc общего Node: $($r.Count)"; Need ($r.Count -eq 1) 'встроенный npmrc общего Node не прочитан' } } $false '' 'R741'
WT 'SEPNODE-04 ДОКАЗАТЕЛЬСТВО: на этой же машине с общим Node 24.18.1 первым в PATH шаг 0 редакции 7.4.3 -> СТОП (нужен 24.24.0 на весь ПК), шаг 0 этой редакции (7.5 и новее) -> ШАГ 0: OK' {
  $md743 = [IO.File]::ReadAllText("$PSScriptRoot\proof\INSTALL_CHECK.rev743.md", [Text.Encoding]::UTF8); $sh = (Get-FileHash -Algorithm SHA256 -LiteralPath "$PSScriptRoot\proof\INSTALL_CHECK.rev743.md").Hash.ToLower()
  Need ($sh -eq '63723741a4c36abfac8a8ebb7f56e5cebb71d66282cef6faf3c465a7952458bf') "доказательство не та редакция: $sh"
  $res = @{}; $oldP = $env:Path
  foreach ($c in @(@('743', (Blocks741 $md743)[0]), @('75', $b741[0]))) {
    $d = "D:\wt\p75_$($c[0])"; if (Test-Path -LiteralPath $d) { Remove-Item -Recurse -Force -LiteralPath $d }; New-Item -ItemType Directory -Force $d | Out-Null
    [IO.File]::WriteAllText("$d.ps1", $c[1].Replace('D:\crypto_platform', $d), (New-Object System.Text.UTF8Encoding $true))
    try { $env:Path = $global:PATH_ORIG; $null = Quiet741 { & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$d.ps1" 2>&1 | ForEach-Object { "$_" } } } finally { $env:Path = $oldP }
    $lg = @(Get-ChildItem -LiteralPath $d -Filter 'install_log_*.txt'); $t = if ($lg.Count) { [IO.File]::ReadAllText($lg[0].FullName, [Text.Encoding]::UTF8) } else { '' }
    $res[$c[0]] = $t; S "    редакция $(if ($c[0] -eq '75') { '7.6' } else { '7.4.3' }): $(@($t -split "`r?`n" | Where-Object { $_ -match '^СТОП|^ШАГ 0: OK|общий Node' }) -join ' || ')"
  }
  Need ($res['743'] -match 'СТОП: .*node\.exe не из официального Node 24\.24\.0' -and $res['743'] -notmatch 'ШАГ 0: OK') '7.4.3 не остановилась на общем Node'
  Need ($res['75'] -match '(?m)^ШАГ 0: OK' -and $res['75'] -match [regex]::Escape($SHARED_CI) -and $res['75'] -notmatch 'СТОП') '7.5 не прошла' } $false '' 'R741'
function global:Path75([string[]]$dirs, [scriptblock]$sb) {   # Set-StepPath на подставном PATH; переменные окна возвращаются
  $k = @($env:Path, $global:PATH_ORIG, $global:PATH_STEPS, $global:NODESHARED)
  try { $env:Path = $dirs -join ';'; $global:PATH_STEPS = ''; & $sb } finally { $env:Path = $k[0]; $global:PATH_ORIG = $k[1]; $global:PATH_STEPS = $k[2]; $global:NODESHARED = $k[3] }
}
$P75 = 'D:\wt\path75'; if (Test-Path -LiteralPath $P75) { Remove-Item -Recurse -Force -LiteralPath $P75 }
foreach ($n in 'a', 'b', 'tools', 'd e', 'nope_later', 'py') { New-Item -ItemType Directory -Force "$P75\$n" | Out-Null }
Copy-Item -LiteralPath "$SHARED_CI\node.exe" -Destination "$P75\a\node.exe"; Set-Content -Encoding ASCII "$P75\b\npm.cmd" '@echo x'; Set-Content -Encoding ASCII "$P75\tools\tool.cmd" '@echo tool'
Set-Content -Encoding ASCII "$P75\d e\node.bat" '@echo x'; Set-Content -Encoding ASCII "$P75\py\npm.cmd" '@echo x'; Copy-Item -LiteralPath "$env:WINDIR\System32\whoami.exe" -Destination "$P75\py\python3.14t.exe"
WT 'SEPNODE-05 Set-StepPath: несколько общих Node в PATH (node.exe, npm.cmd, node.bat, кавычки, повтор в другом регистре) -> все убраны из окна и запомнены, остальные папки на месте и в том же порядке; cmd.exe и поиск по имени находят только свою копию' {
  $sys = "$env:WINDIR\System32"
  Path75 @("$P75\a", $sys, "$P75\tools", "$P75\b\", "`"$P75\d e`"", ($P75.ToUpper() + '\A\'), "$P75\missing", '') {
    $null = Set-StepPath
    S "    PATH окна: $env:Path"; S "    общий Node: $($NODESHARED -join ' ; ')"
    Need ($env:Path -ceq "$NODEDIR;$sys;$P75\tools;$P75\missing") 'PATH окна не тот'
    Need ((@($NODESHARED) -join '|') -ieq "$P75\a|$P75\b|$P75\d e") 'папки общего Node не те'
    $v = @(cmd.exe /c 'node --version'); $w = @(where.exe node); $g = @(Get-Command node, node.exe, npm -CommandType Application, ExternalScript -All -ErrorAction SilentlyContinue | ForEach-Object { Split-Path $_.Source } | Select-Object -Unique)
    S "    cmd node --version: $v; where node: $($w -join ' ; '); Get-Command node/npm: $($g -join ' ; ')"
    Need ("$v" -ceq 'v24.24.0' -and $w.Count -eq 1 -and $w[0] -ieq $NODEEXE -and $g.Count -eq 1 -and $g[0] -ieq $NODEDIR) 'по имени находится чужой node'
    Need ($global:PATH_ORIG -like "$P75\a;*") 'исходный PATH не запомнен' } } $false '' 'R741'
WT 'SEPNODE-06 шаг 0 вставлен в то же окно ещё раз: PATH и список общих Node те же, что в первый раз' {
  Path75 @("$P75\a", "$env:WINDIR\System32", "$P75\b") {
    $null = Set-StepPath; $p1 = $env:Path; $s1 = @($NODESHARED) -join '|'; $o1 = $global:PATH_ORIG
    $null = Set-StepPath; S "    общий Node: $s1 -> $(@($NODESHARED) -join '|')"
    Need ($env:Path -ceq $p1 -and (@($NODESHARED) -join '|') -ceq $s1 -and $s1 -and $global:PATH_ORIG -ceq $o1) 'второй раз иначе' } } $false '' 'R741'
WT 'SEPNODE-06b PATH окна изменён между двумя шагами 0 -> СТОП (общий Node нельзя потерять из снимка)' {
  Path75 @("$P75\a", "$env:WINDIR\System32") { $null = Set-StepPath; $env:Path += ";$P75\b"; $null = Set-StepPath } } $true 'PATH окна изменился после прошлого шага 0' 'R741'
# rev7.6: требование изменилось (22.12 ПК kaneki: папка WindowsApps профиля SYSTEM в PATH): отказ в доступе = папка убирается из
# PATH окна и пишется в лог. Главное из старого теста остаётся: «не читается» не принимается молча за «общего Node нет».
WT 'SEPNODE-07 в папку из PATH Windows не пускает (в ней лежит node.exe) -> убрана из PATH окна, запись в логе, по имени из неё ничего не запускается; остальной PATH тот же' {
  $q = "$P75\deny"; New-Item -ItemType Directory -Force $q | Out-Null; Copy-Item -LiteralPath "$env:WINDIR\System32\whoami.exe" -Destination "$q\node.exe"; Copy-Item -LiteralPath "$env:WINDIR\System32\whoami.exe" -Destination "$q\wt76only.exe"
  icacls $q /deny "${me}:(RD)" | Out-Null; $n0 = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG).Count
  try {
    Path75 @("$P75\tools", $q, "$env:WINDIR\System32", "`"$q\`"") {
      $start = { try { $si = New-Object System.Diagnostics.ProcessStartInfo 'wt76only.exe'; $si.UseShellExecute = $false; $si.RedirectStandardOutput = $true; $pr = [System.Diagnostics.Process]::Start($si); $t = $pr.StandardOutput.ReadToEnd().Trim(); $pr.WaitForExit(); "запустился ($t)" } catch { 'не найден' } }
      $before = & $start; $null = Set-StepPath
      $lg = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Select-Object -Skip $n0 | Where-Object { $_ -like "  PATH: в папку $q* Windows не пускает этого пользователя: убрана из PATH этого окна*" })
      $after = & $start; $g = @(Get-Command wt76only.exe -ErrorAction SilentlyContinue)
      S "    PATH окна: $env:Path"; S "    запуск wt76only.exe по имени: до Set-StepPath $before, после: $after; Get-Command: $($g.Count); строк в логе $($lg.Count)"
      Need ($env:Path -ceq "$NODEDIR;$P75\tools;$env:WINDIR\System32" -and @($NODESHARED).Count -eq 0 -and $lg.Count -eq 2 -and $before -like 'запустился*' -and $after -ceq 'не найден' -and $g.Count -eq 0) 'папка не убрана или не записана'
      $v = "$(cmd.exe /c 'node --version')"; Need ($v -ceq 'v24.24.0') "node по имени: $v" }
  } finally { icacls $q /remove:d $me | Out-Null } } $false '' 'R741'
WT 'SEPNODE-07b другая ошибка чтения папки PATH (junction в никуда; файл вместо папки) -> по-прежнему СТОП' {
  $j = "$P75\jnone"; New-Item -ItemType Directory -Force "$P75\gone" | Out-Null; $null = cmd.exe /c mklink /J $j "$P75\gone"; [IO.Directory]::Delete("$P75\gone"); [IO.File]::WriteAllText("$P75\afile", 'x')
  try { $m1 = Msg741 { Path75 @("$env:WINDIR\System32", $j) { $null = Set-StepPath } }; $m2 = Msg741 { Path75 @("$env:WINDIR\System32", "$P75\afile") { $null = Set-StepPath } } } finally { cmd.exe /c rmdir $j | Out-Null }
  S "    junction в никуда: $m1 | файл: $m2"
  Need ($m1 -like 'СТОП: содержимое папки *jnone не читается*' -and $m2 -like 'СТОП: *afile существует, но это не папка') 'не остановлено' } $false '' 'R741'
WT 'SEPNODE-08 общего Node нет вовсе -> работает: список пуст, снимок общего Node = «папок 0», обязательные пути шага 3 без пустых строк' {
  Path75 @("$env:WINDIR\System32", "$P75\tools") {
    $null = Set-StepPath; $st = SharedNodeState; $rq = @('x', $NODEDIR) + @($NODESHARED)
    S "    общих: $(@($NODESHARED).Count); состояние: $($st -join ' | '); обязательных: $($rq.Count)"
    Need (@($NODESHARED).Count -eq 0 -and $st.Count -eq 1 -and $st[0] -ceq 'папок с общим Node в PATH: 0' -and $rq.Count -eq 2) 'не пусто' } } $false '' 'R741'
WT 'SEPNODE-09 архив Node подменён на байт, обрезан или вместо него страница HTML -> СТОП на SHA-256, ничего не распаковано, архив закрыт' {
  $o = [IO.File]::ReadAllBytes($NODEZIP); $res = @()
  $f1 = [byte[]]$o.Clone(); $f1[1000000] = $f1[1000000] -bxor 1; [IO.File]::WriteAllBytes('D:\wt\z75_flip.zip', $f1)
  $f2 = New-Object byte[] ($o.Length - 1); [Array]::Copy($o, $f2, $f2.Length); [IO.File]::WriteAllBytes('D:\wt\z75_cut.zip', $f2); [IO.File]::WriteAllText('D:\wt\z75_html.zip', '<html>502</html>')
  foreach ($n in 'flip', 'cut', 'html') { $r = Own75 "z$n" "D:\wt\z75_$n.zip" ''; $res += ($r.Msg -like 'СТОП: архив Node не официальный: SHA-256 *' -and $r.Files -eq -1 -and -not $r.Lock); S "    ${n}: $($r.Msg) | файлов $($r.Files) $($r.Lock)"; Remove-Item -Force "D:\wt\z75_$n.zip" }
  Need ($res.Count -eq 3 -and $res -notcontains $false) 'подменённый архив не остановлен' } $false '' 'R741'
WT 'SEPNODE-10 архив с опасными именами (хеш в тесте подставлен) -> СТОП до записи этого файла, вне папки ничего не создано: .., диск, обратная коса, пустая часть, чужая папка, абсолютное имя, точка в конце, поток NTFS, повтор имени в другом регистре' {
  $bad = @(); $n = 0
  foreach ($c in @(@('../evil75.txt', 'имя вне папки'), @("${T75}../evil75.txt", 'недопустимое имя'), @("${T75}a/../../evil75.txt", 'недопустимое имя'), @("${T75}C:/evil75.txt", 'недопустимое имя'), @("${T75}a\..\..\evil75.txt", 'недопустимое имя'),
      @("${T75}a//evil75.txt", 'недопустимое имя'), @('other/evil75.txt', 'имя вне папки'), @('/evil75.txt', 'имя вне папки'), @('NODE-v24.24.0-win-x64/evil75.txt', 'имя вне папки'), @("${T75}evil75.txt.", 'недопустимое имя'), @("${T75}LICENSE:evil75", 'недопустимое имя'), @("${T75}license", 'имя встречается дважды'))) {
    $n++; $z = 'D:\wt\evil75.zip'; $h = Zip75 $z ($good75 + , @($c[0], 'evil')); $r = Own75 'evil' $z $h
    $made = @([IO.Directory]::GetFileSystemEntries($r.Root) | ForEach-Object { Split-Path -Leaf $_ }); $out = @('D:\wt\evil75.txt', 'D:\evil75.txt', 'C:\evil75.txt', "$($r.Root)\evil75.txt", "$($r.Dir)\evil75.txt" | Where-Object { Test-Path -LiteralPath $_ })
    $ok = ($r.Msg -like "СТОП: архив Node: $($c[1])*" -and $made.Count -eq 2 -and $made -ccontains 'node-v24.24.0-win-x64' -and $made -ccontains 'node.zip' -and $out.Count -eq 0 -and $r.Files -eq 4 -and -not $r.Lock)
    S "    $($c[0]) -> $($r.Msg)$(if (-not $ok) { " НЕ ТАК: $($made -join ',') | $($out -join ',') | файлов $($r.Files) $($r.Lock)" })"; if (-not $ok) { $bad += $c[0] }
  }
  Need ($n -eq 12 -and $bad.Count -eq 0) "не остановлено: $($bad -join ' | ')" } $false '' 'R741'
WT 'SEPNODE-11 во время распаковки в папку подложен файл, изменён или удалён распакованный -> СТОП (сверка диска с архивом)' {
  $an = '      $disk = [IO.Directory]::GetFiles($NODEDIR,'; $res = @()
  foreach ($c in @(@('extra', '[IO.File]::WriteAllText("$NODEDIR\node_modules\npm\bin\evil.js", "x")', 'СТОП: в папке своей копии Node лишний файл: *evil.js'), @('alter', '[IO.File]::AppendAllText("$NODEDIR\npm.cmd", " ")', 'СТОП: файл распакован с искажением: *npm.cmd'), @('gone', '[IO.File]::Delete("$NODEDIR\LICENSE")', 'СТОП: распаковано файлов 3, в архиве 4'))) {
    $r = Own75 "inj_$($c[0])" $gz75 $gs75 $an $c[1]; S "    $($c[0]): $($r.Msg)"; $res += ($r.Msg -like $c[2] -and -not $r.Lock) }
  Need ($res.Count -eq 3 -and $res -notcontains $false) 'подмена не замечена' } $false '' 'R741'
WT 'SEPNODE-12 архив или папка своей копии уже есть -> СТОП, чужие файлы не тронуты' {
  $an = '    Need (-not (PathStrict $NODEZIP)) "уже есть $NODEZIP"'
  $r1 = Own75 'have1' $gz75 $gs75 $an '[IO.File]::WriteAllText($NODEZIP, "mine")'; $t1 = [IO.File]::ReadAllText("$($r1.Root)\node.zip")
  $r2 = Own75 'have2' $gz75 $gs75 $an '$null = [IO.Directory]::CreateDirectory($NODEDIR); [IO.File]::WriteAllText("$NODEDIR\mine.txt", "mine")'; $t2 = [IO.File]::ReadAllText("$($r2.Dir)\mine.txt")
  S "    архив: $($r1.Msg) | папка: $($r2.Msg)"
  Need ($r1.Msg -like 'СТОП: уже есть *node.zip' -and $r1.Files -eq -1 -and $t1 -ceq 'mine' -and $r2.Msg -like 'СТОП: уже есть *node-v24.24.0-win-x64' -and $r2.Files -eq 1 -and $t2 -ceq 'mine' -and -not (Test-Path -LiteralPath "$($r2.Root)\node.zip")) 'не остановлено или тронуто' } $false '' 'R741'
WT 'SEPNODE-13 архив закреплён от проверки SHA-256 до конца распаковки: запись, удаление и переименование отклонены; если архив уже открыт на запись другой программой -> СТОП' {
  $global:TRY75 = @()
  $r = Own75 'hold' $gz75 $gs75 '      $fs.Position = 0' 'foreach ($op in "write", "delete", "rename") { try { if ($op -eq "write") { ([IO.File]::Open($NODEZIP, "Open", "Write", "ReadWrite, Delete")).Dispose() } elseif ($op -eq "delete") { [IO.File]::Delete($NODEZIP) } else { [IO.File]::Move($NODEZIP, "$NODEZIP.x") }; $global:TRY75 += "$op прошло" } catch { $global:TRY75 += "$op отклонено" } }'
  $global:W75 = $null
  try { $r2 = Own75 'busy' $gz75 $gs75 '    $fs = [IO.File]::Open($NODEZIP,' '$global:W75 = [IO.File]::Open($NODEZIP, "Open", "ReadWrite", "ReadWrite, Delete")' } finally { if ($global:W75) { $global:W75.Dispose() } }
  S "    при закреплении: $($global:TRY75 -join ', '); итог [$($r.Msg)] файлов $($r.Files) | открыт на запись: $($r2.Msg) файлов $($r2.Files)"
  Need (($global:TRY75 -join ',') -ceq 'write отклонено,delete отклонено,rename отклонено' -and $r.Msg -ceq '' -and $r.Files -eq 4 -and $r2.Msg -ne '' -and $r2.Files -eq -1) 'архив не закреплён' } $false '' 'R741'
WT 'SEPNODE-14 контроль: тот же код на правильном маленьком архиве -> без остановки, 4 файла с тем же содержимым, пустая папка создана, архив закрыт' {
  $r = Own75 'ok' $gz75 $gs75
  $t = [IO.File]::ReadAllText("$($r.Dir)\node_modules\npm\bin\npm-cli.js"); S "    [$($r.Msg)] файлов $($r.Files), npm-cli.js = $t $($r.Lock)"
  Need ($r.Msg -ceq '' -and $r.Files -eq 4 -and $t -ceq '// x' -and -not $r.Lock) 'не распакован' } $false '' 'R741'
WT 'SEPNODE-20 папка назначения подменена ссылкой (junction) во время распаковки -> СТОП до записи содержимого (снаружи только пустой файл); подложенная ссылка на пустую папку -> СТОП; то же с папкой всей копии' {
  $res = @(); $o = 'D:\wt\out75'; if (Test-Path -LiteralPath $o) { Remove-Item -Recurse -Force -LiteralPath $o }; New-Item -ItemType Directory -Force "$o\a", "$o\b", "$o\c" | Out-Null
  $jn = { param($link, $to) "[IO.Directory]::Delete($link, `$true); `$null = cmd.exe /c mklink /J $link $to" }
  $a1 = '        $in = $e.Open(); $out = $null'
  $r1 = Own75 'jn1' $gz75 $gs75 $a1 ('if ($rel -ceq "node_modules/npm/bin/npm-cli.js") { $L75 = "$NODEDIR\node_modules\npm\bin"; ' + (& $jn '$L75' "$o\a") + ' }')
  $r2 = Own75 'jn2' $gz75 $gs75 '      foreach ($e in $za.Entries) {' (& $jn '$NODEDIR' "$o\b")
  $r3 = Own75 'jn3' $gz75 $gs75 "      foreach (`$f in @(`$NODEDIR) + [IO.Directory]::GetFileSystemEntries(" "`$null = cmd.exe /c mklink /J `"`$NODEDIR\node_modules\extra`" $o\c"
  foreach ($x in @(@('папка внутри', $r1, "$o\a\npm-cli.js"), @('папка всей копии', $r2, "$o\b\node.exe"))) {
    $n = @([IO.Directory]::GetFiles((Split-Path $x[2]), '*', 'AllDirectories')); $len = if (Test-Path -LiteralPath $x[2]) { (Get-Item -LiteralPath $x[2]).Length } else { -1 }
    S "    $($x[0]): $($x[1].Msg) | снаружи файлов $($n.Count), длина $len"; $res += ($x[1].Msg -like "СТОП: файл своей копии Node * на самом деле $($x[2]) (папку подменили ссылкой)*" -and $n.Count -eq 1 -and $len -eq 0)
  }
  S "    ссылка на пустую папку: $($r3.Msg)"; $res += ($r3.Msg -like 'СТОП: в своей копии Node ссылка вместо файла или папки: *\node_modules\extra')
  cmd.exe /c rmdir "$($r1.Dir)\node_modules\npm\bin" | Out-Null; cmd.exe /c rmdir "$($r2.Dir)" | Out-Null; cmd.exe /c rmdir "$($r3.Dir)\node_modules\extra" | Out-Null
  Need ($res.Count -eq 3 -and $res -notcontains $false) 'подмена папки не остановлена' } $false '' 'R741'
WT 'SEPNODE-21 после сверки пути и до записи содержимого папку с открытым файлом не переименовать (обычное переименование и POSIX): отказ для bin, node_modules, папки копии и папки над ней; файл записан на своё место; контроль: без открытого файла тот же вызов переименовывает' {
  if (-not ('FiRen75' -as [type])) { Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices;
public static class FiRen75 {
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool MoveFileExW(string a, string b, uint f);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateFileW(string p, uint acc, uint share, IntPtr sa, uint disp, uint flags, IntPtr t);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetFileInformationByHandle(IntPtr h, int cls, IntPtr buf, uint len);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  // код Windows, 0 = переименовано
  public static int Plain(string a, string b) { return MoveFileExW(a, b, 0) ? 0 : Marshal.GetLastWin32Error(); }
  // FileRenameInfoEx (22), флаг FILE_RENAME_POSIX_SEMANTICS (2); дескриптор папки с правом DELETE, общий доступ разрешён весь
  public static int Posix(string a, string b) {
    IntPtr h = CreateFileW(a, 0x00110000, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
    if (h == new IntPtr(-1)) return 100000 + Marshal.GetLastWin32Error();
    byte[] n = System.Text.Encoding.Unicode.GetBytes(b); int o = IntPtr.Size == 8 ? 20 : 12; int len = o + n.Length + 2;
    IntPtr p = Marshal.AllocHGlobal(len);
    try {
      for (int i = 0; i < len; i++) Marshal.WriteByte(p, i, 0);
      Marshal.WriteInt32(p, 0, 2); Marshal.WriteInt32(p, o - 4, n.Length); Marshal.Copy(n, 0, new IntPtr(p.ToInt64() + o), n.Length);
      return SetFileInformationByHandle(h, 22, p, (uint)len) ? 0 : Marshal.GetLastWin32Error();
    } finally { Marshal.FreeHGlobal(p); CloseHandle(h); }
  }
}
'@ }
  $c = 'D:\wt\ren75'; if (Test-Path -LiteralPath $c) { Remove-Item -Recurse -Force -LiteralPath $c }; New-Item -ItemType Directory -Force "$c\p\in", "$c\q\in" | Out-Null; [IO.File]::WriteAllText("$c\p\in\f.txt", 'x'); [IO.File]::WriteAllText("$c\q\in\f.txt", 'x')
  $k1 = [FiRen75]::Plain("$c\p", "$c\p2"); $k2 = [FiRen75]::Posix("$c\q", "$c\q2"); $ctl = ($k1 -eq 0 -and $k2 -eq 0 -and (Test-Path -LiteralPath "$c\p2\in\f.txt") -and (Test-Path -LiteralPath "$c\q2\in\f.txt") -and -not (Test-Path -LiteralPath "$c\p") -and -not (Test-Path -LiteralPath "$c\q"))
  S "    контроль, файл закрыт: обычное код $k1, POSIX код $k2; обе папки переименованы: $ctl"
  $global:REN75 = @(); $global:LEN75 = @()
  $r = Own75 'ren' $gz75 $gs75 '          $in.CopyTo($out)' @'
          if ($rel -ceq 'node_modules/npm/bin/npm-cli.js') {
            foreach ($q in "$NODEDIR\node_modules\npm\bin", "$NODEDIR\node_modules", $NODEDIR, [IO.Path]::GetDirectoryName($NODEDIR)) {
              $global:REN75 += [pscustomobject]@{ P = $q; Plain = [FiRen75]::Plain($q, "${q}_moved"); Posix = [FiRen75]::Posix($q, "${q}_moved"); Moved = [IO.Directory]::Exists("${q}_moved"); Real = [FiInput741]::PathOf($out.SafeFileHandle.DangerousGetHandle()); Want = $dst }
            }
            $global:LEN75 += $out.Length
          }
'@
  foreach ($x in $global:REN75) { S "    $($x.P): обычное код $($x.Plain), POSIX код $($x.Posix), переименована: $($x.Moved), путь файла прежний: $($x.Real -ceq $x.Want)" }
  $no = @($global:REN75 | Where-Object { $_.Plain -in 5, 32 -and $_.Posix -in 5, 32 -and -not $_.Moved -and $_.Real -ceq $_.Want })
  $t = [IO.File]::ReadAllText("$($r.Dir)\node_modules\npm\bin\npm-cli.js"); S "    итог [$($r.Msg)] файлов $($r.Files), npm-cli.js = $t, длина файла в момент попыток: $($global:LEN75 -join ',') $($r.Lock)"
  Need ($ctl -and $global:REN75.Count -eq 4 -and $no.Count -eq 4 -and ($global:LEN75 -join ',') -ceq '0' -and $r.Msg -ceq '' -and $r.Files -eq 4 -and $t -ceq '// x' -and -not $r.Lock) 'папку с открытым файлом удалось переименовать, или файл не на месте' } $false '' 'R741'
WT 'SEPNODE-15 общий Node или его глобальный пакет изменился между шагом 3 и шагом 7 -> СТОП шага 7; без изменений тот же шаг 7 -> ШАГ 7: OK' {
  $sd = 'D:\wt\shared75'; if (Test-Path -LiteralPath $sd) { Remove-Item -Recurse -Force -LiteralPath $sd }
  New-Item -ItemType Directory -Force "$sd\node_modules\npm\lib", "$sd\node_modules\some-global" | Out-Null
  Copy-Item -LiteralPath "$SHARED_CI\node.exe", "$SHARED_CI\npm.cmd" -Destination $sd; Set-Content -Encoding ASCII "$sd\node_modules\npm\lib\cli.js" '// shared npm'; Set-Content -Encoding ASCII "$sd\node_modules\some-global\index.js" '// global'
  $gp = "$env:APPDATA\npm\node_modules\wt-global\package.json"; $keepS = $global:NODESHARED; $res = @()
  $d = Fresh741 'sep15'
  try {
    $global:NODESHARED = @($keepS) + $sd
    Push-Location -LiteralPath $d
    try {
      Invoke-Expression $b741[3] | Out-Null
      foreach ($c in @(@("$sd\node_modules\npm\lib\cli.js", 'файл npm общего Node'), @("$sd\node.exe", 'node.exe общего Node'), @($gp, 'глобальный пакет'))) {
        $w = (Get-Item -LiteralPath $c[0]).LastWriteTimeUtc; $m = ''; $n0 = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG).Count
        $f = [IO.File]::Open($c[0], 'Open', 'ReadWrite'); $len = $f.Length; $null = $f.Seek(0, 'End'); $f.WriteByte(32); $f.Dispose()   # дописан один байт
        try { try { Invoke-Expression $b741[7] | Out-Null } catch { $m = "$_" } } finally { $f = [IO.File]::Open($c[0], 'Open', 'ReadWrite'); $f.SetLength($len); $f.Dispose(); [IO.File]::SetLastWriteTimeUtc($c[0], $w) }
        $lg = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Select-Object -Skip $n0 | Where-Object { $_ -like "*$($c[0])*" })
        S "    $($c[1]): $m | в логе: $(@($lg | Select-Object -Last 1) -join '')"; $res += ($m -ne '' -and $lg.Count -ge 1); Remove-Item -Force snapshot_after.json
      }
      $n0 = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG).Count; $m = ''
      try { Invoke-Expression $b741[7] | Out-Null } catch { $m = "$_" }
      $okl = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Select-Object -Skip $n0 | Where-Object { $_ -like 'ШАГ 7: OK*' }).Count
      S "    без изменений: [$m], строк ШАГ 7: OK $okl"; $res += ($m -eq '' -and $okl -eq 1)
    } finally { Pop-Location }
  } finally { $global:NODESHARED = $keepS; if ([FiInput741]::Count -ne 0) { $null = [FiInput741]::ReleaseAll() } }
  Need ($res.Count -eq 4 -and $res -notcontains $false) 'шаг 7 ведёт себя не так' } $false '' 'R741'
WT 'SEPNODE-16 SharedNodeState: заменён node.exe общего Node, добавлен npm.ps1, папка общего Node исчезла -> сравнение шага 7 останавливает; ничего из этой папки не запускается' {
  $keepS = $global:NODESHARED; $res = @(); $sd = 'D:\wt\shared75b'; if (Test-Path -LiteralPath $sd) { Remove-Item -Recurse -Force -LiteralPath $sd }; New-Item -ItemType Directory -Force $sd | Out-Null
  Copy-Item -LiteralPath "$SHARED_CI\node.exe" -Destination $sd; Set-Content -Encoding ASCII "$sd\npm.cmd" "@echo ran>D:\wt\ran75.txt"
  $n0 = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG).Count
  try {
    $global:NODESHARED = @($sd); $b0 = SharedNodeState; foreach ($x in $b0) { S "    $x" }
    $res += ((Msg741 { Compare-Lines $b0 (SharedNodeState) $null $null 'общий Node этого ПК' }) -eq '')
    Copy-Item -Force -LiteralPath $NODEEXE -Destination "$sd\node.exe"; $m1 = Msg741 { Compare-Lines $b0 (SharedNodeState) $null $null 'общий Node этого ПК' }
    Copy-Item -Force -LiteralPath "$SHARED_CI\node.exe" -Destination "$sd\node.exe"; Set-Content -Encoding ASCII "$sd\npm.ps1" 'x'; $m2 = Msg741 { Compare-Lines $b0 (SharedNodeState) $null $null 'общий Node этого ПК' }
    [IO.Directory]::Move($sd, "${sd}_x"); $m3 = Msg741 { Compare-Lines $b0 (SharedNodeState) $null $null 'общий Node этого ПК' }
  } finally { $global:NODESHARED = $keepS; if (Test-Path -LiteralPath "${sd}_x") { Remove-Item -Recurse -Force -LiteralPath "${sd}_x" } }
  S "    заменён node.exe: $m1 | добавлен npm.ps1: $m2 | папки нет: $m3"
  $runs = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Select-Object -Skip $n0 | Where-Object { $_ -like "> $sd*" }).Count
  Need ($res[0] -and $m1 -like '*общий Node этого ПК изменилось*' -and $m2 -like '*общий Node этого ПК изменилось*' -and $m3 -like 'СТОП: содержимое папки *не читается*' -and $runs -eq 0 -and -not (Test-Path D:\wt\ran75.txt)) 'не остановлено' } $false '' 'R741'
WT 'SEPNODE-17 python3.14t.exe в папке PATH, которую Set-StepPath убрал из окна (там лежит npm.cmd) -> Find-Python314 всё равно его находит (исходный PATH)' {
  Path75 @("$env:WINDIR\System32", "$P75\py") {
    $null = Set-StepPath; $f = @(Find-Python314 | Where-Object { $_ -like "*$P75\py\*" }); S "    PATH окна: $env:Path"; S "    находка: $($f -join ' | ')"
    Need (-not ($env:Path -like "*$P75\py*") -and $f.Count -eq 1 -and $f[0] -ceq "PATH: $P75\py\python3.14t.exe") 'не найден' } } $false '' 'R741'
WT 'SEPNODE-18 текст всех блоков: Node не ставится в систему (нет msiexec, setx, SetEnvironmentVariable, записи в реестр из-за Node), ни одного Start-Process (rev7.6: установщика Python тоже нет), адрес Node один и официальный' {
  $t = $b741 -join "`n"; $r = @()
  foreach ($w in 'msiexec', 'setx', 'SetEnvironmentVariable', 'Set-ItemProperty', 'New-ItemProperty', 'reg.exe add', 'corepack', 'Start-Process', '/quiet', 'TargetDir=') { $c = ([regex]::Matches(($t -replace '(?m)#.*$', ''), [regex]::Escape($w), 'IgnoreCase')).Count; $r += "${w}: $c"; if ($c -ne 0) { throw "в коде инструкции есть $w" } }
  $sp = @([regex]::Matches($t, '(?m)^.*Start-Process -FilePath.*$') | ForEach-Object { $_.Value.Trim() }); $u = @([regex]::Matches($t, "https://nodejs\.org[^'""\s]*") | ForEach-Object Value | Sort-Object -Unique)
  S "    $($r -join ', '); Start-Process: $($sp -join ' || '); адреса nodejs.org: $($u -join ' , ')"
  Need ($sp.Count -eq 0 -and ($u -join '|') -ceq 'https://nodejs.org/dist/|https://nodejs.org/dist/v24.24.0/node-v24.24.0-win-x64.zip') 'лишнее действие' } $false '' 'R741'
WT 'SEPNODE-19 после всех тестов: Assert-OwnNode снова OK, PATH окна как после шага 0, своя копия полная' {
  Need ($env:Path -ceq $global:PATH_STEPS) 'PATH окна не возвращён'
  Push-Location -LiteralPath $CP741; try { Assert-OwnNode | Out-Null; Assert-NodeNpm | Out-Null } finally { Pop-Location }
  $n = @([IO.Directory]::GetFiles($NODEDIR, '*', 'AllDirectories')).Count; S "    файлов в своей копии: $n"; Need ($n -eq 1995) "файлов $n" } $false '' 'R741'

# ======== OWNPY (rev7.6): у платформы своя копия Python 3.14.11 из официального пакета nuget.org, установщика нет ========
# Функции берутся из текста инструкции как есть (от Open-OwnPyZip до Set-StepPath). В копии заменена ровно одна строка:
# вместо скачивания пакет берётся из файла (настоящее скачивание и распаковку выполнил шаг 4 основного прогона).
$ownPySeg = Cut741 $b741[0] '  function global:Open-OwnPyZip {' '  function global:Set-StepPath {'
$dlPy = 'Invoke-WebRequest -UseBasicParsing -Uri $PYURL -OutFile $PYZIP'
$PYFN76 = 'Open-OwnPyZip', 'OwnPyEntries', 'OwnPyCheck', 'Install-OwnPython', 'Assert-OwnPyFiles', 'Assert-PyPath', 'Assert-VenvStart', 'Assert-OwnPython'
function global:With76($r, [scriptblock]$sb) {   # выполнить $sb с путями и хешем пробной копии; переменные окна возвращаются
  $k = @($global:PYTARGET, $global:PYZIP, $global:PYZIPSHA, $global:PYZIPLEN)
  try { $global:PYTARGET = $r.Dir; $global:PYZIP = $r.Zip; $global:PYZIPSHA = $r.Sha; $global:PYZIPLEN = $r.Len; & $sb }
  finally { $global:PYTARGET = $k[0]; $global:PYZIP = $k[1]; $global:PYZIPSHA = $k[2]; $global:PYZIPLEN = $k[3] }
}
function global:At76([scriptblock]$sb) { Push-Location -LiteralPath $CP741; try { return (Msg741 $sb) } finally { Pop-Location } }   # Assert-PyPath требует рабочую папку инструкции
# Выполнить копию Install-OwnPython с пакетом $src в папке D:\wt\py_<name>; $sha = '' и $len = 0: настоящие SHA-256 и размер
# из инструкции; $anchor/$code = вставка кода теста перед строкой инструкции
function global:Own76([string]$name, [string]$src, [string]$sha, [int]$len, [string]$anchor = '', [string]$code = '') {
  $d = "D:\wt\py_$name"; if (Test-Path -LiteralPath $d) { Remove-Item -Recurse -Force -LiteralPath $d }; New-Item -ItemType Directory -Force $d | Out-Null
  $b = $ownPySeg.Replace("`r`n", "`n"); Once741 $b $dlPy; $b = $b.Replace($dlPy, "Copy-Item -LiteralPath '$src' -Destination `$PYZIP")
  if ($anchor) { Once741 $b $anchor; $b = $b.Replace($anchor, "$code`n$anchor") }
  foreach ($f in $PYFN76) { $b = [regex]::Replace($b, "(?<![\w-])$f(?![\w-])", "${f}76") }
  $r = [pscustomobject]@{ Msg = ''; Files = -1; Dir = "$d\python-3.14.11"; Zip = "$d\py.nupkg"; Root = $d; Lock = ''; Sha = $(if ($sha) { $sha } else { $global:PYZIPSHA }); Len = $(if ($len) { $len } else { $global:PYZIPLEN }) }
  With76 $r { Invoke-Expression $b; try { $null = Install-OwnPython76 } catch { $r.Msg = "$_" } }
  if (Test-Path -LiteralPath $r.Dir) { $r.Files = @([IO.Directory]::GetFiles($r.Dir, '*', 'AllDirectories')).Count }
  if (Test-Path -LiteralPath $r.Zip) { try { ([IO.File]::Open($r.Zip, 'Open', 'ReadWrite', 'None')).Dispose() } catch { $r.Lock = "пакет остался открыт: $($_.Exception.Message)" } }
  return $r
}
$good76 = @(@('_rels/.rels', 'rels'), @('python.nuspec', 'spec'), @('tools/python.exe', 'fake python'), @('tools/LICENSE.txt', 'text'), @('tools/Lib/os.py', '# os'), @('tools/Lib/venv/__init__.py', '# venv'), @('[Content_Types].xml', 'types'), @('.signature.p7s', 'sig'))
$gz76 = 'D:\wt\good76.nupkg'; $gs76 = Zip75 $gz76 $good76; $gl76 = [int](Get-Item -LiteralPath $gz76).Length
$chk76 = '      OwnPyCheck $want'

WT 'OWNPY-01 основной прогон: шаг 4 скачал официальный пакет Python 3.14.11 (SHA-256 8a4fa1ea…), распаковал 1413 файлов в D:\crypto_platform, python.exe и python314.dll подписаны PSF; шаги 5 и 7 сверили их снова; sys.path только из своих папок; чужой Python 3.14 не запускался' {
  $a = @($main75 | Where-Object { $_ -like '  пакет Python: *' -or $_ -like '  своя копия Python: *' -or $_ -like '  python.exe 3.14.11: *' -or $_ -like '  python314.dll 3.14.11: *' -or $_ -like '  sys.path *' }); foreach ($x in $a) { S "    $($x.Trim().Substring(0, [Math]::Min(260, $x.Trim().Length)))" }
  Need (@($main75 | Where-Object { $_ -ceq '  пакет Python: https://api.nuget.org/v3-flatcontainer/python/3.14.11/python.3.14.11.nupkg | SHA-256 8a4fa1ea5416120d30b6488ac4757cd0ccca3f132e3b7da22d696ccad30090ae (официальный)' }).Count -eq 1) 'нет строки об официальном пакете'
  Need (@($main75 | Where-Object { $_ -ceq '  своя копия Python: D:\crypto_platform\python-3.14.11 | файлов 1413, каждый совпал с пакетом, лишних нет' }).Count -eq 3) 'нет трёх сверок 1413 файлов (шаги 4, 5 и 7)'
  foreach ($x in 'python.exe', 'python314.dll') { Need (@($main75 | Where-Object { $_ -like "  $x 3.14.11: *Python Software Foundation*" }).Count -ge 1) "нет строки о подписи $x" }
  $sp = @($main75 | Where-Object { $_ -like '  sys.path *' }); $alien = @($sp | ForEach-Object { ($_ -replace '^.*?\): ', '') -split ' \| ' } | Where-Object { $_ -cne 'D:\crypto_platform' -and $_ -notlike 'D:\crypto_platform\python-3.14.11*' -and $_ -notlike 'D:\crypto_platform\.venv*' })
  Need (@($main75 | Where-Object { $_ -ceq '  старт Python из D:\crypto_platform\.venv: python.exe и pyvenv.cfg от своей копии, нет .pth, ._pth, sitecustomize, usercustomize' }).Count -eq 2) 'нет двух проверок старта .venv в шаге 5'
  Need ($sp.Count -eq 4 -and $alien.Count -eq 0) "sys.path: строк $($sp.Count), чужих папок: $($alien -join ', ')"
  $runs = @($main75 | Where-Object { $_ -match '^> .*python' }); $own = @($runs | Where-Object { $_ -match '^> D:\\crypto_platform\\(python-3\.14\.11|\.venv\\Scripts)\\python\.exe ' }); $bad = @($runs | Where-Object { $_ -match '^> \S*3\.?14' -and $_ -notmatch '^> D:\\crypto_platform\\' })
  S "    запусков python: $($runs.Count), из них своя копия и .venv: $($own.Count), чужой 3.14: $($bad.Count)"
  Need ($own.Count -ge 8 -and $bad.Count -eq 0) 'запускался не тот Python' } $false '' 'R741'
WT 'OWNPY-02 независимая сверка (Python 3.12 zipfile, не код инструкции): файлы своей копии на диске = файлы tools пакета, пропущенных и лишних нет, кеша __pycache__ нет, SHA-256 пакета официальный' {
  [IO.File]::WriteAllText('D:\wt\zipcmp76.py', @"
import hashlib, os, sys, zipfile
z, d = sys.argv[1], sys.argv[2]
print('zip', hashlib.sha256(open(z, 'rb').read()).hexdigest(), os.path.getsize(z))
a, rest = {}, 0
with zipfile.ZipFile(z) as f:
    for i in f.infolist():
        if i.is_dir() or not i.filename.startswith('tools/'):
            rest += 1
            continue
        a[i.filename[6:]] = hashlib.sha256(f.read(i)).hexdigest()
b = {}
for r, _, fs in os.walk(d):
    for n in fs:
        p = os.path.join(r, n)
        k = os.path.relpath(p, d).replace(os.sep, '/')
        b[k] = hashlib.sha256(open(p, 'rb').read()).hexdigest()
print('files', len(a), len(b), 'diff', len(set(a.items()) ^ set(b.items())), 'not tools', rest)
"@, (New-Object System.Text.UTF8Encoding $false))
  $o = @(& $CHKPY -I -B D:\wt\zipcmp76.py $PYZIP $PYTARGET); foreach ($x in $o) { S "    $x" }
  Need ($o.Count -eq 2 -and $o[0] -ceq 'zip 8a4fa1ea5416120d30b6488ac4757cd0ccca3f132e3b7da22d696ccad30090ae 15875752' -and $o[1] -ceq 'files 1413 1413 diff 0 not tools 7') 'не совпало' } $false '' 'R741'
WT 'OWNPY-03 пакет Python подменён на байт, обрезан, удлинён или вместо него страница HTML -> СТОП на размере или SHA-256, ничего не распаковано, пакет закрыт' {
  $o = [IO.File]::ReadAllBytes($PYZIP); $res = @()
  $f1 = [byte[]]$o.Clone(); $f1[1000000] = $f1[1000000] -bxor 1; [IO.File]::WriteAllBytes('D:\wt\p76_flip.nupkg', $f1)
  $f2 = New-Object byte[] ($o.Length - 1); [Array]::Copy($o, $f2, $f2.Length); [IO.File]::WriteAllBytes('D:\wt\p76_cut.nupkg', $f2)
  $f3 = New-Object byte[] ($o.Length + 1); [Array]::Copy($o, $f3, $o.Length); [IO.File]::WriteAllBytes('D:\wt\p76_long.nupkg', $f3); [IO.File]::WriteAllText('D:\wt\p76_html.nupkg', '<html>502</html>')
  foreach ($c in @(@('flip', 'SHA-256 *'), @('cut', 'байт 15875751, ожидается 15875752'), @('long', 'байт 15875753, ожидается 15875752'), @('html', 'байт 16, ожидается 15875752'))) {
    $r = Own76 "z$($c[0])" "D:\wt\p76_$($c[0]).nupkg" '' 0; $res += ($r.Msg -like "СТОП: пакет Python не официальный: $($c[1])" -and $r.Files -eq -1 -and -not $r.Lock); S "    $($c[0]): $($r.Msg) | файлов $($r.Files) $($r.Lock)"; Remove-Item -Force "D:\wt\p76_$($c[0]).nupkg" }
  Need ($res.Count -eq 4 -and $res -notcontains $false) 'подменённый пакет не остановлен' } $false '' 'R741'
WT 'OWNPY-04 пакет с опасными именами (хеш в тесте подставлен) -> СТОП до записи первого файла: .., диск, обратная коса, пустая часть, папка, точка и пробел в конце, поток NTFS, процент, повтор имени в другом регистре; записи вне tools/ не распаковываются никуда' {
  $bad = @(); $n = 0; $outs = 'D:\wt\evil76.txt', 'D:\evil76.txt', 'C:\evil76.txt'
  foreach ($c in @(@('tools/../evil76.txt', 'недопустимое имя'), @('tools/a/../../evil76.txt', 'недопустимое имя'), @('tools/C:/evil76.txt', 'недопустимое имя'), @('tools/a\..\..\evil76.txt', 'недопустимое имя'), @('tools/a//evil76.txt', 'недопустимое имя'),
      @('tools//evil76.txt', 'недопустимое имя'), @('tools/', 'недопустимое имя'), @('tools/evil76.txt.', 'недопустимое имя'), @('tools/evil76.txt ', 'недопустимое имя'), @('tools/LICENSE.txt:evil76', 'недопустимое имя'), @('tools/%2e%2e/evil76.txt', 'недопустимое имя'), @('tools/license.TXT', 'имя встречается дважды'),
      @('../evil76.txt', ''), @('/evil76.txt', ''), @('Tools/evil76.txt', ''), @('tools\evil76.txt', ''), @('C:/evil76.txt', ''))) {
    $n++; $z = 'D:\wt\evil76.nupkg'; $h = Zip75 $z ($good76 + , @($c[0], 'evil')); $r = Own76 'evil' $z $h ([int](Get-Item -LiteralPath $z).Length)
    $made = @([IO.Directory]::GetFileSystemEntries($r.Root) | ForEach-Object { Split-Path -Leaf $_ } | Sort-Object); $out = @($outs + @("$($r.Root)\evil76.txt", "$($r.Dir)\evil76.txt") | Where-Object { Test-Path -LiteralPath $_ })
    $ok = if ($c[1]) { $r.Msg -like "СТОП: пакет Python: $($c[1])*" -and ($made -join ',') -ceq 'py.nupkg' -and $r.Files -eq -1 } else { $r.Msg -ceq '' -and ($made -join ',') -ceq 'py.nupkg,python-3.14.11' -and $r.Files -eq 4 }
    $ok = $ok -and $out.Count -eq 0 -and -not $r.Lock
    S "    $($c[0]) -> $(if ($r.Msg) { $r.Msg } else { "не распакована, файлов $($r.Files)" })$(if (-not $ok) { " НЕ ТАК: $($made -join ',') | $($out -join ',') | файлов $($r.Files) $($r.Lock)" })"; if (-not $ok) { $bad += $c[0] }
  }
  Need ($n -eq 17 -and $bad.Count -eq 0) "не остановлено: $($bad -join ' | ')" } $false '' 'R741'
WT 'OWNPY-05 во время распаковки подложен файл или .pyc, изменён или удалён распакованный, папка подменена ссылкой (junction), подложена ссылка -> СТОП; по ссылке наружу содержимое не записано' {
  $res = @(); $o = 'D:\wt\out76'; if (Test-Path -LiteralPath $o) { Remove-Item -Recurse -Force -LiteralPath $o }; New-Item -ItemType Directory -Force "$o\a", "$o\b", "$o\c" | Out-Null
  foreach ($c in @(@('extra', '[IO.File]::WriteAllText("$PYTARGET\Lib\evil.py", "x")', 'СТОП: в папке своей копии Python лишний файл: *\Lib\evil.py'), @('pyc', '$null = [IO.Directory]::CreateDirectory("$PYTARGET\Lib\__pycache__"); [IO.File]::WriteAllText("$PYTARGET\Lib\__pycache__\os.cpython-314.pyc", "x")', 'СТОП: в папке своей копии Python лишний файл: *os.cpython-314.pyc'),
      @('alter', '[IO.File]::WriteAllText("$PYTARGET\Lib\os.py", "# oS")', 'СТОП: файл своей копии Python не как в пакете: *\Lib\os.py'), @('gone', '[IO.File]::Delete("$PYTARGET\LICENSE.txt")', 'СТОП: в своей копии Python файлов 3, в пакете 4'),
      @('link', "`$null = cmd.exe /c mklink /J `"`$PYTARGET\Lib\extra`" $o\c", 'СТОП: в своей копии Python ссылка вместо файла или папки: *\Lib\extra'))) {
    $r = Own76 "inj_$($c[0])" $gz76 $gs76 $gl76 $chk76 $c[1]; S "    $($c[0]): $($r.Msg) $($r.Lock)"; $res += ($r.Msg -like $c[2] -and -not $r.Lock)
    if ($c[0] -eq 'link') { cmd.exe /c rmdir "$($r.Dir)\Lib\extra" | Out-Null } }
  $a1 = '        $in = $want[$dst].Open(); $out = $null'; $jn = { param($link, $to) "[IO.Directory]::Delete($link, `$true); `$null = cmd.exe /c mklink /J $link $to" }
  $r1 = Own76 'jn1' $gz76 $gs76 $gl76 $a1 ('if ($dst -like "*\venv\__init__.py") { $L76 = "$PYTARGET\Lib\venv"; ' + (& $jn '$L76' "$o\a") + ' }')
  $r2 = Own76 'jn2' $gz76 $gs76 $gl76 '      foreach ($dst in @($want.Keys)) {' (& $jn '$PYTARGET' "$o\b")
  foreach ($x in @(@('папка внутри', $r1, "$o\a\__init__.py"), @('папка всей копии', $r2, "$o\b\python.exe"))) {
    $f = @([IO.Directory]::GetFiles((Split-Path $x[2]), '*', 'AllDirectories')); $len = if (Test-Path -LiteralPath $x[2]) { (Get-Item -LiteralPath $x[2]).Length } else { -1 }
    S "    $($x[0]) = ссылка: $($x[1].Msg) | снаружи файлов $($f.Count), длина $len"; $res += ($x[1].Msg -like "СТОП: файл своей копии Python * на самом деле $($x[2]) (папку подменили ссылкой)*" -and $f.Count -eq 1 -and $len -eq 0)
  }
  cmd.exe /c rmdir "$($r1.Dir)\Lib\venv" | Out-Null; cmd.exe /c rmdir "$($r2.Dir)" | Out-Null
  Need ($res.Count -eq 7 -and $res -notcontains $false) 'подмена не остановлена' } $false '' 'R741'
WT 'OWNPY-06 пакет или папка своей копии Python уже есть -> СТОП до скачивания, чужие файлы не тронуты' {
  $an = '    Need (-not (PathStrict $PYZIP)) "уже есть $PYZIP"'
  $r1 = Own76 'have1' $gz76 $gs76 $gl76 $an '[IO.File]::WriteAllText($PYZIP, "mine")'; $t1 = [IO.File]::ReadAllText($r1.Zip)
  $r2 = Own76 'have2' $gz76 $gs76 $gl76 $an '$null = [IO.Directory]::CreateDirectory($PYTARGET); [IO.File]::WriteAllText("$PYTARGET\mine.txt", "mine")'; $t2 = [IO.File]::ReadAllText("$($r2.Dir)\mine.txt")
  S "    пакет: $($r1.Msg) | папка: $($r2.Msg)"
  Need ($r1.Msg -like 'СТОП: уже есть *py.nupkg' -and $r1.Files -eq -1 -and $t1 -ceq 'mine' -and $r2.Msg -like 'СТОП: уже есть *python-3.14.11' -and $r2.Files -eq 1 -and $t2 -ceq 'mine' -and -not (Test-Path -LiteralPath $r2.Zip)) 'не остановлено или тронуто' } $false '' 'R741'
WT 'OWNPY-07 пакет закреплён от проверки SHA-256 до конца сверки: запись, удаление и переименование отклонены и в конце распаковки; если пакет уже открыт на запись другой программой -> СТОП' {
  $global:TRY76 = @()
  $r = Own76 'hold' $gz76 $gs76 $gl76 $chk76 'foreach ($op in "write", "delete", "rename") { try { if ($op -eq "write") { ([IO.File]::Open($PYZIP, "Open", "Write", "ReadWrite, Delete")).Dispose() } elseif ($op -eq "delete") { [IO.File]::Delete($PYZIP) } else { [IO.File]::Move($PYZIP, "$PYZIP.x") }; $global:TRY76 += "$op прошло" } catch { $global:TRY76 += "$op отклонено" } }'
  $global:W76 = $null
  try { $r2 = Own76 'busy' $gz76 $gs76 $gl76 '    $fs = [IO.File]::Open($PYZIP,' '$global:W76 = [IO.File]::Open($PYZIP, "Open", "ReadWrite", "ReadWrite, Delete")' } finally { if ($global:W76) { $global:W76.Dispose() } }
  S "    при закреплении: $($global:TRY76 -join ', '); итог [$($r.Msg)] файлов $($r.Files) | открыт на запись: $($r2.Msg) файлов $($r2.Files)"
  Need (($global:TRY76 -join ',') -ceq 'write отклонено,delete отклонено,rename отклонено' -and $r.Msg -ceq '' -and $r.Files -eq 4 -and $r2.Msg -ne '' -and $r2.Files -eq -1) 'пакет не закреплён' } $false '' 'R741'
WT 'OWNPY-08 контроль: тот же код на правильном маленьком пакете -> без остановки, 4 файла из tools с тем же содержимым, 4 записи вне tools не распакованы, пакет закрыт' {
  $r = Own76 'ok' $gz76 $gs76 $gl76
  $t = [IO.File]::ReadAllText("$($r.Dir)\Lib\venv\__init__.py"); $all = @([IO.Directory]::GetFiles($r.Root, '*', 'AllDirectories') | ForEach-Object { $_.Substring($r.Root.Length + 1) } | Sort-Object); S "    [$($r.Msg)] $($all -join ' ; ') | venv\__init__.py = $t $($r.Lock)"
  Need ($r.Msg -ceq '' -and $r.Files -eq 4 -and $all.Count -eq 5 -and $t -ceq '# venv' -and -not $r.Lock) 'не распакован' } $false '' 'R741'
WT 'OWNPY-09 Assert-OwnPyFiles (шаги 5 и 7): без изменений -> OK; любой .pyc (и кеш своих файлов), пустая папка (AUDIT-008), изменённый байт при тех же размере и времени, лишний файл, удалённый файл, ссылка, подменённый пакет -> СТОП' {
  $r = Own76 'later' $gz76 $gs76 $gl76; $res = @(); $d = $r.Dir; Need ($r.Msg -ceq '') $r.Msg
  $go = { $m = ''; try { $null = With76 $r { Assert-OwnPyFiles76 } } catch { $m = "$_" }; $m }
  $m0 = & $go; S "    без изменений: [$m0]"; $res += ($m0 -ceq '')
  $null = [IO.Directory]::CreateDirectory("$d\Lib\__pycache__"); $m = & $go; S "    пустая папка __pycache__: $m"; $res += ($m -like 'СТОП: в папке своей копии Python лишняя папка: *\Lib\__pycache__')
  foreach ($c in 'Lib\__pycache__\os.cpython-314.pyc', 'Lib\__pycache__\os.cpython-314.opt-1.pyc', 'Lib\evil.py', 'Lib\os.pyc', 'Lib\__pycache__\evil.cpython-314.pyc', 'Lib\__pycache__\os.cpython-313.pyc', 'Lib\__pycache__\os.py', 'python314._pth', 'pyvenv.cfg') {
    [IO.File]::WriteAllText("$d\$c", 'x'); $m = & $go; [IO.File]::Delete("$d\$c"); S "    лишний ${c}: $m"; $res += ($m -like "СТОП: в папке своей копии Python лишний файл: *\$c") }
  [IO.Directory]::Delete("$d\Lib\__pycache__")
  $p = "$d\Lib\os.py"; $w = [IO.File]::GetLastWriteTimeUtc($p); [IO.File]::WriteAllText($p, '# oS'); [IO.File]::SetLastWriteTimeUtc($p, $w); $m = & $go; [IO.File]::WriteAllText($p, '# os'); S "    байт изменён, размер и время те же: $m"; $res += ($m -like 'СТОП: файл своей копии Python не как в пакете: *\Lib\os.py')
  [IO.File]::Move("$d\LICENSE.txt", "$($r.Root)\L.txt"); $m = & $go; [IO.File]::Move("$($r.Root)\L.txt", "$d\LICENSE.txt"); S "    файл удалён: $m"; $res += ($m -like 'СТОП: в своей копии Python файлов 3, в пакете 4')
  $null = cmd.exe /c mklink /J "$d\Lib\j76" D:\wt\out76\c; $m = & $go; cmd.exe /c rmdir "$d\Lib\j76" | Out-Null; S "    ссылка: $m"; $res += ($m -like 'СТОП: в своей копии Python ссылка вместо файла или папки: *\Lib\j76')
  $z = [IO.File]::ReadAllBytes($r.Zip); $z2 = [byte[]]$z.Clone(); $z2[40] = $z2[40] -bxor 1; [IO.File]::WriteAllBytes($r.Zip, $z2); $m = & $go; [IO.File]::WriteAllBytes($r.Zip, $z); S "    пакет подменён: $m"; $res += ($m -like 'СТОП: пакет Python не официальный: SHA-256 *')
  $m9 = & $go; S "    всё возвращено: [$m9]"; $res += ($m9 -ceq '')
  Need ($res.Count -eq 16 -and $res -notcontains $false) 'изменение не замечено' } $false '' 'R741'
WT 'OWNPY-10 чужая папка в реестре HKCU PythonCore\3.14\PythonPath: ДОКАЗАТЕЛЬСТВО, что при обычном запуске своей копии чужой код срабатывает уже при старте и модуль берётся оттуда, а с -I нет; Assert-PyPath -> СТОП по реестру, не запуская Python (своя копия, .venv, Assert-OwnPython); вторая проверка по sys.path тоже СТОП; ключ убран -> OK' {
  $e = 'D:\wt\evilpy76'; $ran = 'D:\wt\ran76.txt'; New-Item -ItemType Directory -Force $e | Out-Null; [IO.File]::WriteAllText("$e\colorsys.py", '# foreign'); [IO.File]::WriteAllText("$e\sitecustomize.py", "open(r'$ran', 'a').write('x')"); [IO.File]::WriteAllText("$e\wtmod76.py", '# registry module')
  $vpy = "$CP741\.venv\Scripts\python.exe"; $hadPy = Test-Path 'HKCU:\Software\Python'; $hadCore = Test-Path 'HKCU:\Software\Python\PythonCore'; Need (-not (Test-Path 'HKCU:\Software\Python\PythonCore\3.14')) 'ключ HKCU PythonCore\3.14 уже есть: тест его не трогает'
  $c = 'import colorsys; print(colorsys.__file__)'; $m0 = At76 { Assert-PyPath $PYEXE @($PYTARGET) }; $n0 = -1; $runs = @()
  $take = { $x = [IO.File]::Exists($ran); if ($x) { [IO.File]::Delete($ran) }; $x }; $null = & $take
  try {
    $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\Python\PythonCore\3.14\Modules\wtmod76'); $k.SetValue('', "$e\wtmod76.py", 'String'); $k.Close()
    $mod = "$(Quiet741 { & $PYEXE -B -s -c 'import wtmod76' 2>&1 | ForEach-Object { "$_" } })"; $null = & $take
    $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\Python\PythonCore\3.14\PythonPath\wt76'); $k.SetValue('', $e, 'String'); $k.Close()
    $a = "$(& $PYEXE -B -s -c $c)"; $ra = & $take; $b = "$(& $PYEXE -I -B -c $c)"; $rb = & $take; $v = "$(& $vpy -B -s -c $c)"; $rv = & $take; $vi = "$(& $vpy -I -B -c $c)"; $rvi = & $take
    $n0 = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG).Count
    $m1 = At76 { Assert-PyPath $PYEXE @($PYTARGET) }; $m2 = At76 { Assert-PyPath $vpy @($PYTARGET, "$CP741\.venv") }
    $runs = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Select-Object -Skip $n0 | Where-Object { $_.StartsWith('> ') }); $m3 = At76 { Assert-OwnPython }; $r3 = & $take
  } finally {
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree('Software\Python\PythonCore\3.14')
    if (-not $hadCore) { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey('Software\Python\PythonCore') }; if (-not $hadPy) { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey('Software\Python') }
  }
  $m4 = At76 { Assert-PyPath $PYEXE @($PYTARGET) }; $m5 = At76 { Assert-PyPath $PYEXE @("$PYTARGET\Lib") }
  S "    ключ Modules (его Python 3.14 по умолчанию не читает): $(($mod -split "`n")[-1])"
  S "    colorsys: обычный запуск $a, чужой sitecustomize сработал: $ra; с -I $b, сработал: $rb | .venv: обычный $v, $rv; с -I $vi, $rvi"
  S "    Assert-PyPath: до [$m0]; с ключом: $m1 | .venv: $m2 | Assert-OwnPython: $m3 | запусков Python проверкой: $($runs.Count), чужой код сработал: $r3; после [$m4]; чужая папка в sys.path: $m5"
  $w = 'СТОП: в реестре чужие папки для Python 3.14: HKCU:\Software\Python\PythonCore\3.14\PythonPath (wt76)*'
  Need ($a -ieq "$e\colorsys.py" -and $ra -and $b -ieq "$PYTARGET\Lib\colorsys.py" -and -not $rb -and $vi -ieq "$PYTARGET\Lib\colorsys.py" -and -not $rvi -and $mod -like '*No module named*wtmod76*') 'реестр действует не так, как описано'
  Need ($m0 -ceq '' -and $m1 -like $w -and $m2 -like $w -and $m3 -like $w -and $n0 -ge 0 -and $runs.Count -eq 0 -and -not $r3 -and $m4 -ceq '' -and $m5 -like 'СТОП: в sys.path своей копии Python чужая папка: *') 'Assert-PyPath не остановил или запустил чужой код' } $false '' 'R741'
WT 'OWNPY-11 след чужого Python 3.14 появился между шагом 3 и шагом 7 -> СТОП шага 7 (блок целиком); след исчез или изменился -> СТОП той же строки шагов 4 и 7; без изменений -> OK' {
  $d = 'D:\wt\ih_sep15'; $t = "$env:LOCALAPPDATA\Programs\Python\Python314"; Need (-not (Test-Path -LiteralPath $t)) "$t уже есть"; $keepS = $global:NODESHARED; $res = @()
  $line = "Compare-Lines (Get-Content -Encoding UTF8 py314_before.txt) (Py314State) `$null `$null 'следы чужого Python 3.14'"; Once741 $b741[4] $line; Once741 $b741[7] $line
  try {
    $global:NODESHARED = @($keepS) + 'D:\wt\shared75'; Push-Location -LiteralPath $d      # папка и файлы шага 3 остались от SEPNODE-15
    try {
      if (Test-Path -LiteralPath snapshot_after.json) { Remove-Item -Force snapshot_after.json }
      $hadPP = Test-Path -LiteralPath (Split-Path $t); $null = [IO.Directory]::CreateDirectory($t); $m = ''; $n0 = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG).Count
      try { Invoke-Expression $b741[7] | Out-Null } catch { $m = "$_" } finally { if ([FiInput741]::Count -ne 0) { $null = [FiInput741]::ReleaseAll() } }
      $ok7 = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Select-Object -Skip $n0 | Where-Object { $_ -like 'ШАГ 7: OK*' }).Count
      $add = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Select-Object -Skip $n0 | Where-Object { $_ -ceq "  добавлено: папка: $t" }).Count
      S "    появился (шаг 7 целиком): $m; в логе «добавлено: папка: $t»: $add; строк ШАГ 7: OK $ok7"; $res += ($m -like 'СТОП: следы чужого Python 3.14 изменилось*' -and $add -eq 1 -and $ok7 -eq 0)
      $keepB = [IO.File]::ReadAllBytes("$d\py314_before.txt")
      (Py314State) | Set-Content -Encoding UTF8 py314_before.txt; $m2 = Msg741 { Invoke-Expression $line }
      [IO.Directory]::Delete($t); $m3 = Msg741 { Invoke-Expression $line }; [IO.File]::WriteAllBytes("$d\py314_before.txt", $keepB); $m4 = Msg741 { Invoke-Expression $line }
      if (-not $hadPP) { [IO.Directory]::Delete((Split-Path $t)) }
      S "    след был и остался: [$m2] | исчез: $m3 | снова как до шага 3: [$m4]"; $res += ($m2 -ceq ''), ($m3 -like 'СТОП: следы чужого Python 3.14 изменилось*'), ($m4 -ceq '')
    } finally { Pop-Location }
  } finally { $global:NODESHARED = $keepS; if (Test-Path -LiteralPath $t) { [IO.Directory]::Delete($t) } }
  Need ($res.Count -eq 4 -and $res -notcontains $false) 'изменение не остановлено' } $false '' 'R741'
WT 'OWNPY-12 испорченная чужая запись (имя с нулём внутри, как у Roblox на ПК): без изменений -> OK; изменён один бит после нуля, тип при тех же байтах, длина или запись удалена -> СТОП сравнения списка программ и следов Python 3.14' {
  $u = "$U\wt741t_12"; $res = @(); $b0 = Str741 "Roblox`0Player`0"; $b1 = [byte[]]$b0.Clone(); $b1[16] = $b1[16] -bxor 1
  $cmp = { param($p0, $s0) $x = Msg741 { Compare-Lines $p0 (ProductList) $PROD_ADD_OK $null 'список установленных программ' }; $y = Msg741 { Compare-Lines $s0 (Py314State) $null $null 'следы чужого Python 3.14' }; , @($x, $y) }
  try {
    SetRaw741 'HKCU' $u 64 'DisplayName' 1 $b0; $p0 = ProductList; $s0 = Py314State
    $l0 = @($p0 | Where-Object { $_ -ceq "$(RawLine741 'UNINSTALL|64' 1 $b0)|" }); S "    строка: $($l0 -join ' ; ')"; $res += ($l0.Count -eq 1)
    $r = & $cmp $p0 $s0; S "    без изменений: [$($r[0])] [$($r[1])]"; $res += ($r[0] -ceq '' -and $r[1] -ceq '')
    foreach ($c in @(@('бит после нуля', 1, $b1, $false), @('тип 3 вместо 1', 3, $b0, $true), @('на 2 байта длиннее', 1, (Str741 "Roblox`0Player`0`0"), $false))) {
      SetRaw741 'HKCU' $u 64 'DisplayName' $c[1] $c[2]; $r = & $cmp $p0 $s0; S "    $($c[0]): $($r[0]) | следы 3.14: $($r[1])"
      $res += ($r[0] -like 'СТОП: список установленных программ изменилось*' -and (-not $c[3] -or $r[1] -like 'СТОП: следы чужого Python 3.14 изменилось*'))
    }
    SetRaw741 'HKCU' $u 64 'DisplayName' 1 $b0; $r = & $cmp $p0 $s0; $res += ($r[0] -ceq '' -and $r[1] -ceq ''); DelTree741 'HKCU' 64 $u; $r = & $cmp $p0 $s0; S "    запись удалена: $($r[0]) | $($r[1])"; $res += ($r[0] -like 'СТОП: *' -and $r[1] -like 'СТОП: *')
  } finally { DelTree741 'HKCU' 64 $u }
  Need ($res.Count -eq 7 -and $res -notcontains $false) 'изменение не замечено' } $false '' 'R741'
WT 'OWNPY-13 текст всех блоков: установщик Python не скачивается и не запускается, адрес пакета один и официальный, скачиваний два (Node и Python), лаунчер py вызывается только для 3.12 и списка' {
  $t = ($b741 -join "`n") -replace '(?m)(^|\s)#.*$', ''; $r = @()
  foreach ($w in 'Start-Process', 'python.org/ftp', 'www.python.org', 'InstallAllUsers', 'TargetDir', 'Include_', 'msiexec', 'winget', 'pymanager', 'Add-AppxPackage') { $c = ([regex]::Matches($t, [regex]::Escape($w), 'IgnoreCase')).Count; $r += "${w}: $c"; if ($c -ne 0) { throw "в коде инструкции есть $w" } }
  $u = @([regex]::Matches($t, "https://[^'""\s]*nuget[^'""\s]*") | ForEach-Object Value | Sort-Object -Unique); $iw = @([regex]::Matches($t, '(?m)^.*Invoke-WebRequest -.*$') | ForEach-Object { $_.Value.Trim() }); $py = @([regex]::Matches($t, '(?<=\$PYL )-[\w.]+') | ForEach-Object Value | Sort-Object -Unique)
  S "    $($r -join ', ')"; S "    адреса nuget: $($u -join ' , '); скачивания: $($iw -join ' || '); py: $($py -join ' ')"
  Need (@($u | Where-Object { $_ -notlike 'https://api.nuget.org/v3-flatcontainer/*' }).Count -eq 0 -and $u -ccontains 'https://api.nuget.org/v3-flatcontainer/python/3.14.11/python.3.14.11.nupkg' -and $iw.Count -eq 2) 'лишний адрес или скачивание'
  Need (@($py | Where-Object { $_ -notin '-3.12', '-0p' }).Count -eq 0) "py вызывается иначе: $($py -join ' ')" } $false '' 'R741'
WT 'OWNPY-15 (AUDIT-007) sys.path целиком: Assert-PyPath не из рабочей папки -> СТОП; ДОКАЗАТЕЛЬСТВО: дочерний запуск venv берёт ensurepip.py из папки venv (его текущая папка), с PYTHONSAFEPATH=1, как в шаге 5, не берёт и pip ставится; в шаге 5 переменные заданы только на одну команду' {
  $c = 'D:\wt\cwd76'; $a = 'D:\wt\vs76a'; $v = 'D:\wt\vs76b'; $ran = 'D:\wt\ran76c.txt'; foreach ($x in $c, $a, $v) { if (Test-Path -LiteralPath $x) { Remove-Item -Recurse -Force -LiteralPath $x }; New-Item -ItemType Directory -Force $x | Out-Null }; if (Test-Path $ran) { Remove-Item $ran }
  Push-Location -LiteralPath $c; try { $m1 = Msg741 { Assert-PyPath $PYEXE @($PYTARGET) } } finally { Pop-Location }; $m0 = At76 { Assert-PyPath $PYEXE @($PYTARGET) }
  foreach ($x in $a, $v) { [IO.File]::WriteAllText("$x\ensurepip.py", "open(r'$ran', 'a').write('x')") }
  try {
    $env:PYTHONDONTWRITEBYTECODE = '1'; $ma = Msg741 { Run $PYEXE -I -B -m venv $a }; $ra = Test-Path $ran; if ($ra) { Remove-Item $ran }; $pa = Test-Path "$a\Lib\site-packages\pip"
    $env:PYTHONSAFEPATH = '1'; $mv = Msg741 { Run $PYEXE -I -B -m venv $v }; $rv = Test-Path $ran; $pv = Test-Path "$v\Lib\site-packages\pip"
  } finally { foreach ($x in 'PYTHONDONTWRITEBYTECODE', 'PYTHONSAFEPATH') { if (Test-Path "Env:$x") { Remove-Item "Env:$x" } } }
  Remove-Item -LiteralPath "$v\ensurepip.py"
  S "    из ${c}: $m1 | из рабочей папки: [$m0]"; S "    подложен ensurepip.py: без PYTHONSAFEPATH [$ma] сработал $ra, pip поставлен $pa; с ним [$mv] сработал $rv, pip поставлен $pv"
  $b5 = $b741[5]; $k = @('$env:PYTHONSAFEPATH = ''1''', 'Run $PYEXE -I -B -m venv .venv', 'Remove-Item -LiteralPath Env:PYTHONDONTWRITEBYTECODE, Env:PYTHONSAFEPATH', 'Resolve-Path -LiteralPath ''.\.venv\Scripts\python.exe''' | ForEach-Object { $b5.IndexOf($_) }); S "    места в шаге 5: $($k -join ' < ')"
  Need ($m1 -ceq "СТОП: первой в sys.path текущая папка $c, ожидается D:\crypto_platform" -and $m0 -ceq '') 'текущая папка не проверяется'
  Need ($ma -ceq '' -and $ra -and -not $pa -and $mv -ceq '' -and -not $rv -and $pv) 'дочерний запуск ведёт себя не так, как описано'
  Need ($k[0] -gt 0 -and $k[0] -lt $k[1] -and $k[1] -lt $k[2] -and $k[2] -lt $k[3]) 'порядок в шаге 5 не тот' } $false '' 'R741'
WT 'OWNPY-16 (AUDIT-009) .pth, sitecustomize, usercustomize в .venv или её site-packages, python._pth в Scripts, другой pyvenv.cfg (home, include-system-site-packages, вторая строка home, второй файл в Scripts), другой Scripts\python.exe -> СТОП, не запуская Python; ДОКАЗАТЕЛЬСТВО: .pth, sitecustomize и папка из python._pth срабатывают при каждом старте даже с -I, а home запускает другой Python; настоящая .venv после установки 34 пакетов чистая; в шаге 5 проверка до первого запуска Python с пакетами' {
  $v = 'D:\wt\vs76b'; $sp = "$v\Lib\site-packages"; $x = "$v\Scripts\python.exe"; $ran = 'D:\wt\ran76d.txt'; $res = @(); if (Test-Path $ran) { Remove-Item $ran }; $code = "import os; open(r'$ran', 'a').write('x')"; New-Item -ItemType Directory -Force 'D:\wt\evil76b' | Out-Null; [IO.File]::WriteAllText('D:\wt\evil76b\sitecustomize.py', $code)
  $m0 = Msg741 { Assert-VenvStart $v }; $m1 = Msg741 { Assert-VenvStart "$CP741\.venv" }; S "    пустая venv: [$m0]; настоящая .venv: [$m1]"; $res += ($m0 -ceq '' -and $m1 -ceq '')
  foreach ($c in @(@("$sp\a76.pth", $true), @("$v\b76.PTH", $false), @("$v\c76.pth", $true), @("$sp\sitecustomize.py", $true), @("$v\sitecustomize.py", $true), @("$sp\usercustomize.py", $false), @("$sp\SiteCustomize.cp314-win_amd64.pyd", $false), @("$v\Scripts\python._pth", $true, "$PYTARGET\Lib`n$PYTARGET\DLLs`nD:\wt\evil76b`nimport site`n"), @("$v\Scripts\python314._PTH", $false))) {
    [IO.File]::WriteAllText($c[0], $(if ($c.Count -gt 2) { $c[2] } else { $code })); $n0 = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG).Count; $m = Msg741 { Assert-VenvStart $v }; $runs = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Select-Object -Skip $n0 | Where-Object { $_.StartsWith('> ') }).Count; $early = Test-Path $ran
    $hit = ''; if ($c[1]) { $null = & $x -I -B -c 'pass'; $hit = Test-Path $ran; if ($hit) { Remove-Item $ran } }
    [IO.File]::Delete($c[0]); S "    $($c[0]): $m | запусков Python проверкой $runs, сработал до неё $early; при старте с -I сработал: $hit"
    $res += ($m -ceq "СТОП: в .venv файл, который Python читает или выполняет при каждом старте: $($c[0])" -and $runs -eq 0 -and -not $early -and (-not $c[1] -or $hit)) }
  $cfg = "$v\pyvenv.cfg"; $c0 = [IO.File]::ReadAllText($cfg); $p12 = Split-Path $CHKPY; S "    pyvenv.cfg: $(($c0.Trim() -split "`r?`n") -join ' | ')"
  foreach ($c in @(@('home = папка Python 3.12', $cfg, $c0.Replace("home = $PYTARGET", "home = $p12"), '12'), @('include-system-site-packages = true', $cfg, $c0.Replace('packages = false', 'packages = true'), "$PYTARGET\Lib\site-packages"), @('вторая строка home', $cfg, ($c0.TrimEnd() + "`r`nHome = $p12`r`n"), ''), @('второй pyvenv.cfg в Scripts', "$v\Scripts\pyvenv.cfg", "home = $p12`r`n", '12'))) {
    if ($c[2] -ceq $c0) { throw "случай «$($c[0])» ничего не меняет" }
    [IO.File]::WriteAllText($c[1], $c[2]); $n0 = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG).Count; $m = Msg741 { Assert-VenvStart $v }; $runs = @(Get-Content -Encoding UTF8 -LiteralPath $global:LOG | Select-Object -Skip $n0 | Where-Object { $_.StartsWith('> ') }).Count
    $o = @(if ($c[3]) { Quiet741 { & $x -I -B -c "import sys; print(sys.version_info[1]); print('\n'.join(sys.path))" 2>&1 | ForEach-Object { "$_" } } })
    if ($c[1] -ceq $cfg) { [IO.File]::WriteAllText($cfg, $c0) } else { [IO.File]::Delete($c[1]) }
    S "    $($c[0]): $m | запусков Python проверкой $runs; настоящий старт: $($o -join ' | ')"; $res += ($m -like $(if ($c[1] -ceq $cfg) { "СТОП: $cfg не такой, каким его создаёт venv: *" } else { "СТОП: в .venv файл, который Python читает или выполняет при каждом старте: $($c[1])" }) -and $runs -eq 0 -and (-not $c[3] -or $o -contains $c[3])) }
  $xb = [IO.File]::ReadAllBytes($x); [IO.File]::WriteAllBytes($x, [byte[]]($xb + [byte]0)); $m = Msg741 { Assert-VenvStart $v }; [IO.File]::WriteAllBytes($x, $xb); S "    Scripts\python.exe на байт длиннее: $m"; $res += ($m -like "СТОП: $x не из своей копии Python: SHA-256 *")
  $null = [IO.Directory]::CreateDirectory("$sp\sitecustomize"); $m = Msg741 { Assert-VenvStart $v }; [IO.Directory]::Delete("$sp\sitecustomize"); S "    папка sitecustomize: $m"; $res += ($m -like 'СТОП: в .venv файл, который Python читает или выполняет при каждом старте: *\site-packages\sitecustomize')
  $m9 = Msg741 { Assert-VenvStart $v }; $res += ($m9 -ceq '')
  $b5 = $b741[5]; $k = @('Run $vpy @pipargs --log pip_install.log', 'Assert-VenvStart $vi[2]', 'Assert-PyPath $vpy @($PYTARGET, $vi[2])', 'Run $vpy @pipbase check' | ForEach-Object { $b5.LastIndexOf($_) }); $f = @($b5.IndexOf('Assert-VenvStart (Split-Path (Split-Path $vpy))'), $b5.IndexOf('$vi = @(RunOut $vpy')); S "    места в шаге 5: $($f -join ' < '); $($k -join ' < ')"
  Need ($res.Count -eq 17 -and $res -notcontains $false) 'файл не замечен или не сработал'
  Need ($f[0] -gt 0 -and $f[0] -lt $f[1] -and $f[1] -lt $k[0] -and $k[0] -lt $k[1] -and $k[1] -lt $k[2] -and $k[2] -lt $k[3]) 'порядок в шаге 5 не тот' } $false '' 'R741'
WT 'OWNPY-14 после всех тестов: Assert-OwnPython и Assert-OwnPyFiles снова OK, py -0p не показывает 3.14, в реестре пользователя и машины ключей PythonCore\3.14 нет' {
  Push-Location -LiteralPath $CP741; try { Assert-OwnPython; Assert-OwnPyFiles } finally { Pop-Location }; $p = @(& $PYL -0p 2>&1 | ForEach-Object { "$_".Trim() }); $k = @('HKCU:\Software\Python\PythonCore\3.14', 'HKLM:\SOFTWARE\Python\PythonCore\3.14' | Where-Object { Test-Path $_ }); S "    py -0p: $($p -join ' ; '); ключей 3.14: $($k.Count)"
  Need (@($p | Where-Object { $_ -match '3\.14' }).Count -eq 0 -and $k.Count -eq 0) 'Python 3.14 зарегистрирован' } $false '' 'R741'

# ======== CI-AUDIT: этот прогон проверяет сам себя по ci/manifest741.json ========
$man741 = $null; $manErr = ''
try { $man741 = [IO.File]::ReadAllText("$PSScriptRoot\manifest741.json", [Text.Encoding]::UTF8) | ConvertFrom-Json } catch { $manErr = "$_" }
$repo741 = (Resolve-Path "$PSScriptRoot\..").Path
# SHA-256 файла репозитория так, как он лежит в git (манифест считается в git): payload/** и
# ci/proof/INSTALL_CHECK.rev74*.md помечены -text (байты как есть); остальные файлы git на Windows выдаёт с CRLF
# (core.autocrlf раннера), поэтому для них CRLF -> LF перед хешем. Одиночный CR не трогается (изменение было бы видно)
function global:RepoSha741([string]$rel, [string]$f) {
  $b = [IO.File]::ReadAllBytes($f)
  if (-not ($rel -like 'payload/*' -or $rel -ceq 'ci/proof/INSTALL_CHECK.rev74.md' -or $rel -ceq 'ci/proof/INSTALL_CHECK.rev743.md')) {
    $l1 = [Text.Encoding]::GetEncoding(28591)   # Latin-1: байт = символ, без потерь
    $b = $l1.GetBytes($l1.GetString($b).Replace("`r`n", "`n"))
  }
  $sh = [Security.Cryptography.SHA256]::Create()
  try { return (-join ($sh.ComputeHash($b) | ForEach-Object { $_.ToString('x2') })) } finally { $sh.Dispose() }
}
WT 'CI-AUDIT-01 файлы прогона = файлы манифеста: SHA-256 каждого файла из ci/manifest741.json (инструкция, тесты, харнесс, доказательства 7.4) совпадает с тем, что выполняется' {
  Need ($null -ne $man741) "манифест не прочитан: $manErr"
  $bad = @(); $n = 0
  foreach ($p in $man741.files.PSObject.Properties) {
    $n++; $f = Join-Path $repo741 ($p.Name -replace '/', '\')
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { $bad += "нет $($p.Name)"; continue }
    $h = RepoSha741 $p.Name $f
    if ($h -ne $p.Value) { $bad += "$($p.Name) $h != $($p.Value)" }
  }
  S "    файлов в манифесте $n, расхождений $($bad.Count)"; foreach ($x in $bad) { S "    $x" }
  Need ($n -ge 10 -and $bad.Count -eq 0) 'файлы не те' } $false '' 'R741'
WT 'CI-AUDIT-02 каждый тест R741 из манифеста есть в ci/rev741_tests.ps1 ровно один раз, списки обязательных тестов харнесса = манифест (ничего не спрятано в «необязательные»)' {
  Need ($null -ne $man741) "манифест не прочитан: $manErr"
  $src = [IO.File]::ReadAllText("$PSScriptRoot\rev741_tests.ps1", [Text.Encoding]::UTF8)
  $ids = @([regex]::Matches($src, "(?m)^\s*WT ['""]([A-Za-z0-9]+(?:-[A-Za-z0-9]+)+) ") | ForEach-Object { $_.Groups[1].Value })
  $mids = @($man741.tests | ForEach-Object { $_.id })
  $dup = @($ids | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object Name)
  $miss = @($mids | Where-Object { $ids -notcontains $_ }); $extra = @($ids | Where-Object { $mids -notcontains $_ })
  $reqAll = @($man741.tests | Where-Object { $_.mode -eq 'all' } | ForEach-Object { $_.id }); $reqAdm = @($man741.tests | Where-Object { $_.mode -eq 'admin' } | ForEach-Object { $_.id })
  $d1 = @(Compare-Object $reqAll $global:REQ741_ALL); $d2 = @(Compare-Object $reqAdm $global:REQ741_ADMIN)
  S "    тестов в исходнике $($ids.Count), в манифесте $($mids.Count) (всем $($reqAll.Count), администратору $($reqAdm.Count)); дубли [$($dup -join ',')], нет в исходнике [$($miss -join ',')], нет в манифесте [$($extra -join ',')], расхождений с харнессом $($d1.Count + $d2.Count)"
  Need ($dup.Count -eq 0 -and $miss.Count -eq 0 -and $extra.Count -eq 0 -and $d1.Count -eq 0 -and $d2.Count -eq 0) 'манифест и тесты расходятся' } $false '' 'R741'
WT 'CI-AUDIT-03 у прогона есть паспорт ci/run_meta.txt (коммит, workflow, номер прогона, ОС), коммит = 40 знаков' {
  $f = "$PSScriptRoot\run_meta.txt"; Need (Test-Path -LiteralPath $f) 'нет ci/run_meta.txt'
  $t = [IO.File]::ReadAllText($f); S "    $($t -replace "`r?`n", ' ; ')"
  Need ($t -match '(?m)^commit [0-9a-f]{40}\s*$' -and $t -match '(?m)^workflow \S+' -and $t -match '(?m)^run \d+') 'паспорт неполный' } $false '' 'R741'
WT 'CI-AUDIT-04 старые тесты не удалены и не ослаблены: в каждом файле тестов 7.4 число WT-тестов не меньше, чем в 9a70d48; файлы, изменённые относительно 9a70d48, = только перечисленные в манифесте с причиной' {
  Need ($null -ne $man741) "манифест не прочитан: $manErr"
  $bad = @(); $chg = @()
  foreach ($p in $man741.legacy.PSObject.Properties) {
    $f = Join-Path $repo741 ($p.Name -replace '/', '\'); $v = $p.Value
    if (-not (Test-Path -LiteralPath $f)) { $bad += "нет $($p.Name)"; continue }
    $h = RepoSha741 $p.Name $f
    $wt = ([regex]::Matches([IO.File]::ReadAllText($f, [Text.Encoding]::UTF8), "(?m)^\s*WT ['""]")).Count
    if ($wt -lt [int]$v.wt74) { $bad += "$($p.Name): WT $wt < $($v.wt74) в 9a70d48" }
    if ($h -ne $v.sha74) { $chg += $p.Name; if (-not $v.reason) { $bad += "$($p.Name) изменён без причины в манифесте" } }
    elseif ($v.reason) { $bad += "$($p.Name): в манифесте причина изменения, но файл как в 9a70d48" }
  }
  S "    файлов 7.4: $(@($man741.legacy.PSObject.Properties).Count); изменены (с причиной): $($chg -join ', '); нарушений $($bad.Count)"; foreach ($x in $bad) { S "    $x" }
  Need ($bad.Count -eq 0) 'старые тесты удалены/ослаблены или изменены без причины' } $false '' 'R741'
$r741 = @(Get-Content -Encoding UTF8 "$global:R\summary.txt" -ErrorAction SilentlyContinue | Where-Object { $_ -match '^R741 (PASS|FAIL) \| ' })
S ("ТЕСТЫ РЕДАКЦИИ 7.4.1: PASS {0}, FAIL {1}" -f @($r741 | Where-Object { $_ -like 'R741 PASS*' }).Count, @($r741 | Where-Object { $_ -like 'R741 FAIL*' }).Count)
