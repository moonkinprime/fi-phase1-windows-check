# Диагностика VM перед редакцией 7.3 (НЕ часть инструкции). Ничего не устанавливает.
# A: коды ошибок RegOpenKeyEx/RegEnumKeyEx/RegQueryValueEx и что в тех же случаях делает .NET (OpenSubKey/GetValue).
# B: где хранятся настройки WinHTTP Advanced Proxy (netsh winhttp set advproxy, user и machine), что видит 7.2.
param([string]$Out = 'C:\diag73', [string]$Payload = '')
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force $Out | Out-Null
$f = "$Out\diag73_$([Environment]::UserName).txt"
function W($m) { Write-Host $m; [IO.File]::AppendAllText($f, "$m`r`n", (New-Object System.Text.UTF8Encoding $false)) }
$adm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$os = Get-CimInstance Win32_OperatingSystem
W "user $(whoami) admin $adm PS $($PSVersionTable.PSVersion) OS $($os.Caption) $($os.Version) 64bit $([Environment]::Is64BitProcess)"
Add-Type -TypeDefinition @'
using System; using System.Text; using System.Runtime.InteropServices;
public static class D73 {
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern int RegOpenKeyExW(IntPtr h, string sub, int opt, int sam, out IntPtr res);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern int RegCreateKeyExW(IntPtr h, string sub, int r, string cls, int opt, int sam, IntPtr sa, out IntPtr res, out int disp);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern int RegSetValueExW(IntPtr h, string name, int r, int type, byte[] data, int len);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern int RegDeleteKeyW(IntPtr h, string sub);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern int RegDeleteTreeW(IntPtr h, string sub);
  [DllImport("ntdll.dll")] public static extern int NtDeleteKey(IntPtr h);
  [DllImport("advapi32.dll")] public static extern int RegCloseKey(IntPtr h);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern int RegEnumKeyExW(IntPtr h, int i, StringBuilder n, ref int len, IntPtr r, IntPtr c, IntPtr cl, IntPtr ft);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern int RegEnumValueW(IntPtr h, int i, StringBuilder n, ref int len, IntPtr r, IntPtr t, IntPtr d, IntPtr dl);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern int RegQueryValueExW(IntPtr h, string n, IntPtr r, out int t, byte[] d, ref int len);
  public static readonly IntPtr HKCU = new IntPtr(unchecked((int)0x80000001));
  public static readonly IntPtr HKLM = new IntPtr(unchecked((int)0x80000002));
  public static int Open(IntPtr root, string sub, out IntPtr h) { return RegOpenKeyExW(root, sub, 0, 0x20019 | 0x100, out h); }
  public static int Enum0(IntPtr h) { var sb = new StringBuilder(256); int l = 256; return RegEnumKeyExW(h, 0, sb, ref l, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); }
  public static int EnumV0(IntPtr h) { var sb = new StringBuilder(16384); int l = 16384; return RegEnumValueW(h, 0, sb, ref l, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); }
  public static int Query(IntPtr h, string n) { int t; int l = 0; return RegQueryValueExW(h, n, IntPtr.Zero, out t, null, ref l); }
}
'@
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$base = 'Software\fi73diag'
[Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($base, $false)
$null = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$base\p\c"); $pk = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$base\p"); $pk.SetValue('v', 'x'); $pk.Close()
W '== A1 ключ удалён, пока открыт (устаревший дескриптор)'
$h = [IntPtr]::Zero; $rc = [D73]::Open([D73]::HKCU, "$base\p", [ref]$h); W "  open p rc=$rc"
$nk = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("$base\p", $false)
$rcd = [D73]::RegDeleteTreeW([D73]::HKCU, "$base\p"); W "  RegDeleteTree p rc=$rcd"
$x = [IntPtr]::Zero
W "  native on stale handle: RegOpenKeyEx(c)=$([D73]::Open($h, 'c', [ref]$x)) RegEnumKeyEx=$([D73]::Enum0($h)) RegEnumValue=$([D73]::EnumV0($h)) RegQueryValueEx(v)=$([D73]::Query($h, 'v'))"
try { $r = $nk.OpenSubKey('c', $false); W "  .NET OpenSubKey(c) на удалённом ключе -> $(if ($null -eq $r) { 'NULL (как будто ключа нет)' } else { $r })" } catch { W "  .NET OpenSubKey ERR $($_.Exception.GetType().FullName): $($_.Exception.Message)" }
try { $r = $nk.GetValue('v', 'DEFAULT'); W "  .NET GetValue(v) -> '$r'" } catch { W "  .NET GetValue ERR $($_.Exception.GetType().FullName): $($_.Exception.Message)" }
try { $r = $nk.GetSubKeyNames(); W "  .NET GetSubKeyNames -> $($r.Count)" } catch { W "  .NET GetSubKeyNames ERR $($_.Exception.GetType().FullName): $($_.Exception.Message)" }
try { $r = $nk.GetValueNames(); W "  .NET GetValueNames -> $($r.Count)" } catch { W "  .NET GetValueNames ERR $($_.Exception.GetType().FullName): $($_.Exception.Message)" }
[void][D73]::RegCloseKey($h); $nk.Close()

W '== A2 символическая ссылка реестра (REG_LINK)'
function MkLink([string]$name, [string]$target) {
  $lh = [IntPtr]::Zero; $disp = 0
  $rc = [D73]::RegCreateKeyExW([D73]::HKCU, "$base\$name", 0, $null, 0x1 -bor 0x2, 0xF003F, [IntPtr]::Zero, [ref]$lh, [ref]$disp)   # VOLATILE|CREATE_LINK, KEY_ALL_ACCESS
  $b = [Text.Encoding]::Unicode.GetBytes($target)
  $rs = [D73]::RegSetValueExW($lh, 'SymbolicLinkValue', 0, 6, $b, $b.Length)
  W "  link $name -> $target : create rc=$rc set rc=$rs"; [void][D73]::RegCloseKey($lh)
}
$userRoot = "\REGISTRY\USER\$sid\$base"
MkLink 'loop' "$userRoot\loop"
MkLink 'dangling' "$userRoot\nothing_here"
MkLink 'tosam' '\REGISTRY\MACHINE\SAM\SAM'
$null = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$base\real\kid")
MkLink 'good' "$userRoot\real"
$long = 'x' * 300
foreach ($t in 'loop', 'dangling', 'tosam', 'good', $long, "real\$long", 'real\kid\..', 'real\\kid', 'real\kid\') {
  $x = [IntPtr]::Zero; $rc = [D73]::Open([D73]::HKCU, "$base\$t", [ref]$x); if ($rc -eq 0) { [void][D73]::RegCloseKey($x) }
  $nr = try { $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("$base\$t", $false); if ($null -eq $k) { 'NULL' } else { $k.Close(); 'OK' } } catch { "ERR $($_.Exception.GetType().Name)" }
  W ("  open '{0}': RegOpenKeyEx rc={1}; .NET OpenSubKey -> {2}" -f ($t.Substring(0, [Math]::Min(30, $t.Length))), $rc, $nr)
}
# закрытый ключ
$null = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$base\deny\kid")
$acl = Get-Acl "HKCU:\$base\deny"; $rule = New-Object System.Security.AccessControl.RegistryAccessRule([Security.Principal.WindowsIdentity]::GetCurrent().Name, 'ReadKey', 'ContainerInherit', 'None', 'Deny'); $acl.AddAccessRule($rule); Set-Acl "HKCU:\$base\deny" $acl
$x = [IntPtr]::Zero; W "  deny: RegOpenKeyEx rc=$([D73]::Open([D73]::HKCU, "$base\deny", [ref]$x))"
# только перечисление запрещено (QueryValue разрешено)
$null = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$base\noenum\kid")
$acl = Get-Acl "HKCU:\$base\noenum"; $r2 = New-Object System.Security.AccessControl.RegistryAccessRule([Security.Principal.WindowsIdentity]::GetCurrent().Name, 'EnumerateSubKeys', 'None', 'None', 'Deny'); $acl.AddAccessRule($r2); Set-Acl "HKCU:\$base\noenum" $acl
$x = [IntPtr]::Zero; $rc = [D73]::RegOpenKeyExW([D73]::HKCU, "$base\noenum", 0, 0x0001 -bor 0x100, [ref]$x)   # только KEY_QUERY_VALUE
W "  noenum: open QUERY_VALUE rc=$rc; RegEnumKeyEx rc=$(if ($rc -eq 0) { [D73]::Enum0($x) } else { '-' }); open KEY_READ rc=$([D73]::Open([D73]::HKCU, "$base\noenum", [ref]$x))"
# только чтение значений запрещено
$null = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$base\noval"); $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("$base\noval", $true); $k.SetValue('v', 1); $k.Close()
$acl = Get-Acl "HKCU:\$base\noval"; $r3 = New-Object System.Security.AccessControl.RegistryAccessRule([Security.Principal.WindowsIdentity]::GetCurrent().Name, 'QueryValues', 'None', 'None', 'Deny'); $acl.AddAccessRule($r3); Set-Acl "HKCU:\$base\noval" $acl
$x = [IntPtr]::Zero; $rc = [D73]::RegOpenKeyExW([D73]::HKCU, "$base\noval", 0, 0x0008 -bor 0x100, [ref]$x)   # только KEY_ENUMERATE_SUB_KEYS
W "  noval: open ENUM rc=$rc; RegQueryValueEx rc=$(if ($rc -eq 0) { [D73]::Query($x, 'v') } else { '-' }); open KEY_READ rc=$([D73]::Open([D73]::HKCU, "$base\noval", [ref]$x))"

if ($Payload -and (Test-Path "$Payload\INSTALL_CHECK.md")) {
  W '== A3 функции 7.2 на тех же ключах'
  $md = Get-Content -Raw -Encoding UTF8 "$Payload\INSTALL_CHECK.md"; $b0 = [regex]::Matches($md, '(?s)```powershell\r?\n(.*?)```')[0].Groups[1].Value
  function Cut([string]$t, [string]$a, [string]$b) { $i = $t.IndexOf($a); $j = $t.IndexOf($b, $i + 1); $t.Substring($i, $j - $i) }
  Invoke-Expression (Cut $b0 '  function global:RegSubKeysStrict(' '  function global:PathStrict')
  foreach ($t in 'loop', 'dangling', 'tosam', 'good', 'nope_missing') {
    $r1 = try { $q = RegSubKeysStrict "HKCU:\$base\$t"; if ($null -eq $q) { 'NULL = «ключа нет»' } else { "список $(@($q).Count)" } } catch { "СТОП: $($_.Exception.Message)" }
    $r2 = try { $q = RegValuesStrict "HKCU:\$base\$t" @(); if ($null -eq $q) { 'NULL = «ключа нет»' } else { "значений $($q.Count)" } } catch { "СТОП: $($_.Exception.Message)" }
    W "  7.2 '$t': RegSubKeysStrict -> $r1; RegValuesStrict -> $r2"
  }
}
foreach ($n in 'deny', 'noenum', 'noval') { $acl = Get-Acl "HKCU:\$base\$n"; foreach ($r in @($acl.Access | Where-Object { $_.AccessControlType -eq 'Deny' })) { [void]$acl.RemoveAccessRule($r) }; Set-Acl "HKCU:\$base\$n" $acl }
foreach ($n in 'loop', 'dangling', 'tosam', 'good') { $x = [IntPtr]::Zero; $rc = [D73]::RegOpenKeyExW([D73]::HKCU, "$base\$n", 0x8, 0xF003F, [ref]$x); if ($rc -eq 0) { W "  удалить ссылку ${n}: NtDeleteKey $([D73]::NtDeleteKey($x))"; [void][D73]::RegCloseKey($x) } else { W "  открыть ссылку $n как ссылку rc=$rc" } }
[Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($base, $false)

# ---------- B: WinHTTP Advanced Proxy ----------
function Dump([string[]]$roots) {
  $o = New-Object System.Collections.Generic.List[string]
  function Walk($k) {
    foreach ($n in $k.GetValueNames()) {
      $v = $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
      if ($v -is [byte[]]) { $v = 'BIN[' + $v.Length + '] ' + (($v | ForEach-Object { $_.ToString('x2') }) -join '') }
      elseif ($v -is [string[]]) { $v = 'MULTI ' + ($v -join '|') }
      $o.Add("$($k.Name) [$n] = $v")
    }
    foreach ($s in $k.GetSubKeyNames()) { try { $c = $k.OpenSubKey($s, $false); if ($c) { Walk $c; $c.Close() } } catch { $o.Add("$($k.Name)\$s ERR $($_.Exception.GetType().Name)") } }
  }
  foreach ($r in $roots) {
    $hive = if ($r -like 'HKLM\*') { [Microsoft.Win32.Registry]::LocalMachine } elseif ($r -like 'HKU\*') { [Microsoft.Win32.Registry]::Users } else { [Microsoft.Win32.Registry]::CurrentUser }
    $k = try { $hive.OpenSubKey(($r -replace '^(HKLM|HKCU|HKU)\\', ''), $false) } catch { $o.Add("$r ERR $($_.Exception.GetType().Name)"); $null }
    if ($k) { Walk $k; $k.Close() }
  }
  return ,$o.ToArray()
}
$roots = @('HKCU\Software', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings',
  'HKLM\SOFTWARE\Policies', 'HKLM\SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc', 'HKLM\SYSTEM\CurrentControlSet\Services\iphlpsvc',
  'HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKU\S-1-5-18\Software\Microsoft\Windows\CurrentVersion\Internet Settings',
  'HKU\S-1-5-19\Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKU\S-1-5-20\Software\Microsoft\Windows\CurrentVersion\Internet Settings')
$wide = @('HKLM\SOFTWARE\Microsoft', 'HKLM\SYSTEM\CurrentControlSet\Services')
function Diff($a, $b) { $sa = [Collections.Generic.HashSet[string]]::new([string[]]$a); $sb = [Collections.Generic.HashSet[string]]::new([string[]]$b)
  foreach ($l in $a) { if (-not $sb.Contains($l)) { W "    - $($l.Substring(0, [Math]::Min(400, $l.Length)))" } }
  foreach ($l in $b) { if (-not $sa.Contains($l)) { W "    + $($l.Substring(0, [Math]::Min(400, $l.Length)))" } } }
function Show { W "    show advproxy: $((netsh.exe winhttp show advproxy 2>&1) -join ' ' -replace '\s+', ' ') (exit $LASTEXITCODE)"; W "    show proxy: $((netsh.exe winhttp show proxy 2>&1) -join ' ' -replace '\s+', ' ')" }
if ($Payload -and (Test-Path "$Payload\INSTALL_CHECK.md")) {
  Invoke-Expression (Cut $b0 '  function global:Assert-NetEnv {' '  function global:Assert-Signed(')
  function global:Need($c, $m) { if (-not $c) { throw "СТОП: $m" } }
  function global:Log { process { } }
}
function NetEnv72 { if (Get-Command Assert-NetEnv -ErrorAction SilentlyContinue) { try { Assert-NetEnv; W '    7.2 Assert-NetEnv: OK (прокси не найден)' } catch { W "    7.2 Assert-NetEnv: $($_.Exception.Message)" } } }
W '== B0 исходное состояние'; Show; NetEnv72
$cases = @(
  @('manual', '{"Proxy":"127.0.0.1:9","ProxyBypass":"","AutoconfigUrl":"","AutoDetect":false}'),
  @('pac', '{"Proxy":"","ProxyBypass":"","AutoconfigUrl":"http://127.0.0.1:9/p.pac","AutoDetect":false}'),
  @('autodetect', '{"Proxy":"","ProxyBypass":"","AutoconfigUrl":"","AutoDetect":true}'),
  @('direct', '{"Proxy":"","ProxyBypass":"","AutoconfigUrl":"","AutoDetect":false}'))
$scopes = if ($adm) { 'user', 'machine' } else { 'user', 'machine' }
foreach ($sc in $scopes) {
  foreach ($c in $cases) {
    $useWide = ($sc -eq 'machine' -and $c[0] -eq 'manual')
    $before = Dump ($roots + $(if ($useWide) { $wide } else { @() }))
    $js = $c[1].Replace('"', '\"')
    $o = (netsh.exe winhttp set advproxy setting-scope=$sc settings=$js 2>&1) -join ' '; $ex = $LASTEXITCODE
    W "== B $sc $($c[0]): set advproxy exit $ex : $o"
    $after = Dump ($roots + $(if ($useWide) { $wide } else { @() }))
    Diff $before $after; Show; NetEnv72
  }
  # вернуть «напрямую» (последний случай уже direct); попытки reset
  W "    reset advproxy: $((netsh.exe winhttp reset advproxy 2>&1) -join ' ') (exit $LASTEXITCODE)"
}
W "  reset proxy: $((netsh.exe winhttp reset proxy 2>&1) -join ' ')"
W '== B9 после всего'; Show; NetEnv72
W 'done'
