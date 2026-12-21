# Диагностика rev7.4.1 (НЕ часть инструкции): поведение Windows для блокировки входных файлов, типы DisplayName/ProductName, Defender.
$ErrorActionPreference = 'Continue'
function P($m) { Write-Host "DIAG741 | $m" }
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Text;
public static class Dg741 {
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern SafeFileHandle CreateFileW(string p, uint acc, uint share, IntPtr sa, uint disp, uint flags, IntPtr t);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern int GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder b, int n, int f);
  [StructLayout(LayoutKind.Sequential)] public struct BHFI { public uint Attr; public long C; public long A; public long W; public uint Vol; public uint SizeHi; public uint SizeLo; public uint Links; public uint IdxHi; public uint IdxLo; }
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out BHFI i);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadFile(SafeFileHandle h, byte[] b, int n, out int got, IntPtr ov);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetFilePointerEx(SafeFileHandle h, long d, out long np, int m);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateFileMappingW(SafeFileHandle h, IntPtr sa, uint prot, uint hi, uint lo, string name);
  [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr MapViewOfFile(IntPtr m, uint acc, uint hi, uint lo, UIntPtr n);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool FlushViewOfFile(IntPtr p, UIntPtr n);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
  public static SafeFileHandle Lock(string p) { return CreateFileW(p, 0x80000000, 1, IntPtr.Zero, 3, 0x00200000 | 0x80, IntPtr.Zero); }
  public static string Final(SafeFileHandle h) { StringBuilder b = new StringBuilder(1024); int n = GetFinalPathNameByHandleW(h, b, 1024, 0); return n > 0 ? b.ToString() : "ERR " + Marshal.GetLastWin32Error(); }
  public static string Info(SafeFileHandle h) { BHFI i; if (!GetFileInformationByHandle(h, out i)) return "ERR " + Marshal.GetLastWin32Error(); return "attr 0x" + i.Attr.ToString("X") + " links " + i.Links + " size " + i.SizeLo + " idx " + i.IdxHi + ":" + i.IdxLo; }
  public static string Hash(SafeFileHandle h) {
    long np; if (!SetFilePointerEx(h, 0, out np, 0)) return "ERR seek " + Marshal.GetLastWin32Error();
    var sha = System.Security.Cryptography.SHA256.Create(); byte[] b = new byte[65536]; int got;
    while (true) { if (!ReadFile(h, b, b.Length, out got, IntPtr.Zero)) return "ERR read " + Marshal.GetLastWin32Error(); if (got == 0) break; sha.TransformBlock(b, 0, got, null, 0); }
    sha.TransformFinalBlock(new byte[0], 0, 0); return BitConverter.ToString(sha.Hash).Replace("-", "").ToLower();
  }
  static IntPtr view;
  public static string MapRw(string p) {
    SafeFileHandle f = CreateFileW(p, 0xC0000000, 3, IntPtr.Zero, 3, 0x80, IntPtr.Zero);
    if (f.IsInvalid) return "ERR open " + Marshal.GetLastWin32Error();
    IntPtr m = CreateFileMappingW(f, IntPtr.Zero, 0x04, 0, 0, null); if (m == IntPtr.Zero) return "ERR map " + Marshal.GetLastWin32Error();
    view = MapViewOfFile(m, 0x0002, 0, 0, UIntPtr.Zero); if (view == IntPtr.Zero) return "ERR view " + Marshal.GetLastWin32Error();
    CloseHandle(m); f.Close(); return "ok (file and mapping handles closed, view kept)";
  }
  public static string PokeView(byte v) { Marshal.WriteByte(view, 0, v); return FlushViewOfFile(view, UIntPtr.Zero) ? "flushed" : "ERR flush " + Marshal.GetLastWin32Error(); }
}
'@
$py = (Get-Command py.exe -ErrorAction SilentlyContinue).Source; $node = (Get-Command node.exe -ErrorAction SilentlyContinue).Source
P "py $py node $node"
Remove-Item -Recurse -Force D:\dg -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force D:\dg\in | Out-Null
Set-Content -Encoding ASCII D:\dg\in\a.txt 'hello'; Set-Content -Encoding ASCII D:\dg\in\b.txt 'mapped'
$h = [Dg741]::Lock('D:\dg\in\a.txt'); P "lock a.txt: invalid=$($h.IsInvalid) err=$([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
P "final: $([Dg741]::Final($h)) | info: $([Dg741]::Info($h)) | sha: $([Dg741]::Hash($h))"
function Child($code) { $o = & powershell.exe -NoProfile -Command $code 2>&1; P "  child [$code] -> $($o -join ' ')" }
Child "try { [IO.File]::OpenWrite('D:\dg\in\a.txt').Close(); 'write OK' } catch { 'write FAIL ' + `$_.Exception.InnerException.HResult + ' ' + `$_.Exception.Message }"
Child "try { [IO.File]::AppendAllText('D:\dg\in\a.txt','x'); 'append OK' } catch { 'append FAIL ' + `$_.Exception.Message }"
Child "try { [IO.File]::Move('D:\dg\in\a.txt','D:\dg\in\a2.txt'); 'rename OK' } catch { 'rename FAIL ' + `$_.Exception.Message }"
Child "try { [IO.File]::Delete('D:\dg\in\a.txt'); if (Test-Path 'D:\dg\in\a.txt') { 'delete no effect' } else { 'delete OK' } } catch { 'delete FAIL ' + `$_.Exception.Message }"
Child "try { [IO.Directory]::Move('D:\dg\in','D:\dg\in_moved'); 'dir rename OK' } catch { 'dir rename FAIL ' + `$_.Exception.Message }"
Child "try { [IO.File]::ReadAllText('D:\dg\in\a.txt').Trim() } catch { 'read FAIL ' + `$_.Exception.Message }"
Child "cmd /c mklink /H D:\dg\in\a_hl.txt D:\dg\in\a.txt"
P "after hardlink attempt: info $([Dg741]::Info($h))"
if ($py) { $o = & $py -3 -c "print(open(r'D:\dg\in\a.txt','rb').read())" 2>&1; P "python read while locked: $o" }
if ($node) { $o = & $node -e "console.log(require('fs').readFileSync('D:/dg/in/a.txt','utf8').trim())" 2>&1; P "node read while locked: $o" }
P "after children: final $([Dg741]::Final($h)) sha $([Dg741]::Hash($h)) exists a.txt=$(Test-Path D:\dg\in\a.txt) in_moved=$(Test-Path D:\dg\in_moved)"
$h.Close()
# writer open before lock
$w = [IO.File]::Open('D:\dg\in\b.txt', 'Open', 'ReadWrite', 'ReadWrite'); $h2 = [Dg741]::Lock('D:\dg\in\b.txt'); P "lock while writer open: invalid=$($h2.IsInvalid) err=$([Runtime.InteropServices.Marshal]::GetLastWin32Error())"; $w.Close(); if (-not $h2.IsInvalid) { $h2.Close() }
# mapped writable view kept, then lock, then write through view
P "map: $([Dg741]::MapRw('D:\dg\in\b.txt'))"
$h3 = [Dg741]::Lock('D:\dg\in\b.txt'); P "lock with RW view alive: invalid=$($h3.IsInvalid) err=$([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
if (-not $h3.IsInvalid) { $s1 = [Dg741]::Hash($h3); P "poke: $([Dg741]::PokeView(0x4D))"; $s2 = [Dg741]::Hash($h3); P "hash via lock handle before/after view write: $s1 / $s2 changed=$($s1 -ne $s2)"; $h3.Close() }
P "b.txt now: $((Get-Content -Raw D:\dg\in\b.txt).Trim())"
# junction parent
cmd /c mklink /J D:\dg\j D:\dg\in | Out-Null
$h4 = [Dg741]::Lock('D:\dg\j\a.txt'); P "via junction: invalid=$($h4.IsInvalid) final $([Dg741]::Final($h4)) info $([Dg741]::Info($h4))"; if (-not $h4.IsInvalid) { $h4.Close() }
cmd /c mklink D:\dg\in\sym.txt D:\dg\in\a.txt | Out-Null
$h5 = [Dg741]::Lock('D:\dg\in\sym.txt'); P "file symlink with OPEN_REPARSE_POINT: invalid=$($h5.IsInvalid) final $([Dg741]::Final($h5)) info $([Dg741]::Info($h5))"; if (-not $h5.IsInvalid) { $h5.Close() }

# ---- registry value types
function Scan($hive, $sub, $val, $view) {
  $b = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $(if ($view -eq 32) { 'Registry32' } else { 'Registry64' }))
  $k = $b.OpenSubKey($sub); if ($null -eq $k) { P "types $hive\$sub [$val] ($view): нет ключа"; return }
  $cnt = @{}; $ex = @()
  foreach ($n in $k.GetSubKeyNames()) { $c = $k.OpenSubKey($n); if ($null -eq $c) { $cnt['noopen'] += 1; continue }
    if ($c.GetValueNames() -contains $val) { $t = "$($c.GetValueKind($val))"; $cnt[$t] += 1; if ($t -ne 'String') { $ex += "${n}=${t}:$($c.GetValue($val, $null, 'DoNotExpandEnvironmentNames'))" } } else { $cnt['absent'] += 1; if ($ex.Count -lt 6) { $ex += "$n=absent" } }
    $c.Close() }
  P "types $hive\$sub [$val] ($view): $(@($cnt.Keys | Sort-Object | ForEach-Object { "$_=$($cnt[$_])" }) -join ', ') | примеры: $(@($ex | Select-Object -First 8) -join ' ; ')"
  $k.Close(); $b.Close()
}
foreach ($v in 64, 32) {
  Scan 'LocalMachine' 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' 'DisplayName' $v
  Scan 'CurrentUser' 'Software\Microsoft\Windows\CurrentVersion\Uninstall' 'DisplayName' $v
  Scan 'LocalMachine' 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' 'DisplayVersion' $v
  Scan 'LocalMachine' 'SOFTWARE\Classes\Installer\Products' 'ProductName' $v
  Scan 'CurrentUser' 'Software\Microsoft\Installer\Products' 'ProductName' $v
}
$acl = try { (Get-Acl 'HKCU:\Software\Microsoft\Installer' -ErrorAction Stop).Access | ForEach-Object { "$($_.IdentityReference):$($_.RegistryRights)" } } catch { "нет ключа: $($_.Exception.Message)" }
P "HKCU\Software\Microsoft\Installer ACL: $($acl -join ' ; ')"
# ---- Defender
try { $s = Get-MpComputerStatus -ErrorAction Stop; P "Defender: AMServiceEnabled $($s.AMServiceEnabled) RealTime $($s.RealTimeProtectionEnabled) OnAccess $($s.OnAccessProtectionEnabled) IOAV $($s.IoavProtectionEnabled) Behavior $($s.BehaviorMonitorEnabled) AMRunningMode $($s.AMRunningMode) Tamper $($s.IsTamperProtected)" } catch { P "Get-MpComputerStatus: $($_.Exception.Message)" }
P "WinDefend: $((Get-Service WinDefend -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Status) $($_.StartType)" }))"
P "policies: $((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -ErrorAction SilentlyContinue | Out-String).Trim() -replace '\s+', ' ')"
P "policies RTP: $((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' -ErrorAction SilentlyContinue | Out-String).Trim() -replace '\s+', ' ')"
try { $p = Get-MpPreference -ErrorAction Stop; P "pref: DisableRealtimeMonitoring $($p.DisableRealtimeMonitoring) ExclusionPath $($p.ExclusionPath -join ',') ExclusionProcess $($p.ExclusionProcess -join ',')" } catch { P "Get-MpPreference: $($_.Exception.Message)" }
try { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop; Start-Sleep 5; $s = Get-MpComputerStatus; P "после Set-MpPreference -DisableRealtimeMonitoring false: RealTime $($s.RealTimeProtectionEnabled) OnAccess $($s.OnAccessProtectionEnabled)" } catch { P "Set-MpPreference: $($_.Exception.Message)" }
try { $p = Get-MpPreference -ErrorAction Stop; P "pref after: DisableRealtimeMonitoring $($p.DisableRealtimeMonitoring) ExclusionPath $($p.ExclusionPath -join ',')" } catch { }
# EICAR-like harmless check not used. Write test file with Defender on:
Set-Content D:\dg\probe.txt 'probe'; P "write with defender: $(Test-Path D:\dg\probe.txt)"
P 'DONE'
