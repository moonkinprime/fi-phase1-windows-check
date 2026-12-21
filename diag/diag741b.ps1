# Диагностика rev7.4.1 (НЕ часть инструкции): шаг времени записи ключа реестра (LastWriteTime), который видит RegQueryInfoKey.
# Вопрос: если значение меняется в тот же «тик», время записи ключа не меняется -> штамп до/после этого не увидит?
$ErrorActionPreference = 'Continue'
function P($m) { Write-Host "DIAG741B | $m" }
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Dg741b {
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegCreateKeyExW(IntPtr h, string sub, int r, string c, int o, int sam, IntPtr sa, out IntPtr res, out int d);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegSetValueExW(IntPtr h, string n, int r, int t, byte[] d, int l);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegQueryInfoKeyW(IntPtr h, IntPtr c, IntPtr cl, IntPtr r, out int sk, IntPtr msk, IntPtr mc, out int vc, IntPtr mvn, IntPtr mvl, IntPtr sd, out long lw);
  [DllImport("advapi32.dll")] static extern int RegCloseKey(IntPtr h);
  [DllImport("ntdll.dll")] static extern int NtQueryTimerResolution(out uint min, out uint max, out uint cur);
  public static string Res() { uint a, b, c; NtQueryTimerResolution(out a, out b, out c); return "таймер: мин " + a + ", макс " + b + ", текущий " + c + " (x100 нс)"; }
  static IntPtr K;
  public static void Open(string sub) { int d; int c = RegCreateKeyExW(new IntPtr(unchecked((int)0x80000001)), sub, 0, null, 0, 0x20006 | 0x20019, IntPtr.Zero, out K, out d); if (c != 0) throw new Exception("open " + c); }
  public static long LW() { int sk, vc; long lw; int c = RegQueryInfoKeyW(K, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sk, IntPtr.Zero, IntPtr.Zero, out vc, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out lw); if (c != 0) throw new Exception("info " + c); return lw; }
  public static void Set(int i) { byte[] b = BitConverter.GetBytes(i); int c = RegSetValueExW(K, "v", 0, 4, b, 4); if (c != 0) throw new Exception("set " + c); }
  public static string Run(int n, int spinUs) {
    int same = 0; long minD = long.MaxValue, maxD = 0; var sw = new System.Diagnostics.Stopwatch();
    var ds = new System.Collections.Generic.SortedDictionary<long, int>();
    for (int i = 0; i < n; i++) {
      Set(i); long a = LW();
      sw.Restart(); while (sw.Elapsed.TotalMilliseconds * 1000 < spinUs) { }
      Set(i + 1000000); long b = LW();
      long d = b - a; if (d == 0) same++; else { if (d < minD) minD = d; if (d > maxD) maxD = d; }
      long bucket = d / 10000; if (ds.ContainsKey(bucket)) ds[bucket]++; else ds[bucket] = 1;
    }
    var sb = new System.Text.StringBuilder();
    foreach (var kv in ds) sb.Append(kv.Key + "мс:" + kv.Value + " ");
    return "пауза " + spinUs + " мкс: из " + n + " пар время записи НЕ изменилось в " + same + "; ненулевые шаги " + (minD == long.MaxValue ? "-" : minD.ToString()) + ".." + maxD + " (x100 нс); распределение " + sb;
  }
  public static void Close() { RegCloseKey(K); }
}
'@
P ([Dg741b]::Res())
[Dg741b]::Open('Software\wt741lw')
try {
  foreach ($us in 0, 100, 1000, 5000, 16000, 20000) { P ([Dg741b]::Run($(if ($us -ge 5000) { 60 } else { 400 }), $us)) }
} finally { [Dg741b]::Close(); Remove-Item -Recurse -Force 'HKCU:\Software\wt741lw' }
P "ОС $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
