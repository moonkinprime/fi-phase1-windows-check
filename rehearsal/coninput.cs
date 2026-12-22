// Репетиция установки: печатает строку в ЖИВОЕ окно консоли другого процесса, как с клавиатуры, и снимает его экран в текст.
// Только для одноразовой VM в CI. НЕ часть инструкции, на ПК не попадает.
using System; using System.IO; using System.Text; using System.Runtime.InteropServices;
static class P {
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool FreeConsole();
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool AttachConsole(uint pid);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool WriteConsoleInputW(IntPtr h, IR[] b, uint n, out uint w);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetConsoleScreenBufferInfo(IntPtr h, out CSBI i);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool ReadConsoleOutputCharacterW(IntPtr h, [Out] char[] b, uint n, int c, out uint r);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern short VkKeyScanW(char c);
  [StructLayout(LayoutKind.Explicit, CharSet = CharSet.Unicode, Size = 20)] struct IR {
    [FieldOffset(0)] public ushort Type; [FieldOffset(4)] public int Down; [FieldOffset(8)] public ushort Rep;
    [FieldOffset(10)] public ushort Vk; [FieldOffset(12)] public ushort Scan; [FieldOffset(14)] public ushort Ch; [FieldOffset(16)] public uint State; }
  [StructLayout(LayoutKind.Sequential)] struct CSBI { public short SX, SY, CX, CY; public ushort Attr; public short L, T, R, B, MX, MY; }
  static Exception E(string w) { return new Exception(w + ": " + Marshal.GetLastWin32Error()); }
  static IntPtr Open(string n) { IntPtr h = CreateFileW(n, 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero); if (h == new IntPtr(-1)) throw E(n); return h; }
  static int Main(string[] a) {   // <pid> send|screen <файл> <файл ошибок>
    try {
      FreeConsole(); int n = 0; while (!AttachConsole(uint.Parse(a[0]))) { if (++n > 40) throw E("AttachConsole"); System.Threading.Thread.Sleep(250); }
      if (a[1] == "send") {
        IntPtr h = Open("CONIN$"); string s = File.ReadAllText(a[2]).TrimEnd('\r', '\n') + "\r"; uint w;
        foreach (char c in s) {
          short v = VkKeyScanW(c); IR k = new IR(); k.Type = 1; k.Down = 1; k.Rep = 1; k.Ch = c; k.Vk = (ushort)(v == -1 ? 0 : v & 0xFF); k.State = (v != -1 && (v & 0x100) != 0) ? 0x10u : 0;
          IR u = k; u.Down = 0; if (!WriteConsoleInputW(h, new IR[] { k, u }, 2, out w) || w != 2) throw E("WriteConsoleInput");
          System.Threading.Thread.Sleep(5);
        }
      } else {
        IntPtr h = Open("CONOUT$"); CSBI i; if (!GetConsoleScreenBufferInfo(h, out i)) throw E("GetConsoleScreenBufferInfo");
        StringBuilder o = new StringBuilder();
        for (int y = 0; y <= i.CY; y++) { char[] b = new char[i.SX]; uint r; if (!ReadConsoleOutputCharacterW(h, b, (uint)i.SX, y << 16, out r)) throw E("ReadConsoleOutputCharacter"); o.AppendLine(new string(b, 0, (int)r).TrimEnd(' ', '\0')); }
        File.WriteAllText(a[2], o.ToString(), new UTF8Encoding(false));
      }
      return 0;
    } catch (Exception e) { File.WriteAllText(a[3], e.ToString(), new UTF8Encoding(false)); return 1; }
  }
}
