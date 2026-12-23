"""Windows: служебные процессы PostgreSQL, пережившие свой главный процесс.

Если базу сняли вместе с деревом процессов, один из них может остаться и держать порт и журнал запуска.
Новая база тогда не поднимется до перезагрузки. Убираем только процессы нашей копии postgres.exe, у которых
главный процесс уже исчез: у работающей базы (в том числе у другой на той же копии) он жив.

Процесс, снятый в момент создания, остаётся приостановленным, и Windows не показывает путь к его программе.
Тогда путь берётся из командной строки."""
import os
import subprocess
from pathlib import Path

SCRIPT = r"""
$exe = $env:FI_PG_EXE
$all = @(Get-CimInstance Win32_Process -Filter "Name='postgres.exe'" | Where-Object {
  $_.ExecutablePath -eq $exe -or (-not $_.ExecutablePath -and "$($_.CommandLine)".Replace('/', '\').IndexOf($exe, 'OrdinalIgnoreCase') -ge 0) })
$ids = @($all | ForEach-Object { $_.ProcessId })
$all | Where-Object { $_.CommandLine -match '--forkchild' -and $ids -notcontains $_.ParentProcessId } | ForEach-Object {
  Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
  '{0} {1}' -f $_.ProcessId, ($_.CommandLine -replace '^.*--forkchild', '--forkchild')
}
"""


def clear(bin_dir: Path) -> list[str]:
    if os.name != "nt":
        return []
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"} | {"FI_PG_EXE": str(Path(bin_dir).resolve() / "postgres.exe")}
    exe = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    r = subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-Command", SCRIPT], stdin=subprocess.DEVNULL, env=env,
                       capture_output=True, text=True, encoding="oem", errors="replace", timeout=60, creationflags=0x08000000)
    return r.stdout.split("\n")[:-1]
