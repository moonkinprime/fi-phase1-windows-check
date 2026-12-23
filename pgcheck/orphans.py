"""Windows: служебные процессы PostgreSQL, пережившие свой главный процесс.

Если базу сняли вместе с деревом процессов, один из них может остаться и держать порт и журнал запуска.
Новая база тогда не поднимется до перезагрузки. Убираем только процессы нашей копии postgres.exe, у которых
главный процесс уже исчез: у работающей базы (в том числе у другой на той же копии) он жив.

Узнаём их по командной строке: у процесса, застрявшего в момент создания, Windows не всегда показывает
обычный путь к программе."""
import logging
import os
import subprocess
from pathlib import Path

log = logging.getLogger("fi.pg")

SCRIPT = r"""
$start = '"' + $env:FI_PG_EXE + '" --forkchild'
$all = @(Get-CimInstance Win32_Process -Filter "Name='postgres.exe'")
$ids = @($all | ForEach-Object { $_.ProcessId })
$all | Where-Object { "$($_.CommandLine)".Replace('/', '\').StartsWith($start, 'OrdinalIgnoreCase') -and
                      $ids -notcontains $_.ParentProcessId } | ForEach-Object {
  $id = [int]$_.ProcessId; $why = ''
  try { Stop-Process -Id $id -Force -ErrorAction Stop } catch { $why = ' ' + $_.Exception.Message }
  for ($i = 0; $i -lt 100 -and (Get-Process -Id $id -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 100 }
  $end = if (Get-Process -Id $id -ErrorAction SilentlyContinue) { 'alive' } else { 'stopped' }
  '{0} {1} {2}{3}' -f $id, $end, ($_.CommandLine -replace '^.*--forkchild', '--forkchild'), $why
}
"""


def clear(bin_dir: Path) -> list[str]:
    if os.name != "nt":
        return []
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"} | {"FI_PG_EXE": str(Path(bin_dir).resolve() / "postgres.exe")}
    exe = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    r = subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-Command", SCRIPT], stdin=subprocess.DEVNULL, env=env,
                       capture_output=True, text=True, encoding="oem", errors="replace", timeout=60, creationflags=0x08000000)
    if r.returncode or r.stderr.strip():
        log.warning("поиск остатков базы: код %s, %s", r.returncode, r.stderr.strip()[:300])
    return r.stdout.split("\n")[:-1]
