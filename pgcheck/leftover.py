"""Повторяет остаток неудачной проверки: временная база работает, её файлы частично удалены.

  python leftover.py ПАПКА_BIN ПАПКА_test_tmp pid|nopid

Плюс процесс python, который держит журнал в этой папке."""
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

BIN, TMP, MODE = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
sys.stdout.reconfigure(encoding="utf-8")
home = TMP / "pt" / "pg0"
data, sec = home / "data", home / "secrets"
sec.mkdir(parents=True)
data.mkdir()
who = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
subprocess.run([r"C:\Windows\System32\icacls.exe", str(data), "/grant", f"{who}:(OI)(CI)F"], capture_output=True, check=True)
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]


def tool(name, *args):
    with open(sec / f"{name}.out", "wb") as f:
        subprocess.run([str(BIN / f"{name}.exe"), *args], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, check=True,
                       timeout=150, creationflags=0x08000000)


tool("initdb", "-D", str(data), "-U", "postgres", "--auth=trust", "--encoding=UTF8", "--locale-provider=builtin",
     "--builtin-locale=C.UTF-8", "--locale=C")
with open(data / "postgresql.conf", "a", encoding="utf-8") as f:
    f.write(f"listen_addresses = '127.0.0.1'\nport = {port}\nlogging_collector = on\n")
tool("pg_ctl", "-D", str(data), "-l", str(home / "data_start.log"), "-w", "-t", "120", "start")
try:
    (sec / "pg_ctl.out").unlink()
    print("файл вывода удалился: на ПК было иначе")
except PermissionError as e:
    print("как на ПК:", str(e)[:120])
# процесс теста, оставшийся без главного: держит свой журнал в папке проверки
logs = TMP / "pt" / "home0" / "logs"
logs.mkdir(parents=True)
subprocess.Popen([sys.executable, "-c", "import sys, time; f = open(sys.argv[2] + '/logs/collector.log', 'w'); time.sleep(900)", "--home",
                  str(TMP / "pt" / "home0")], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                 creationflags=0x08000000)
while not (logs / "collector.log").exists():
    time.sleep(0.2)
if MODE == "nopid":
    shutil.rmtree(TMP, ignore_errors=True)
with socket.socket() as s:
    print("порт базы отвечает:", s.connect_ex(("127.0.0.1", port)) == 0)
print("осталось:", sorted(str(p.relative_to(TMP)) for p in TMP.rglob("*"))[:12])
