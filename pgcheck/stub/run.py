"""Пустышка вместо кода платформы: проверяется только скрипт установки pc_setup.py."""
import socket, sys, time
from pathlib import Path
sys.stdout is None or sys.stdout.reconfigure(encoding="utf-8")
home = Path(__file__).resolve().parent.parent / "run"
if sys.argv[1] == "dbinit":
    for f in ("pg/PG_VERSION", "secrets/admin.env"):
        (home / f).parent.mkdir(parents=True, exist_ok=True); (home / f).write_text("18")
elif sys.argv[1] == "all":
    s = socket.socket()                       # как настоящая: порт занят, пока платформа работает
    s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    s.bind(("127.0.0.1", 54330)); s.listen(16)
    (home / "platform.stop").unlink(missing_ok=True)
    for i in range(900):
        (home / "beat").write_text(f"{i} {sys.stderr is None}"); time.sleep(1)
        if (home / "platform.stop").exists():
            break
elif sys.argv[1] == "stop":
    (home / "platform.stop").touch()
elif sys.argv[1] == "report":
    print("Сборщик 0.0.0: проверка", (home / "beat").read_text())
