"""Этап 2 на ПК: код, своя копия PostgreSQL, проверка тестами, создание или обновление базы, запуск.

  D:\\crypto_platform\\.venv\\Scripts\\python.exe -I D:\\crypto_steps\\stage2\\pc_setup.py

Всё лежит внутри папки платформы. Служба, реестр, PATH и автозапуск не трогаются. Готовые шаги при повторе пропускаются,
при любой ошибке скрипт останавливается и пишет причину. Если новая версия не заработала, возвращается прошлая. Рядом должны лежать app.zip и app.zip.sha256.
"""
import argparse
import datetime as dt
import hashlib
import importlib.util
import locale
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import zipfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
NEED_FREE = 25_000_000_000                # база растёт примерно на 0,25–0,4 ГБ в сутки
GUARD_PORT = 54330                        # его держит работающая платформа
QUIET = {"creationflags": 0x08000000} if os.name == "nt" else {}


class Stop(Exception):
    pass


class Setup:
    def __init__(self, root: Path, pyexe: Path):
        self.root, self.py = root, pyexe
        self.app, self.pg, self.home = root / "app", root / "postgresql-18.7", root / "run"
        self.new = self.app                        # откуда берём код до замены: app.part, если версия новая
        self.kept: Path | None = None              # прошлая версия, если в этом запуске её заменили
        self.log = root / f"setup2_log_{dt.datetime.now():%Y-%m-%d_%H%M%S}.txt"

    def say(self, text: str) -> None:
        line = f"{dt.datetime.now():%H:%M:%S} {text}"
        print(line, flush=True)
        with open(self.log, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def call(self, *args, env=None, timeout=900) -> str:
        """Команда нашим Python. Весь вывод в журнал, ненулевой код = СТОП."""
        r = subprocess.run([str(self.py), "-I", *map(str, args)], capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout,
                           env=env, cwd=self.root, **QUIET)
        raw = r.stdout + r.stderr
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:                 # pytest пишет в кодировке Windows
            text = raw.decode(locale.getencoding(), "replace")
        text = text.replace("\r\n", "\n").strip()
        with open(self.log, "a", encoding="utf-8") as f:
            f.write(f"--- {' '.join(map(str, args))}: код {r.returncode}\n{text}\n---\n")
        if r.returncode:
            raise Stop(f"команда завершилась с кодом {r.returncode}: " + " / ".join(text.splitlines()[-6:])[-700:])
        return text

    # ---------- шаги

    def check_place(self) -> str:
        if not self.py.is_file():
            raise Stop(f"Нет {self.py}: сначала нужна установка 7.6")
        v = self.call("-c", "import sys, psycopg, fastapi, httpx, websockets, alembic; print(sys.version.split()[0])")
        if v != "3.14.11":
            raise Stop(f"Python {v}, а нужен 3.14.11")
        free = shutil.disk_usage(self.root).free
        if free < NEED_FREE:
            raise Stop(f"Свободно {free / 1e9:.0f} ГБ, нужно не меньше {NEED_FREE / 1e9:.0f}")
        return f"Python {v}, свободно {free / 1e9:.0f} ГБ"

    def put_code(self) -> str:
        z, want = HERE / "app.zip", (HERE / "app.zip.sha256").read_text().split()[0]
        with open(z, "rb") as f:
            got = hashlib.file_digest(f, "sha256").hexdigest()
        if got != want:
            raise Stop(f"app.zip не тот: SHA-256 {got}")
        mark = self.app / "VERSION.sha256"
        if mark.is_file() and mark.read_text() == want:
            return "код этой версии уже на месте"
        if self.app.exists():
            if not mark.is_file():
                raise Stop(f"{self.app} уже есть, но ставил её не этот скрипт. Он ничего не перезаписывает.")
            if self.old_name().exists():
                raise Stop(f"{self.old_name()} уже есть")
        self.sweep(self.root / "test_tmp")
        part = self.root / "app.part"
        if part.exists():                          # недоделанная прошлая попытка этого же скрипта
            shutil.rmtree(part)
        with zipfile.ZipFile(z) as f:
            names = [i.filename for i in f.infolist() if not i.is_dir()]
            for n in names:
                if PurePosixPath(n).is_absolute() or ".." in PurePosixPath(n).parts or "\\" in n or ":" in n:
                    raise Stop(f"Подозрительное имя в app.zip: {n!r}")
            f.extractall(part)
        (part / "VERSION.sha256").write_text(want)
        self.new = part
        return f"{len(names)} файлов, SHA-256 {want[:12]}…"

    def old_name(self) -> Path:
        return self.root / f"app_old_{(self.app / 'VERSION.sha256').read_text()[:12]}"

    @staticmethod
    def working() -> bool:
        with socket.socket() as s:
            return s.connect_ex(("127.0.0.1", GUARD_PORT)) == 0

    def swap(self) -> str:
        """Новая версия встаёт на место после своих тестов. До этого шага старая продолжает писать данные."""
        if self.new == self.app:
            return "замена не нужна"
        if self.app.exists():
            self.stop_platform("на время замены")
            keep = self.old_name()
            try:
                self.move(self.app, keep)
            except PermissionError:
                raise Stop(f"папка {self.app} занята. Закрой окна и терминалы, открытые в ней, и запусти снова") from None
            self.kept = keep
        self.move(self.new, self.app)
        self.new = self.app
        return "код на месте" + (f", прошлая версия в {self.kept.name}" if self.kept else "")

    def stop_platform(self, why: str) -> None:
        if not self.working():
            return
        self.say(f"  останавливаю платформу {why}")
        self.call(self.app / "run.py", "stop")
        end = time.monotonic() + 120
        while self.working():
            if time.monotonic() > end:
                raise Stop("платформа не остановилась за две минуты")
            time.sleep(1)

    def back_to_old(self) -> None:
        """Новая версия встала на место, но не заработала: возвращаем прошлую, чтобы запись данных продолжалась.
        Таблицы новее прежних ей не мешают: обновление только добавляет."""
        if not self.kept:
            return
        self.stop_platform("чтобы вернуть прошлую версию")
        self.call(self.app / "run.py", "dbstop")
        failed = self.root / "app.part"
        if failed.exists():
            shutil.rmtree(failed)
        self.move(self.app, failed)
        self.move(self.kept, self.app)
        self.start()
        self.say(f"  прошлая версия из {self.kept.name} возвращена и запущена, новая лежит в {failed.name}")

    def put_base(self) -> str:
        if self.pg.exists():
            spec = importlib.util.spec_from_file_location("install_pg", self.app / "scripts" / "install_pg.py")
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            n = sum(1 for f in self.pg.rglob("*") if f.is_file())
            if n != m.FILES:
                raise Stop(f"В {self.pg} {n} файлов вместо {m.FILES}")
            return "PostgreSQL 18.7 уже на месте"
        return self.call(self.new / "scripts" / "install_pg.py", "--dest", self.pg, timeout=3600).splitlines()[-1][9:]

    @staticmethod
    def move(src: Path, dst: Path) -> None:
        """Windows не даёт переименовать папку, пока антивирус читает файлы в ней, поэтому несколько попыток."""
        for left in range(9, -1, -1):
            try:
                os.replace(src, dst)
                return
            except PermissionError:
                if not left:
                    raise
                time.sleep(0.5)

    def sweep(self, tmp: Path, strict: bool = True) -> None:
        """Останавливает процессы прошлой проверки и удаляет её папку. Рабочей базы здесь не бывает."""
        for pid in list(tmp.glob("pt/*/*/postmaster.pid")):
            subprocess.run([str(self.pg / "bin" / f"pg_ctl{'.exe' if os.name == 'nt' else ''}"), "-D", str(pid.parent), "-m", "immediate", "-w",
                            "-t", "30", "stop"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=60, **QUIET)
            self.say(f"  остановлена временная база {pid.parent}")
        for n in range(180):                       # база без своего postmaster.pid закрывается сама в течение минуты
            if not tmp.exists():
                return
            shutil.rmtree(tmp, ignore_errors=True)
            if n == 4 and os.name == "nt":
                for line in self.kill_left(tmp):
                    self.say(f"  остановлен процесс прошлой проверки: {line}")
            if n == 10:
                self.say("  жду, пока закроется временная база прошлой проверки, до полутора минут")
            time.sleep(0.5)
        text = f"не удалось удалить папку временной проверки {tmp}"
        if strict:
            raise Stop(text)
        self.say(f"  {text}")

    @staticmethod
    def kill_left(tmp: Path) -> list[str]:
        """Только процессы, у которых в командной строке стоит папка временной проверки."""
        script = r"""
$t = $env:FI_TMP
Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe' OR Name='postgres.exe'" | Where-Object {
  "$($_.CommandLine)".Replace('/', '\').IndexOf($t + '\', [StringComparison]::OrdinalIgnoreCase) -ge 0 } | ForEach-Object {
  Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; '{0} {1}' -f $_.ProcessId, $_.Name }
"""
        env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"} | {"FI_TMP": str(tmp)}
        exe = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        r = subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-Command", script], stdin=subprocess.DEVNULL, env=env,
                           capture_output=True, text=True, encoding="oem", errors="replace", timeout=60, **QUIET)
        return r.stdout.split("\n")[:-1]

    def tests(self) -> str:
        """Все тесты на этом ПК: своя временная база в папке платформы, после проверки она удаляется."""
        tmp = self.root / "test_tmp"
        self.sweep(tmp)
        tmp.mkdir()
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTEST")}
        env |= {"FI_PG_BIN": str(self.pg / "bin"), "TEMP": str(tmp), "TMP": str(tmp)}
        try:
            text = self.call("-B", "-m", "pytest", "-c", self.new / "pytest.ini", "--rootdir", self.new,
                             f"--basetemp={tmp / 'pt'}", self.new / "tests", env=env)
        finally:
            self.sweep(tmp, strict=False)          # если тест не прошёл, на экране должна остаться его причина
        last = text.splitlines()[-1]
        if not re.match(r"\d+ passed", last) or "failed" in last or "error" in last:
            raise Stop(f"Неожиданный итог тестов: {last}")
        return last

    def make_base(self) -> str:
        if (self.home / "pg" / "PG_VERSION").is_file() and (self.home / "secrets" / "admin.env").is_file():
            if not self.kept:
                return "база уже создана"
            for cmd in ("dbstart", "backup", "migrate", "dbstop"):
                self.call(self.app / "run.py", cmd, timeout=3600)
            return "копия снята, таблицы обновлены, данные на месте"
        self.call(self.app / "run.py", "dbinit")
        self.call(self.app / "run.py", "dbstop")
        return f"база в {self.home / 'pg'}, пароли в {self.home / 'secrets'}"

    def start(self) -> None:
        """Запуск без окна. Сборщик, база и страница живут, пока включён ПК или пока не дана команда stop."""
        exe = self.py.with_name("pythonw.exe") if os.name == "nt" else self.py
        flags = {"creationflags": 0x00000008 | 0x00000200} if os.name == "nt" else {"start_new_session": True}
        subprocess.Popen([str(exe), "-I", str(self.app / "run.py"), "all"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=self.root, **flags)

    def launch(self) -> str:
        self.start()
        self.say("  запущено, смотрю две минуты на первые данные")
        time.sleep(120)
        text = self.call(self.app / "run.py", "report")
        v = re.search(r'__version__ = "([^"]+)"', (self.app / "src" / "fi" / "__init__.py").read_text(encoding="utf-8"))[1]
        if f"Сборщик {v}:" not in text:
            raise Stop("сборщик не отметился в базе за две минуты")
        print(text)
        return "страница http://127.0.0.1:8770, токен в run\\secrets\\.env (строка FI_API_TOKEN)"

    def all(self, start: bool) -> None:
        steps = [("Место и Python", self.check_place), ("Код платформы", self.put_code), ("PostgreSQL 18.7", self.put_base),
                 ("Тесты на этом ПК", self.tests), ("Замена кода", self.swap), ("База", self.make_base)]
        if start:
            steps.append(("Запуск", self.launch))
        for n, (name, work) in enumerate(steps, 1):
            self.say(f"Шаг {n} из {len(steps)}: {name}")
            self.say(f"  ОК: {work()}")


def main() -> int:
    if not sys.stdout.isatty():
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--root", type=Path, default=Path(r"D:\crypto_platform"))
    p.add_argument("--python", type=Path)
    p.add_argument("--no-start", action="store_true", help="всё подготовить, но не запускать")
    a = p.parse_args()
    s = Setup(a.root, a.python or a.root / ".venv" / "Scripts" / "python.exe")
    if not a.root.is_dir():
        print(f"СТОП: нет папки {a.root}")
        return 1
    try:
        s.all(not a.no_start)
    except (Stop, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as e:
        s.say(f"СТОП: {e}")
        try:
            s.back_to_old()
        except (Stop, OSError, subprocess.SubprocessError) as e2:
            s.say(f"  вернуть прошлую версию не удалось: {e2}")
        s.say(f"Пришли журнал {s.log}")
        return 1
    s.say(f"ГОТОВО. Журнал: {s.log}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
