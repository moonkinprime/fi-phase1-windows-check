"""Этап 2 на ПК: код, своя копия PostgreSQL, проверка тестами, создание базы, запуск.

  D:\\crypto_platform\\.venv\\Scripts\\python.exe -I D:\\crypto_steps\\stage2\\pc_setup.py

Всё лежит внутри папки платформы. Служба, реестр, PATH и автозапуск не трогаются. Готовые шаги при повторе пропускаются,
при любой ошибке скрипт останавливается и пишет причину. Рядом должны лежать app.zip и app.zip.sha256.
"""
import argparse
import datetime as dt
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
NEED_FREE = 25_000_000_000                # база растёт примерно на 0,25–0,4 ГБ в сутки
QUIET = {"creationflags": 0x08000000} if os.name == "nt" else {}


class Stop(Exception):
    pass


class Setup:
    def __init__(self, root: Path, pyexe: Path):
        self.root, self.py = root, pyexe
        self.app, self.pg, self.home = root / "app", root / "postgresql-18.7", root / "run"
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
        text = (r.stdout + r.stderr).decode("utf-8", "replace").replace("\r\n", "\n").strip()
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
            raise Stop(f"{self.app} уже есть с другим содержимым. Скрипт ничего не перезаписывает.")
        part = self.root / "app.part"
        if part.exists():
            raise Stop(f"Осталась папка {part} от прошлой попытки. Удали её и запусти снова.")
        with zipfile.ZipFile(z) as f:
            names = [i.filename for i in f.infolist() if not i.is_dir()]
            for n in names:
                if PurePosixPath(n).is_absolute() or ".." in PurePosixPath(n).parts or "\\" in n or ":" in n:
                    raise Stop(f"Подозрительное имя в app.zip: {n!r}")
            f.extractall(part)
        (part / "VERSION.sha256").write_text(want)
        os.replace(part, self.app)
        return f"{len(names)} файлов, SHA-256 {want[:12]}…"

    def put_base(self) -> str:
        if self.pg.exists():
            spec = importlib.util.spec_from_file_location("install_pg", self.app / "scripts" / "install_pg.py")
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            n = sum(1 for f in self.pg.rglob("*") if f.is_file())
            if n != m.FILES:
                raise Stop(f"В {self.pg} {n} файлов вместо {m.FILES}")
            return "PostgreSQL 18.7 уже на месте"
        return self.call(self.app / "scripts" / "install_pg.py", "--dest", self.pg, timeout=3600).splitlines()[-1][9:]

    def tests(self) -> str:
        """Все тесты на этом ПК: своя временная база в папке платформы, после проверки она удаляется."""
        tmp = self.root / "test_tmp"
        if tmp.exists():
            raise Stop(f"Осталась папка {tmp} от прошлой проверки. Удали её и запусти снова.")
        tmp.mkdir()
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTEST")}
        env |= {"FI_PG_BIN": str(self.pg / "bin"), "TEMP": str(tmp), "TMP": str(tmp)}
        try:
            text = self.call("-B", "-m", "pytest", "-c", self.app / "pytest.ini", "--rootdir", self.app,
                             f"--basetemp={tmp / 'pt'}", self.app / "tests", env=env)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        last = text.splitlines()[-1]
        if not re.match(r"\d+ passed", last) or "failed" in last or "error" in last:
            raise Stop(f"Неожиданный итог тестов: {last}")
        return last

    def make_base(self) -> str:
        if (self.home / "pg" / "PG_VERSION").is_file() and (self.home / "secrets" / "admin.env").is_file():
            return "база уже создана"
        self.call(self.app / "run.py", "dbinit")
        self.call(self.app / "run.py", "dbstop")
        return f"база в {self.home / 'pg'}, пароли в {self.home / 'secrets'}"

    def launch(self) -> str:
        """Запуск без окна. Сборщик, база и страница живут, пока включён ПК или пока не дана команда stop."""
        exe = self.py.with_name("pythonw.exe") if os.name == "nt" else self.py
        flags = {"creationflags": 0x00000008 | 0x00000200} if os.name == "nt" else {"start_new_session": True}
        subprocess.Popen([str(exe), "-I", str(self.app / "run.py"), "all"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=self.root, **flags)
        self.say("  запущено, смотрю две минуты на первые данные")
        time.sleep(120)
        text = self.call(self.app / "run.py", "report")
        if "Сборщик 0" not in text:
            raise Stop("сборщик не отметился в базе за две минуты")
        print(text)
        return "страница http://127.0.0.1:8770, токен в run\\secrets\\.env (строка FI_API_TOKEN)"

    def all(self, start: bool) -> None:
        steps = [("Место и Python", self.check_place), ("Код платформы", self.put_code), ("PostgreSQL 18.7", self.put_base),
                 ("Тесты на этом ПК", self.tests), ("Создание базы", self.make_base)]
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
        s.say(f"Пришли журнал {s.log}")
        return 1
    s.say(f"ГОТОВО. Журнал: {s.log}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
