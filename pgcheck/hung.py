"""Зависшая программа PostgreSQL на одноразовой Windows: предел времени её снимает, повтор поднимает базу, после обрыва база
восстанавливается. Вместо зависших pg_isready и pg_ctl собрана заглушка, остальное настоящее."""
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import check as k
import orphans
import psycopg

STUB = r"""
using System; using System.Diagnostics; using System.Linq; using System.Threading;
class S { static void Main(string[] a) {
  string real = Environment.GetEnvironmentVariable("REAL_EXE");
  if (real != null) {
    var p = new ProcessStartInfo(real, string.Join(" ", a.Select(x => "\"" + x + "\""))) { UseShellExecute = false };
    Process.Start(p).WaitForExit();
  }
  Thread.Sleep(Timeout.Infinite);
} }
"""
NUL = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def alive(name):
    r = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {name}", "/NH"], capture_output=True, text=True, encoding="oem", errors="replace")
    return r.stdout.lower().count(name.lower())


def ask(folder, limit=10.0):
    cmd = [str(folder / "pg_isready.exe"), "-q", "-h", "127.0.0.1", "-p", str(k.PORT), "-U", "back", "-d", "postgres"]
    try:
        return subprocess.run(cmd, **NUL, timeout=limit, **k.QUIET).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def running():
    return subprocess.run([str(k.PG / "bin" / "pg_ctl.exe"), "-D", str(k.DATA), "status"], **NUL, timeout=30, **k.QUIET).returncode == 0


def start(ctl, isready, limit=150.0):
    """Запуск с пределом времени и повтором. ctl и isready: папка программы на каждую попытку. Возвращает журнал попыток."""
    note = []
    for i, (c, q) in enumerate(zip(ctl, isready, strict=True)):
        t = time.monotonic()
        try:
            if not running():
                orphans.clear(k.PG / "bin")
                with open(k.SEC / "pg_ctl.out", "wb") as f:
                    code = subprocess.run([str(c / "pg_ctl.exe"), "-D", str(k.DATA), "-l", str(k.DATA.with_name("pg_start.log")), "-w", "-t", "120",
                                           "start"], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, timeout=limit, **k.QUIET).returncode
                if code:
                    note.append(f"код {code}")
                    time.sleep(1)
                    continue
            began = time.monotonic()
            while not ask(q, 3.0 if q != k.PG / "bin" else 10.0):
                if time.monotonic() - began > 9:
                    raise TimeoutError("не отвечает")
                time.sleep(0.2)
            return [*note, f"попытка {i + 1}: поднялась за {time.monotonic() - t:.1f} с"], True
        except (subprocess.TimeoutExpired, TimeoutError) as e:
            note.append(f"попытка {i + 1}: {type(e).__name__} через {time.monotonic() - t:.1f} с")
            time.sleep(1)
    return note, False


def rows(p):
    with psycopg.connect(**p) as c:
        return c.execute("SELECT count(*), coalesce(sum(id), 0) FROM t").fetchone()


def main():
    real, hung = k.PG / "bin", k.ROOT / "hung"
    k.ROOT.mkdir(parents=True)
    r = subprocess.run([sys.executable, "-I", str(k.HERE / "install_pg.py"), "--dest", str(k.PG)], capture_output=True)
    if r.returncode:
        print(r.stdout.decode("utf-8", "replace"))
        return 1
    for d in (k.SEC, k.DATA, hung):
        d.mkdir(parents=True)
    who = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
    subprocess.run([r"C:\Windows\System32\icacls.exe", str(k.DATA), "/grant", f"{who}:(OI)(CI)F"], capture_output=True)
    (hung / "s.cs").write_text(STUB, encoding="utf-8")
    csc = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
    r = subprocess.run([str(csc), "/nologo", f"/out:{hung / 'pg_ctl.exe'}", str(hung / "s.cs")], capture_output=True, text=True, encoding="oem", errors="replace")
    if r.returncode:
        print(r.stdout)
        return 1
    shutil.copy(hung / "pg_ctl.exe", hung / "pg_isready.exe")
    pw = k.secrets.token_urlsafe(32)
    k.private(k.SEC / "init.pw", pw)
    code, text = k.tool("initdb", "-D", k.DATA, "-U", "back", "--auth=scram-sha-256", f"--pwfile={k.SEC / 'init.pw'}",
                        "--encoding=UTF8", "--locale-provider=builtin", "--builtin-locale=C.UTF-8", "--locale=C", "--data-checksums")
    if code:
        print(text)
        return 1
    with open(k.DATA / "postgresql.conf", "a", encoding="utf-8") as f:
        f.write(f"\nlisten_addresses = '127.0.0.1'\nport = {k.PORT}\nunix_socket_directories = ''\ntimezone = 'UTC'\nlogging_collector = on\n")
    p = dict(host="127.0.0.1", port=k.PORT, user="back", password=pw, dbname="postgres", connect_timeout=10)

    def stop():
        k.tool("pg_ctl", "-D", k.DATA, "-m", "fast", "-w", "-t", "60", "stop")

    note, ok = start([real], [real])
    k.check("обычный запуск", ok, note)
    with psycopg.connect(**p) as c:
        c.execute("CREATE TABLE t (id bigint)")
        c.execute("INSERT INTO t SELECT generate_series(1, 1000)")

    t = time.monotonic()
    got = ask(hung, 10.0)
    took = time.monotonic() - t
    k.check("зависший pg_isready снят по времени", not got and 9.5 < took < 13, f"{took:.1f} с")
    k.check("и процесс исчез", alive("pg_isready.exe") == 0, alive("pg_isready.exe"))
    stop()

    note, ok = start([real, real], [hung, real])
    k.check("pg_isready завис, вторая попытка нашла базу", ok and len(note) == 2, note)
    k.check("данные на месте", rows(p) == (1000, 500500), rows(p))
    stop()

    note, ok = start([hung, real], [real, real], 15.0)
    k.check("pg_ctl завис до запуска базы, вторая попытка подняла", ok and len(note) == 2 and "TimeoutExpired" in note[0], note)
    k.check("зависший pg_ctl исчез", alive("pg_ctl.exe") == 0, alive("pg_ctl.exe"))
    stop()

    os.environ["REAL_EXE"] = str(real / "pg_ctl.exe")
    note, ok = start([hung, real], [real, real], 15.0)
    del os.environ["REAL_EXE"]
    k.check("pg_ctl завис уже после запуска базы, вторая попытка приняла работающую", ok and "TimeoutExpired" in note[0], note)
    k.check("данные на месте", rows(p) == (1000, 500500), rows(p))

    pid = (k.DATA / "postmaster.pid").read_text().split()[0]
    with psycopg.connect(**p) as c:
        c.execute("INSERT INTO t SELECT generate_series(1001, 2000)")
    subprocess.run(["taskkill", "/F", "/T", "/PID", pid], capture_output=True)
    note, ok = start([real, real, real], [real, real, real])
    k.check("обрыв и восстановление", ok and rows(p) == (2000, 2001000), (note, ok and rows(p)))
    stop()
    note, ok = start([hung, hung, hung], [real, real, real], 5.0)
    k.check("висит всегда: три попытки и честный отказ", not ok and len(note) == 3, note)
    return sum(not ok for _, ok, _ in k.OUT)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
