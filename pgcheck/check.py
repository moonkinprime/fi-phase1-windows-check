"""Проверка своей копии PostgreSQL на одноразовой Windows: ставит в папку, создаёт базу, запускает, останавливает,
роняет, копирует. Рабочих данных и кода платформы здесь нет."""
import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import winreg
from pathlib import Path

import orphans
import psycopg

HERE = Path(__file__).resolve().parent
ROOT = Path(r"D:\pg_check") if Path("D:\\").exists() else Path(r"C:\pg_check")
PG, DATA, SEC = ROOT / "postgresql-18.7", ROOT / "run" / "pg", ROOT / "run" / "secrets"
PORT, QUIET = 54329, {"creationflags": 0x08000000}
OUT = []


def check(name, ok, detail=""):
    OUT.append((name, bool(ok), str(detail)[:300]))
    print("OK  " if ok else "FAIL", name, "|", str(detail)[:300], flush=True)


def ps(cmd):
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True, text=True,
                       encoding="oem", errors="replace", env={k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"})
    return r.stdout.strip() or "ОШИБКА " * bool(r.stderr.strip()) + r.stderr.strip()[:200]


def state():
    """То, что установка в папку менять не должна."""
    env = {}
    for hive, key in ((winreg.HKEY_CURRENT_USER, "Environment"),
                      (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")):
        with winreg.OpenKey(hive, key) as k:
            env[key] = [winreg.EnumValue(k, i) for i in range(winreg.QueryInfoKey(k)[1])]
    return {"env": repr(env), "services": ps("(Get-Service | Sort-Object Name).Name -join ','"),
            "firewall": ps("(Get-NetFirewallRule | Sort-Object Name).Name -join ','"),
            "tasks": ps("(Get-ScheduledTask | Sort-Object TaskPath,TaskName | % { $_.TaskPath+$_.TaskName }) -join ','"),
            "programs": ps(r"(Get-ChildItem HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall,HKLM:\SOFTWARE\WOW6432Node"
                           r"\Microsoft\Windows\CurrentVersion\Uninstall,HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
                           r" -EA SilentlyContinue | Sort-Object Name).Name -join ','"),
            "pg_keys": ps(r"Test-Path HKLM:\SOFTWARE\PostgreSQL,HKCU:\SOFTWARE\PostgreSQL,HKLM:\SOFTWARE\'PostgreSQL Global "
                          r"Development Group'")}


def tool(name, *args, env=None, timeout=120):
    out = SEC / f"{name}.out"
    with open(out, "wb") as f:
        code = subprocess.run([str(PG / "bin" / f"{name}.exe"), *map(str, args)], stdin=subprocess.DEVNULL, stdout=f,
                              stderr=subprocess.STDOUT, env=env, timeout=timeout, **QUIET).returncode
    text = out.read_text(encoding="utf-8", errors="replace")
    return code, text


def private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        who = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
        code = subprocess.run([r"C:\Windows\System32\icacls.exe", str(path), "/inheritance:r", "/grant:r", f"{who}:F"],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **QUIET).returncode
        f.write(text)
    return code


def main():
    ROOT.mkdir(parents=True)
    before = state()
    t = time.time()
    r = subprocess.run([sys.executable, "-I", str(HERE / "install_pg.py"), "--dest", str(PG)], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    check("установка в папку", r.returncode == 0, (r.stdout + r.stderr).strip().replace("\n", " / ")[-900:])
    print(r.stdout, r.stderr, f"{time.time() - t:.0f} с")
    if r.returncode:
        return 1
    r = subprocess.run([sys.executable, "-I", str(HERE / "install_pg.py"), "--dest", str(PG)], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    check("повторная установка отказывается", r.returncode == 1 and "уже есть" in r.stdout, r.stdout.strip()[-200:])
    r = subprocess.run([sys.executable, "-I", str(HERE / "install_pg.py"), "--dest", str(ROOT / "other")], capture_output=True,
                       env={**{k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}, "HTTPS_PROXY": "http://127.0.0.1:9"})
    check("без сети: стоп и чистая папка", r.returncode == 1 and sorted(p.name for p in ROOT.iterdir()) == ["postgresql-18.7"],
          r.stdout[-200:])

    SEC.mkdir(parents=True)
    DATA.mkdir(parents=True)
    pw = secrets.token_urlsafe(32)
    check("icacls закрывает файл", private(SEC / "init.pw", pw) == 0)
    acl = ps(f"(Get-Acl '{SEC / 'init.pw'}').Access | % {{ $_.IdentityReference.Value + ' ' + $_.FileSystemRights }}")
    check("файл пароля виден одному пользователю", len(acl.splitlines()) == 1 and os.environ["USERNAME"].lower() in acl.lower(), acl)
    init = lambda d: ("-D", d, "-U", "postgres", "--auth=scram-sha-256", f"--pwfile={SEC / 'init.pw'}", "--encoding=UTF8",
                      "--locale-provider=builtin", "--builtin-locale=C.UTF-8", "--locale=C", "--data-checksums")
    who = f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}"
    admin = ps("([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole("
               "[Security.Principal.WindowsBuiltInRole]::Administrator)")
    # папка, созданная администратором на диске C: у обычного пользователя там только чтение
    tight = Path(r"C:\pg_tight")
    tight.mkdir()
    code, text = tool("initdb", *init(tight))
    print("СВЕДЕНИЕ администратор:", admin, "| папка администратора без прав пользователя: код", code, "|",
          " / ".join(text.splitlines())[-300:], flush=True)
    if code:
        subprocess.run([r"C:\Windows\System32\icacls.exe", str(tight), "/grant", f"{who}:(OI)(CI)F"], capture_output=True)
        code, text = tool("initdb", *init(tight))
        check("та же папка после icacls", code == 0, " / ".join(text.splitlines())[-300:])
    code, text = tool("initdb", *init(DATA))
    print("СВЕДЕНИЕ папка на диске D: без прав пользователя: код", code, "|", text.strip()[-150:], flush=True)
    subprocess.run([r"C:\Windows\System32\icacls.exe", str(DATA), "/grant", f"{who}:(OI)(CI)F"], capture_output=True)
    t = time.time()
    if code:
        code, text = tool("initdb", *init(DATA))
    check("initdb", code == 0, f"{time.time() - t:.0f} с " + " / ".join(text.splitlines())[-250:])
    if code:
        return 1
    with open(DATA / "postgresql.conf", "a", encoding="utf-8") as f:
        f.write(f"\nlisten_addresses = '127.0.0.1'\nport = {PORT}\nunix_socket_directories = ''\nshared_buffers = '256MB'\n"
                "timezone = 'UTC'\nlogging_collector = on\nlog_directory = 'log'\nlog_filename = 'postgresql-%a.log'\n")
    (DATA / "pg_hba.conf").write_text("host all all 127.0.0.1/32 scram-sha-256\n", encoding="utf-8")
    start = lambda: tool("pg_ctl", "-D", DATA, "-l", DATA.with_name("pg_start.log"), "-w", "-t", "60", "start")
    stop = lambda: tool("pg_ctl", "-D", DATA, "-m", "fast", "-w", "-t", "60", "stop")
    t = time.time()
    code, text = start()
    check("запуск, команда не зависает", code == 0 and time.time() - t < 60, f"{time.time() - t:.1f} с {text[-150:]}")
    p = dict(host="127.0.0.1", port=PORT, user="postgres", password=pw, dbname="postgres", connect_timeout=10)
    with psycopg.connect(**p, autocommit=True) as c:
        v = c.execute("SELECT version(), current_setting('data_checksums'), current_setting('listen_addresses')").fetchone()
        c1 = c.execute("SELECT datlocprovider::text, datlocale, datcollate, pg_encoding_to_char(encoding), lower('ПРИВЕТ') FROM "
                       "pg_database WHERE datname='postgres'").fetchone()
        check("кодировка и язык", c1 == ("b", "C.UTF-8", "C", "UTF8", "привет"), c1)
        check("подключение", "18.7" in v[0] and v[1:] == ("on", "127.0.0.1"), v)
        c.execute("CREATE TABLE t (ts timestamptz PRIMARY KEY, v float8, s text)")
        c.execute("INSERT INTO t SELECT '2026-01-01'::timestamptz + g * interval '1 minute', g / 3.0, 'Привет ' || g "
                  "FROM generate_series(1, 200000) g")
        s0 = c.execute("SELECT count(*), sum(v), max(s) FROM t").fetchone()
    try:
        psycopg.connect(**{**p, "password": "x"}).close()
        check("чужой пароль не подходит", False)
    except psycopg.OperationalError:
        check("чужой пароль не подходит", True)

    async def loop():
        async with await psycopg.AsyncConnection.connect(**p) as c:
            return await (await c.execute("SELECT count(*) FROM t")).fetchone()
    check("async через SelectorEventLoop", asyncio.run(loop(), loop_factory=asyncio.SelectorEventLoop) == (200000,))
    ls = ps(f"(Get-NetTCPConnection -LocalPort {PORT} -State Listen).LocalAddress -join ','")
    check("слушает только 127.0.0.1", ls == "127.0.0.1", ls)

    code, text = tool("pg_dump", "-h", "127.0.0.1", "-p", PORT, "-U", "postgres", "-Fc", "-f", ROOT / "t.dump", "postgres",
                      env={**os.environ, "PGPASSWORD": pw})
    check("копия pg_dump", code == 0, text[-200:])
    with psycopg.connect(**p, autocommit=True) as c:
        c.execute("CREATE DATABASE back")
    code, text = tool("pg_restore", "-h", "127.0.0.1", "-p", PORT, "-U", "postgres", "-d", "back", ROOT / "t.dump",
                      env={**os.environ, "PGPASSWORD": pw})
    with psycopg.connect(**{**p, "dbname": "back"}) as c:
        s1 = c.execute("SELECT count(*), sum(v), max(s) FROM t").fetchone()
    check("восстановление из копии", code == 0 and s1 == s0, (s0, s1, text[-150:]))

    with psycopg.connect(**p) as c:
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        snap = c.execute("SELECT pg_export_snapshot()").fetchone()[0]
        code, text = tool("pg_dump", "-h", "127.0.0.1", "-p", PORT, "-U", "postgres", "-d", "postgres", "-Fc", f"--snapshot={snap}",
                          "-f", ROOT / "s.dump", env={**os.environ, "PGPASSWORD": pw})
        check("копия по снимку открытой транзакции", code == 0, text[-200:])
    hba = DATA / "pg_hba.conf"
    old = hba.read_text(encoding="utf-8")
    hba.write_text("host back postgres 127.0.0.1/32 scram-sha-256\n", encoding="utf-8")
    code, text = tool("pg_ctl", "-D", DATA, "reload")
    time.sleep(1)
    try:
        psycopg.connect(**p).close()
        shut = "пустило"
    except psycopg.OperationalError as e:
        shut = str(e)
    check("новые правила входа действуют без перезапуска", code == 0 and "pg_hba" in shut, (text[-100:], shut[-150:]))
    hba.write_text(old, encoding="utf-8")
    tool("pg_ctl", "-D", DATA, "reload")
    time.sleep(1)

    def exclusive():
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        s.bind(("127.0.0.1", 54330))
        s.listen(16)
        return s
    for who_first in ("гость", "сервер"):
        got = []
        for _ in range(5):
            try:
                s = exclusive()
            except OSError as e:
                got.append(str(e)[:60])
                continue
            g = socket.create_connection(("127.0.0.1", 54330), 2)
            a = s.accept()[0]
            a.sendall(b"hi")
            g.recv(2)
            for x in ((g, a) if who_first == "гость" else (a, g)):
                x.close()
                time.sleep(0.05)
            s.close()
            got.append("ok")
        if who_first == "гость":
            check("служебный порт сразу свободен, если первым закрыл гость", got == ["ok"] * 5, got)
        else:
            print("СВЕДЕНИЕ если первым закрыл сервер:", got, flush=True)

    subprocess.run(["taskkill", "/F", "/T", "/PID", (DATA / "postmaster.pid").read_text().split()[0]], capture_output=True)
    time.sleep(3)
    look = lambda: ps("Get-CimInstance Win32_Process | ? { $_.Name -eq 'postgres.exe' -or $_.CommandLine -match 'pg_start' } | % { "
                      "$t = (Get-Process -Id $_.ProcessId -EA SilentlyContinue).Threads.Count; "
                      "\"[$($_.ProcessId) from $($_.ParentProcessId) threads=$t path='$($_.ExecutablePath)' $($_.CommandLine)]\" }")
    port = lambda: ps(f"(Get-NetTCPConnection -LocalPort {PORT} -EA SilentlyContinue | % {{ \"$($_.State)/$($_.OwningProcess)\" }}) -join ','")
    print("СВЕДЕНИЕ после снятия дерева:", look(), port(), flush=True)
    print("СВЕДЕНИЕ убраны:", orphans.clear(PG / "bin"), flush=True)
    print("СВЕДЕНИЕ после уборки:", look(), port(), flush=True)
    t = time.time()
    code, text = start()
    spent, s2, tries = time.time() - t, None, []
    for _ in range(6):
        t = time.time()
        try:
            with psycopg.connect(**p) as c:
                tries.append(f"вход {time.time() - t:.1f} с")
                s2 = c.execute("SELECT count(*), sum(v), max(s) FROM t").fetchone()
            break
        except psycopg.Error as e:
            tries.append(f"{type(e).__name__} {time.time() - t:.1f} с")
    check("после обрыва процесса данные на месте", code == 0 and s2 == s0, (f"старт {spent:.1f} с", tries, text[-100:]))
    check("после обрыва база поднимается быстро", spent < 15 and len(tries) == 1, f"{spent:.1f} с, {tries}")
    if spent > 15 or len(tries) > 1:
        log = max((DATA / "log").glob("*.log"), key=lambda f: f.stat().st_mtime).read_text("utf-8", "replace").splitlines()
        print("\n".join("    L " + x[:220] for x in log[-40:]), flush=True)

    pyw = Path(sys.executable).with_name("pythonw.exe")
    (ROOT / "w.py").write_text(
        "import sys, subprocess, socket, os, json, pathlib\n"
        "r = {'stderr': sys.stderr is None}\n"
        "k = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(3)'], stdin=subprocess.DEVNULL, "
        "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=0x08000000)\n"
        "r['child'] = k.poll() is None; k.terminate(); r['stopped'] = k.wait(10) is not None\n"
        "a = socket.socket(); a.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1); a.bind(('127.0.0.1', 54330)); a.listen()\n"
        "b = socket.socket(); b.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)\n"
        "try:\n    b.bind(('127.0.0.1', 54330)); r['second'] = True\n"
        "except OSError:\n    r['second'] = False\n"
        "pathlib.Path(sys.argv[1]).write_text(json.dumps(r))\n", encoding="utf-8")
    subprocess.run([str(pyw), "-I", str(ROOT / "w.py"), str(ROOT / "w.json")], timeout=60)
    w = json.loads((ROOT / "w.json").read_text())
    check("pythonw: без окна, дочерний процесс, один экземпляр", w == {"stderr": True, "child": True, "stopped": True, "second": False}, w)

    code, text = stop()
    left = ps("(Get-Process postgres -EA SilentlyContinue | Measure-Object).Count")
    check("остановка", code == 0 and left == "0", (text[-100:], left))
    after = state()
    for k in before:
        same = before[k] == after[k]
        diff = "" if same else sorted(set(before[k].split(",")) ^ set(after[k].split(",")))[:10]
        check(f"не изменилось: {k}", same, diff)
    bad = [x for x in OUT if not x[1]]
    print(f"\nИТОГ: {len(OUT)} проверок, не прошло {len(bad)}")
    return len(bad)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
