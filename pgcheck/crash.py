"""Обрывы PostgreSQL на одноразовой Windows: много раз снимаем процессы под нагрузкой и смотрим, поднимается ли база."""
import secrets
import subprocess
import sys
import threading
import time

import check as k
import orphans
import psycopg

ROUNDS = 24


def netstat():
    r = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, encoding="oem", errors="replace")
    return [x.strip() for x in r.stdout.splitlines() if str(k.PORT) in x][:15]


def procs():
    return k.ps("Get-CimInstance Win32_Process -Filter \"Name='postgres.exe'\" | % { \"$($_.ProcessId)<$($_.ParentProcessId) "
                "$(($_.CommandLine -replace '.*postgres.exe','') )\" }")


def main():
    k.ROOT.mkdir(parents=True)
    r = subprocess.run([sys.executable, "-I", str(k.HERE / "install_pg.py"), "--dest", str(k.PG)], capture_output=True)
    if r.returncode:
        print(r.stdout.decode("utf-8", "replace"))
        return 1
    k.SEC.mkdir(parents=True)
    k.DATA.mkdir(parents=True)
    pw = secrets.token_urlsafe(32)
    k.private(k.SEC / "init.pw", pw)
    who = f"{k.os.environ['USERDOMAIN']}\\{k.os.environ['USERNAME']}"
    subprocess.run([r"C:\Windows\System32\icacls.exe", str(k.DATA), "/grant", f"{who}:(OI)(CI)F"], capture_output=True)
    code, text = k.tool("initdb", "-D", k.DATA, "-U", "postgres", "--auth=scram-sha-256", f"--pwfile={k.SEC / 'init.pw'}",
                        "--encoding=UTF8", "--locale-provider=builtin", "--builtin-locale=C.UTF-8", "--locale=C", "--data-checksums")
    if code:
        print(text)
        return 1
    with open(k.DATA / "postgresql.conf", "a", encoding="utf-8") as f:
        f.write(f"\nlisten_addresses = '127.0.0.1'\nport = {k.PORT}\nunix_socket_directories = ''\nshared_buffers = '256MB'\n"
                "timezone = 'UTC'\nlog_line_prefix = '%m [%p] %b '\nlogging_collector = on\nlog_directory = 'log'\nlog_filename = 'postgresql-%a.log'\n")
    (k.DATA / "pg_hba.conf").write_text("host all all 127.0.0.1/32 scram-sha-256\n", encoding="utf-8")
    start = lambda: k.tool("pg_ctl", "-D", k.DATA, "-l", k.DATA.with_name("pg_start.log"), "-w", "-t", "60", "start")
    p = dict(host="127.0.0.1", port=k.PORT, user="postgres", password=pw, dbname="postgres", connect_timeout=10)
    start()
    with psycopg.connect(**p, autocommit=True) as c:
        c.execute("CREATE TABLE t (id bigint PRIMARY KEY, s text)")
    done, halt = [0], threading.Event()

    def writer():
        while not halt.is_set():
            try:
                with psycopg.connect(**p) as c:
                    while not halt.is_set():
                        n = done[0] + 1
                        c.execute("INSERT INTO t SELECT $1::bigint * 100 + g, repeat('x', 200) FROM generate_series(0, 99) g".replace("$1", "%s"), (n,))
                        c.commit()
                        done[0] = n
            except psycopg.Error:
                time.sleep(0.2)

    bad = slow = 0
    for i in range(ROUNDS):
        halt.clear()
        w = threading.Thread(target=writer)
        if i >= 3:                                   # первые три обрыва без нагрузки
            w.start()
        time.sleep(3)
        how = ("дерево", "дерево, старт сразу", "только главный", "главный, старт сразу")[i % 4]
        pid = (k.DATA / "postmaster.pid").read_text().split()[0]
        subprocess.run(["taskkill", "/F", *(["/T"] if i % 4 < 2 else []), "/PID", pid], capture_output=True)
        halt.set()
        if i >= 3:
            w.join()
        if i % 2 == 0:
            time.sleep(3)
        kept, t, tries = done[0], time.monotonic(), []
        print(f"-- обрыв {i} {how} {time.strftime('%H:%M:%S')}; остались процессы:", procs() or "нет", flush=True)
        for n in range(6):
            t0 = time.monotonic()
            print("   убраны:", orphans.clear(k.PG / "bin"), flush=True)
            code, text = start()
            t1 = time.monotonic()
            print(f"   старт {t1 - t0:.1f} с, код {code}", flush=True)
            try:
                with psycopg.connect(**p) as c:
                    rows, top = c.execute("SELECT count(*), max(id) / 100 FROM t").fetchone()
                tries.append(f"старт код {code}, вход {time.monotonic() - t1:.1f} с")
                break
            except psycopg.Error as e:
                tries.append(f"старт код {code}, вход нет: {type(e).__name__} {str(e).strip()[:120]}")
                print("   ", tries[-1], "|", " / ".join(text.split("\n"))[-200:], flush=True)
                print("    порт:", netstat(), "\n    процессы:", procs(), flush=True)
                logs = sorted((k.DATA / "log").glob("*.log"), key=lambda f: f.stat().st_mtime)
                print("    журнал:", " / ".join(logs[-1].read_text("utf-8", "replace").splitlines()[-12:])[-1500:], flush=True)
        else:
            bad += 1
            print("FAIL", i, how, "база не поднялась за 6 попыток", flush=True)
            return 1
        slow += t1 - t0 > 15
        logs = sorted((k.DATA / "log").glob("*.log"), key=lambda f: f.stat().st_mtime)
        new = [] if t1 - t0 <= 15 and len(tries) == 1 else logs[-1].read_text("utf-8", "replace").splitlines()
        cut = max((j for j, x in enumerate(new) if "starting PostgreSQL" in x), default=0)
        if new:
            print("\n".join("    L " + x[11:230] for x in new[cut:cut + 45]), flush=True)
        whole = rows == (top or 0) * 100 and (top or 0) >= kept
        bad += not whole
        slow += len(tries) > 1
        print("OK  " if whole else "FAIL", i, how, "|", "; ".join(tries), f"| всего {time.monotonic() - t:.1f} с, строк {rows}", flush=True)
    k.tool("pg_ctl", "-D", k.DATA, "-m", "fast", "-w", "-t", "60", "stop")
    print(f"ИТОГ: обрывов {ROUNDS}, данные потеряны или база не поднялась {bad}, медленно или не сразу {slow}")
    return bad + slow


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
