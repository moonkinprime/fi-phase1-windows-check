"""Обрыв базы в первые секунды работы на одноразовой Windows: pg_ctl сообщает о готовности раньше времени, а ожидание через
pg_isready это исправляет. Заодно: отказ по правилам входа всегда доходит до клиента словами."""
import subprocess
import sys
import time

import check as k
import orphans
import psycopg


def ready():
    return subprocess.run([str(k.PG / "bin" / "pg_isready.exe"), "-q", "-h", "127.0.0.1", "-p", str(k.PORT), "-U", "back", "-d", "postgres"],
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **k.QUIET).returncode


def login(p):
    try:
        with psycopg.connect(**p) as c:
            return "" if c.execute("SELECT 1").fetchone() == (1,) else "не 1"
    except psycopg.Error as e:
        return str(e).strip()


def main():
    k.ROOT.mkdir(parents=True)
    r = subprocess.run([sys.executable, "-I", str(k.HERE / "install_pg.py"), "--dest", str(k.PG)], capture_output=True)
    if r.returncode:
        print(r.stdout.decode("utf-8", "replace"))
        return 1
    k.SEC.mkdir(parents=True)
    k.DATA.mkdir(parents=True)
    who = f"{k.os.environ['USERDOMAIN']}\\{k.os.environ['USERNAME']}"
    subprocess.run([r"C:\Windows\System32\icacls.exe", str(k.DATA), "/grant", f"{who}:(OI)(CI)F"], capture_output=True)
    pw = k.secrets.token_urlsafe(32)
    k.private(k.SEC / "init.pw", pw)
    code, text = k.tool("initdb", "-D", k.DATA, "-U", "back", "--auth=scram-sha-256", f"--pwfile={k.SEC / 'init.pw'}",
                        "--encoding=UTF8", "--locale-provider=builtin", "--builtin-locale=C.UTF-8", "--locale=C", "--data-checksums")
    if code:
        print(text)
        return 1
    with open(k.DATA / "postgresql.conf", "a", encoding="utf-8") as f:
        f.write(f"\nlisten_addresses = '127.0.0.1'\nport = {k.PORT}\nunix_socket_directories = ''\nshared_buffers = '256MB'\n"
                "timezone = 'UTC'\nlogging_collector = on\nlog_directory = 'log'\nlog_filename = 'postgresql-%a.log'\n")
    (k.DATA / "pg_hba.conf").write_text("host postgres back 127.0.0.1/32 scram-sha-256\n", encoding="utf-8")
    p = dict(host="127.0.0.1", port=k.PORT, user="back", password=pw, dbname="postgres", connect_timeout=10)
    early = bad = 0
    for i in range(16):
        orphans.clear(k.PG / "bin")
        t = time.monotonic()
        code, text = k.tool("pg_ctl", "-D", k.DATA, "-l", k.DATA.with_name("pg_start.log"), "-w", "-t", "120", "start")
        t1, first, n = time.monotonic(), login(p), 0
        early += bool(first)
        while ready() and n < 300:
            n += 1
            time.sleep(0.2)
        then = login(p)
        bad += bool(code or then)
        print("FAIL" if code or then else "OK  ", i, f"pg_ctl {t1 - t:.1f} с, код {code}; сразу: {first[-70:] or 'вход есть'}; "
              f"после pg_isready ({n} повторов): {then or 'вход есть'}", flush=True)
        time.sleep(i % 4 * 0.5)
        pid = (k.DATA / "postmaster.pid").read_text().split()[0]
        if i < 15:
            subprocess.run(["taskkill", "/F", "/T", "/PID", pid], capture_output=True)
    lost = sum("pg_hba" not in login({**p, "user": "stranger"}) for _ in range(60))
    k.tool("pg_ctl", "-D", k.DATA, "-m", "fast", "-w", "-t", "60", "stop")
    print(f"ИТОГ: сразу после pg_ctl входа не было {early} раз из 16, после pg_isready {bad}; отказов без слов {lost} из 60")
    return bad + lost


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
