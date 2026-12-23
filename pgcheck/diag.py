"""Разбор: что остаётся на Windows после taskkill /T по главному процессу PostgreSQL."""
import secrets
import subprocess
import sys
import time

import check as k
import psycopg


def out(*a):
    r = subprocess.run(a, capture_output=True, text=True, encoding="oem", errors="replace")
    return f"код {r.returncode}: " + " / ".join((r.stdout + r.stderr).split("\n"))[:500]


def lst(ids=()):
    return subprocess.run(["powershell.exe", "-NoProfile", "-Command",
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-CimInstance Win32_Process | ? { $_.Name -in 'postgres.exe','pg_ctl.exe' -or "
        f"$_.ParentProcessId -in {','.join(map(str, ids or [-1]))} }} | % {{ $g = Get-Process -Id $_.ProcessId -EA SilentlyContinue; "
        "\"      $($_.ProcessId) <- $($_.ParentProcessId) $($_.Name) handles=$($g.HandleCount) threads=$($g.Threads.Count) "
        "exited=$($g.HasExited) $($_.CommandLine)\" }"], capture_output=True, text=True, encoding="utf-8", errors="replace",
        env={a: b for a, b in k.os.environ.items() if a.upper() != "PSMODULEPATH"}).stdout.rstrip() or "      нет"


def net(port):
    r = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, encoding="oem", errors="replace")
    return [" ".join(x.split()) for x in r.stdout.splitlines() if f":{port} " in x][:8]


def main():
    k.ROOT.mkdir(parents=True)
    r = subprocess.run([sys.executable, "-I", str(k.HERE / "install_pg.py"), "--dest", str(k.PG)], capture_output=True)
    if r.returncode:
        print(r.stdout.decode("utf-8", "replace"))
        return 1
    k.SEC.mkdir(parents=True)
    pw = secrets.token_urlsafe(32)
    k.private(k.SEC / "init.pw", pw)
    who = f"{k.os.environ['USERDOMAIN']}\\{k.os.environ['USERNAME']}"
    for i in range(5):
        port, data = k.PORT + 10 * i, k.ROOT / "run" / f"pg{i}"
        data.mkdir()
        subprocess.run([r"C:\Windows\System32\icacls.exe", str(data), "/grant", f"{who}:(OI)(CI)F"], capture_output=True)
        k.tool("initdb", "-D", data, "-U", "postgres", "--auth=scram-sha-256", f"--pwfile={k.SEC / 'init.pw'}", "--encoding=UTF8",
               "--locale-provider=builtin", "--builtin-locale=C.UTF-8", "--locale=C")
        with open(data / "postgresql.conf", "a", encoding="utf-8") as f:
            f.write(f"\nlisten_addresses = '127.0.0.1'\nport = {port}\nunix_socket_directories = ''\nlogging_collector = on\n")
        log = k.ROOT / "run" / f"start{i}.log"
        start = lambda: k.tool("pg_ctl", "-D", data, "-l", log, "-w", "-t", "60", "start")
        print(f"== {i}: старт", start()[0], flush=True)
        with psycopg.connect(host="127.0.0.1", port=port, user="postgres", password=pw, dbname="postgres", connect_timeout=10) as c:
            c.execute("SELECT 1")
        time.sleep(1 + i)
        pid = int((data / "postmaster.pid").read_text().split()[0])
        print("   taskkill:", out("taskkill", "/F", "/T", "/PID", str(pid)), flush=True)
        for wait in (0, 3):
            time.sleep(wait)
            print(f"   через {wait} с:\n{lst([pid])}\n      порт {net(port)}", flush=True)
        left = subprocess.run(["powershell.exe", "-NoProfile", "-Command", "(Get-Process postgres -EA SilentlyContinue).Id"],
                              capture_output=True, text=True).stdout.split()
        for x in left:
            print("   Stop-Process:", out("powershell.exe", "-NoProfile", "-Command", f"Stop-Process -Id {x} -Force"), flush=True)
            time.sleep(1)
            print(f"   после Stop-Process:\n{lst([pid])}\n      порт {net(port)}", flush=True)
            print("   taskkill остатка:", out("taskkill", "/F", "/PID", x), flush=True)
            time.sleep(1)
            print(f"   после taskkill:\n{lst([pid])}\n      порт {net(port)}", flush=True)
        t = time.monotonic()
        code, text = start()
        print(f"   новый старт: код {code}, {time.monotonic() - t:.1f} с, {text[-160:]!r}", flush=True)
        k.tool("pg_ctl", "-D", data, "-m", "fast", "-w", "-t", "30", "stop")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
