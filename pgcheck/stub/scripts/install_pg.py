"""Своя копия PostgreSQL 18.7 в папке платформы. Только скачать, сверить и распаковать.

Не запускает установщик, не создаёт службу, не меняет реестр, PATH и другие программы. Удалить = удалить папку.

  python -I install_pg.py --dest D:\\crypto_platform\\postgresql-18.7 [--zip уже_скачанный.zip]
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

VERSION = "18.7"
URL = "https://get.enterprisedb.com/postgresql/postgresql-18.7-2-windows-x64-binaries.zip"
SIZE = 389_514_869
SHA256 = "74f3740a2e7844118857f297c2067d226f8f2b0652de96022ce54bb27cd60a79"
KEEP = ("pgsql/bin/", "pgsql/lib/", "pgsql/share/", "pgsql/server_license.txt", "pgsql/commandlinetools_3rd_party_licenses.txt")
FILES, SIGNED = 1594, 161                 # сколько файлов нужной части архива; сколько из них программ и библиотек
NEED_FREE = 3_000_000_000
SIGNER = "EnterpriseDB Corporation"


class Stop(Exception):
    pass


def say(text: str) -> None:
    print(time.strftime("%H:%M:%S"), text, flush=True)


def sha256(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def download(to: Path) -> None:
    for attempt in range(1, 4):
        try:
            say(f"Скачиваю {URL} ({SIZE / 1e6:.0f} МБ), попытка {attempt}")
            with urllib.request.urlopen(URL, timeout=60) as r, open(to, "wb") as f:
                if r.url != URL:
                    raise Stop(f"Адрес перенаправил на {r.url}")
                shutil.copyfileobj(r, f, 1 << 20)
            if to.stat().st_size == SIZE:
                return
            say(f"Пришло {to.stat().st_size} байт вместо {SIZE}")
        except OSError as e:
            say(f"Не скачалось: {type(e).__name__}: {e}")
        time.sleep(5)
    raise Stop("Архив не скачался за три попытки. Ничего не установлено.")


def check_archive(path: Path) -> None:
    if path.stat().st_size != SIZE or (got := sha256(path)) != SHA256:
        raise Stop(f"Архив не тот: размер {path.stat().st_size}, SHA-256 {got if path.stat().st_size == SIZE else 'не считался'}")
    say("Архив: размер и SHA-256 совпали")


def wanted(z: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    out, seen = [], set()
    for i in z.infolist():
        if i.is_dir() or not i.filename.startswith(KEEP):
            continue
        parts = PurePosixPath(i.filename).parts
        if ".." in parts or "\\" in i.filename or ":" in i.filename or i.filename.lower() in seen:
            raise Stop(f"Подозрительное имя в архиве: {i.filename!r}")
        seen.add(i.filename.lower())
        out.append(i)
    if len(out) != FILES:
        raise Stop(f"В архиве {len(out)} нужных файлов вместо {FILES}")
    return out


def unpack(path: Path, part: Path) -> None:
    with zipfile.ZipFile(path) as z:
        items = wanted(z)
        for i in items:
            to = part.joinpath(*PurePosixPath(i.filename).parts[1:])
            to.parent.mkdir(parents=True, exist_ok=True)
            with z.open(i) as src, open(to, "xb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
        for i in items:                                        # что легло на диск, сверяем с архивом
            to = part.joinpath(*PurePosixPath(i.filename).parts[1:])
            with z.open(i) as src, open(to, "rb") as got:
                if hashlib.file_digest(src, "sha256").digest() != hashlib.file_digest(got, "sha256").digest():
                    raise Stop(f"Файл на диске не совпал с архивом: {to}")
    n = sum(1 for f in part.rglob("*") if f.is_file())
    if n != FILES:
        raise Stop(f"На диске {n} файлов вместо {FILES}")
    say(f"Распаковано и сверено с архивом: {n} файлов")


def check_signatures(part: Path) -> None:
    """Подпись каждой программы и библиотеки проверяет сама Windows."""
    ps = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    cmd = ("$ErrorActionPreference='Stop'; $f=@(Get-ChildItem -LiteralPath $env:FI_PG_PART -Recurse -File | "
           "Where-Object { $_.Extension -in '.exe','.dll' }); $bad=@($f | ForEach-Object { $s=Get-AuthenticodeSignature "
           "-LiteralPath $_.FullName; if ($s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo('SimpleName',$false) "
           f"-ne '{SIGNER}') {{ $_.Name + ' ' + $s.Status }} }}); \"$($f.Count) $($bad.Count)\"; $bad | Select-Object -First 5")
    # Из окна PowerShell 7 пришёл бы его PSModulePath, и Windows PowerShell 5.1 не нашёл бы свой модуль проверки подписей
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"} | {"FI_PG_PART": str(part)}
    r = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", cmd], capture_output=True, text=True, timeout=600,
                       env=env, stdin=subprocess.DEVNULL, encoding="oem", errors="replace")
    first = (r.stdout.strip().splitlines() or [""])[0]
    if r.returncode or first != f"{SIGNED} 0":
        raise Stop(f"Проверка подписей не прошла: {r.stdout.strip()[:400]} {r.stderr.strip()[:400]}")
    say(f"Подпись {SIGNER} действительна у всех {SIGNED} программ и библиотек")


def check_start(part: Path) -> None:
    """Программы запускаются: значит, на ПК есть нужные им библиотеки Microsoft."""
    for name in ("postgres", "initdb", "pg_ctl", "pg_dump", "pg_restore"):
        r = subprocess.run([str(part / "bin" / f"{name}.exe"), "--version"], capture_output=True, text=True, timeout=60,
                           stdin=subprocess.DEVNULL, creationflags=0x08000000)
        if r.returncode or not r.stdout.strip().endswith(VERSION):
            raise Stop(f"{name}.exe не запустился: код {r.returncode:#x} {r.stdout.strip()[:200]} {r.stderr.strip()[:200]}")
    say(f"Программы запускаются, версия {VERSION}")


def install(dest: Path, zip_path: Path | None) -> None:
    if dest.exists():
        raise Stop(f"{dest} уже есть. Скрипт ничего не перезаписывает.")
    if not dest.parent.is_dir():
        raise Stop(f"Нет папки {dest.parent}")
    if (free := shutil.disk_usage(dest.parent).free) < NEED_FREE:
        raise Stop(f"Мало места: свободно {free / 1e9:.1f} ГБ, нужно {NEED_FREE / 1e9:.0f}")
    part, loaded = dest.with_name(dest.name + ".part"), dest.with_name(dest.name + ".zip")
    for old in (part, loaded):
        if old.exists():
            raise Stop(f"Осталось от прошлой попытки: {old}. Удали и запусти снова.")
    try:
        if zip_path is None:
            download(loaded)
        check_archive(zip_path or loaded)
        part.mkdir()
        unpack(zip_path or loaded, part)
        if os.name == "nt":
            check_signatures(part)
            check_start(part)
        os.replace(part, dest)
    except BaseException:
        shutil.rmtree(part, ignore_errors=True)
        raise
    finally:
        loaded.unlink(missing_ok=True)
    say(f"ГОТОВО: {dest}")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dest", type=Path, required=True)
    p.add_argument("--zip", type=Path)
    a = p.parse_args()
    if not sys.stdout.isatty():             # вывод в файл или трубу: кодовая страница Windows не знает кириллицы
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        install(a.dest.absolute(), a.zip)
    except Stop as e:
        say(f"СТОП: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
