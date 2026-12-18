"""verify_locks.py, редакция 7 (18.12.2026). Проверки для INSTALL_CHECK.md, только стандартная библиотека.

Запуск всегда так:   <python> -I -B verify_locks.py <команда> [аргументы]
Код выхода: 0 = всё совпало; 1 = найдена проблема (строки FAIL); 2 = неверный вызов.

ЧТО СКРИПТ ДЕЛАЕТ И ЧЕГО НЕ ДЕЛАЕТ
- Читает только файлы, явно названные в аргументах, и каталоги под ними.
- Создаёт ровно один вид файлов: снимок в команде snapshot, режим "x" (только новый файл,
  существующий не перезаписывается). Больше ничего не пишет, не удаляет, не переименовывает.
- Сеть: только команда registry, только HTTPS GET на pypi.org и registry.npmjs.org,
  без перенаправлений, без cookies, без каких-либо данных пользователя (в адресе только
  имя и версия пакета из lock-файла).
- Не запускает программы и команды оболочки, не ставит пакеты, не меняет настройки.

Флаги:
  --req=<файл>     Python lock-файл внутри <dir> (по умолчанию requirements.lock)
  --py=<X.Y.Z>     ожидаемая версия Python (pip-report, venv-match, registry: теги колёс)
  --base=<путь>    ожидаемая папка базового интерпретатора (venv-match)
  --os= --cpu=     платформа npm (npm-tree), например --os=win32 --cpu=x64
  --node=X.Y.Z     версия Node для проверки engines (npm-tree), как это делает npm 11
  --require=<pkg>  пакет npm, который обязан быть установлен (npm-tree, можно несколько)
  --exclude=<путь> исключить ровно этот каталог из снимка (snapshot, можно несколько)
  --optional=<путь> необязательный путь снимка: может не существовать (запишется MISSING,
                   его появление потом покажет diff); все позиционные пути обязательны
  --userconfig= --globalconfig= --project= --cache= --builtin=
                   ожидаемые файлы и папки настроек npm (npm-config)
  --expect=<sha256> ожидаемый отпечаток дерева файлов npm (npm-self)
  --list           напечатать список файлов с хешами (npm-self)

Команды:
  locks <dir>                      офлайн: структура requirements.lock, package.json, package-lock.json
  registry <dir> --py=             онлайн, только чтение: каждый хеш против PyPI и npm registry
  pip-report <dir> <report> --py=  отчёт pip --dry-run --report: ровно пакеты lock, те же хеши, только PyPI
  venv-match <dir> --py= --base=   (запускать python из .venv) venv = lock, файлы пакетов = RECORD
  npm-tree <dir> --os= --cpu= --node=   node_modules на диске = package-lock для этой платформы (правила npm 11)
  npm-scripts <dir>                у установленных пакетов нет install-скриптов и binding.gyp
  log-hosts <log> <host>...        все URL в логе только с разрешённых хостов
  npm-config <config.json> <config_ls.txt> --userconfig= --globalconfig= --project= --cache= [--builtin=]
                                   действующие настройки npm (вывод npm config ls -l --json и npm config ls)
                                   = ожидаемые; источники настроек только наши файлы и командная строка
  npm-self <папка npm>             отпечаток всех файлов самого npm (кроме встроенного npmrc) = --expect
  snapshot <out.json> <path>...    SHA-256 всех файлов под путями; отсутствие обязательного пути = FAIL
  diff <before.json> <after.json>  сравнение двух снимков
"""
import base64
import csv
import hashlib
import json
import os
import platform
import re
import stat
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TOOL = "verify_locks rev7"
FAILS = []
COMMENT_FILES = {}      # имя пакета -> имена колёс из комментариев lock-файла (справочно)
OPT = {"req": "requirements.lock", "py": None, "base": None, "os": None, "cpu": None, "node": None,
       "require": [], "exclude": [], "optional": [],
       "userconfig": None, "globalconfig": None, "project": None, "cache": None, "builtin": None,
       "expect": None, "list": False}
NPM_REG = "https://registry.npmjs.org/"
PY_FILE_HOST = "files.pythonhosted.org"
QUERY_HOSTS = {"pypi.org", "registry.npmjs.org"}
REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class NotRegular(Exception):
    """Объект не обычный файл (ссылка, каталог, FIFO, устройство, сокет...): не открывается."""


def file_kind(st):
    m = st.st_mode
    if is_link(st):
        return "ссылка/junction"
    for test, name in ((stat.S_ISDIR, "каталог"), (stat.S_ISREG, "файл"), (stat.S_ISFIFO, "FIFO"),
                       (stat.S_ISCHR, "символьное устройство"), (stat.S_ISBLK, "блочное устройство"),
                       (stat.S_ISSOCK, "сокет")):
        if test(m):
            return name
    return f"неизвестный тип {stat.S_IFMT(m):o}"


def open_regular(fp):
    """Открыть на чтение ТОЛЬКО обычный файл. Тип проверяется по lstat ДО открытия
    (FIFO, устройство, сокет, ссылка, junction не открываются), после открытия fstat
    обязан показать тот же обычный файл (защита от подмены между проверкой и открытием)."""
    st = os.lstat(fp)
    if is_link(st) or not stat.S_ISREG(st.st_mode):
        raise NotRegular(f"не обычный файл ({file_kind(st)})")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(fp, flags)
    try:
        fst = os.fstat(fd)
        same = (not st.st_ino or not fst.st_ino) or (st.st_ino, st.st_dev) == (fst.st_ino, fst.st_dev)
        if not stat.S_ISREG(fst.st_mode) or not same:
            raise NotRegular("файл подменён между проверкой и открытием")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def hash_regular(fp, algo="sha256"):
    h = hashlib.new(algo)
    with open_regular(fp) as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h


def inside(p, root, strict=True):
    """p лежит внутри root (по строкам пути, после нормализации; ссылки проверяются отдельно)."""
    p, root = key_of(p), key_of(root)
    try:
        common = os.path.commonpath([p, root])
    except ValueError:                     # разные диски в Windows
        return False
    return common == root and (p != root or not strict)


def link_in_chain(p):
    """Первый компонент пути p (от корня диска до самого p), который является ссылкой
    или junction; None, если таких нет. Ошибка lstat пробрасывается."""
    p = os.path.abspath(p)
    chain = []
    while True:
        chain.append(p)
        up = os.path.dirname(p)
        if up == p:
            break
        p = up
    for q in reversed(chain):
        if is_link(os.lstat(q)):
            return q
    return None


# ---------------------------------------------------------------- общее

def fail(msg):
    FAILS.append(msg)
    print("FAIL", msg)


def done(what):
    if FAILS:
        print(f"RESULT {what}: FAIL ({len(FAILS)})")
        sys.exit(1)
    print(f"RESULT {what}: OK")
    sys.exit(0)


def need_opt(name):
    if not OPT[name]:
        print(f"нужен флаг --{name}=")
        sys.exit(2)
    return OPT[name]


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def read_reqlock(path):
    r"""name -> (version, [sha256...]).

    Формат строгий, по правилам pip для продолжения строк (обратный слеш в конце строки):
      имя==версия \
          --hash=sha256:<64 hex> \      (сколько угодно, у последнего хеша слеша нет)
          --hash=sha256:<64 hex>
    Хеш принадлежит только той записи, которую продолжает: предыдущая физическая строка
    обязана кончаться на '\'. Комментарии и пустые строки разрешены только МЕЖДУ записями.
    FAIL: хеш без продолжения (потерян '\'), запись без хеша, новый пакет внутри
    продолжения (лишний '\'), комментарий или пустая строка внутри продолжения, файл
    оборвался на '\', любая другая строка (опция pip, URL, путь, имя без точной версии)."""
    with open(path, encoding="utf-8") as f:
        text = f.read().replace("\r\n", "\n")
    out, cur, cont, cont_from = {}, None, False, 0
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()                        # перевод строки в конце файла - не пустая строка
    for i, raw in enumerate(lines, 1):
        line = raw.strip()
        if cont:
            if not line:
                fail(f"{OPT['req']}:{i} пустая строка внутри продолжения записи со строки {cont_from}")
                cont = False
                continue
            if line.startswith("#"):
                fail(f"{OPT['req']}:{i} комментарий внутри продолжения записи со строки {cont_from}")
                cont = False
                continue
        if not line:
            continue
        if line.startswith("#"):
            c = re.match(r"#\s*([A-Za-z0-9_.+!-]+\.whl),", line)
            if c and cur:
                COMMENT_FILES.setdefault(cur, []).append(c.group(1))
            continue
        ends = line.endswith("\\")
        body = line[:-1].strip() if ends else line
        m = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9.+!-]+)", body)
        h = re.fullmatch(r"--hash=sha256:([0-9a-f]{64})", body)
        if m:
            if cont:
                fail(f"{OPT['req']}:{i} новая запись {body} внутри продолжения записи со строки {cont_from} "
                     f"(лишний '\\' в конце предыдущей строки)")
            cur = norm(m.group(1))
            if cur in out:
                fail(f"{OPT['req']}:{i} повтор {cur}")
                cur = None
            else:
                out[cur] = (m.group(2), [])
            if not ends:
                fail(f"{OPT['req']}:{i} у записи {body} нет '\\' в конце: хеши ниже к ней не относятся")
            cont, cont_from = ends, i
        elif h:
            if not cont or cur is None:
                fail(f"{OPT['req']}:{i} хеш не продолжает ни одну запись (у предыдущей строки нет '\\')")
            elif h.group(1) in out[cur][1]:
                fail(f"{OPT['req']}:{i} повтор хеша у {cur}")
            else:
                out[cur][1].append(h.group(1))
            cont = ends
        else:
            fail(f"{OPT['req']}:{i} неожиданная строка: {line[:80]}")
            cont = ends
    if cont:
        fail(f"{OPT['req']}: файл оборвался на '\\' (запись со строки {cont_from} не закончена)")
    for n, (v, hs) in out.items():
        if not hs:
            fail(f"{OPT['req']}: у {n}=={v} нет --hash")
    if not out:
        fail(f"{OPT['req']}: нет ни одного пакета")
    return out


def req_path(d):
    return os.path.join(d, OPT["req"])


def pkg_name_from_key(key):
    return key.rsplit("node_modules/", 1)[-1]


def lock_entries(lock):
    for key, e in lock.get("packages", {}).items():
        if key:
            yield key, pkg_name_from_key(key), e


def expected_tarball(name, version):
    return f"{NPM_REG}{name}/-/{name.split('/')[-1]}-{version}.tgz"


# ---------------------------------------------------------------- теги колёс

def supported_tags(pyver, freethreaded=False, plat="win_amd64"):
    """Набор тегов (python, abi, platform), которые CPython pyver принимает на plat.
    Повторяет packaging.tags.cpython_tags + compatible_tags (порядок не важен):
      cp3M-cp3M[t]-plat; cp3K-abi3-plat для K = M … 2 (для free-threaded вместо abi3
      только abi3t, как в packaging 26.3); cp3M-none-plat;
      py3M/py3/py3K-none-plat для K = M-1 … 0; cp3M-none-any; py3M/py3/py3K-none-any."""
    major, minor = (int(x) for x in pyver.split(".")[:2])
    cp = f"cp{major}{minor}"
    abi = cp + ("t" if freethreaded else "")
    tags = {(cp, abi, plat), (cp, "none", plat), (cp, "none", "any")}
    stable = "abi3t" if freethreaded else "abi3"     # abi3 не годится для free-threaded сборки
    for m in range(minor, 1, -1):
        tags.add((f"cp{major}{m}", stable, plat))
    pys = [f"py{major}{minor}", f"py{major}"] + [f"py{major}{m}" for m in range(minor - 1, -1, -1)]
    for py in pys:
        tags.add((py, "none", plat))
        tags.add((py, "none", "any"))
    return tags


def wheel_tags(filename):
    """Все теги из имени колеса (с раскрытием сжатых наборов вида py2.py3)."""
    if not filename.endswith(".whl"):
        return set()
    parts = filename[:-4].split("-")
    if len(parts) not in (5, 6):
        return set()
    return {(py, abi, pl) for py in parts[-3].split(".") for abi in parts[-2].split(".")
            for pl in parts[-1].split(".")}


def wheel_ok(filename, pyver, freethreaded=False):
    """Колесо ставится на CPython pyver под Windows x64 (обычный, не free-threaded по умолчанию)?"""
    return bool(wheel_tags(filename) & supported_tags(pyver, freethreaded))


# ---------------------------------------------------------------- locks

def cmd_locks(d):
    req = read_reqlock(req_path(d))
    per = {}
    for n, (v, hs) in req.items():
        per[len(hs)] = per.get(len(hs), 0) + 1
    plats = {}
    for n in req:
        for fn in COMMENT_FILES.get(n, ["(нет комментария)"]):
            k = fn.rsplit("-", 1)[-1] if fn.endswith(".whl") else fn
            plats[k] = plats.get(k, 0) + 1
    print(f"{OPT['req']}: {len(req)} пакетов, у всех ==версия и sha256; хешей на пакет: {per}")
    print(f"  по комментариям (справочно, не доказательство): {plats}")

    pj = load_json(os.path.join(d, "package.json"))
    lock = load_json(os.path.join(d, "package-lock.json"))
    if pj.get("scripts"):
        fail(f"package.json содержит scripts: {list(pj['scripts'])}")
    for sect in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for n, spec in (pj.get(sect) or {}).items():
            if not isinstance(spec, str) or not re.fullmatch(r"\d+\.\d+\.\d+", spec):
                fail(f"package.json {sect} {n}: не точная версия ({spec})")
    for n, spec in (pj.get("overrides") or {}).items():
        if not isinstance(spec, str) or not re.fullmatch(r"\d+\.\d+\.\d+", spec):
            fail(f"package.json overrides {n}: не точная версия ({spec})")
    if lock.get("lockfileVersion") != 3:
        fail(f"lockfileVersion {lock.get('lockfileVersion')} != 3")
    root = lock.get("packages", {}).get("")
    if root is None:
        fail("package-lock: нет корневой записи")
        root = {}
    for sect in ("dependencies", "devDependencies", "optionalDependencies"):
        if (root.get(sect) or {}) != (pj.get(sect) or {}):
            fail(f"package-lock: корневые {sect} не равны package.json")

    hosts, n_dl, n_bundle = {}, 0, 0
    for key, name, e in lock_entries(lock):
        if not key.startswith("node_modules/"):
            fail(f"{key}: запись вне node_modules (workspace/локальный путь)")
            continue
        if e.get("link"):
            fail(f"{key}: link (локальная ссылка)")
            continue
        if e.get("name") and e["name"] != name:
            fail(f"{key}: псевдоним {e['name']}")
        if e.get("hasInstallScript"):
            fail(f"{key}: hasInstallScript")
        if e.get("inBundle"):
            n_bundle += 1
            if "resolved" in e or "integrity" in e:
                fail(f"{key}: inBundle, но есть свой resolved/integrity")
            continue
        r, integ, ver = e.get("resolved"), e.get("integrity"), e.get("version")
        if not ver or not re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", ver):
            fail(f"{key}: версия {ver!r}")
        if not r:
            fail(f"{key}: нет resolved")
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*:)//([^/]*)/", r)
        hk = m.group(0) if m else r[:40]
        hosts[hk] = hosts.get(hk, 0) + 1
        if r != expected_tarball(name, ver or ""):
            fail(f"{key}: resolved {r} != {expected_tarball(name, ver or '')}")
        if not integ or not re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", integ):
            fail(f"{key}: integrity не sha512 ({integ})")
        n_dl += 1
    print(f"package-lock.json: {n_dl} скачиваемых записей, {n_bundle} inBundle (внутри архива родителя)")
    print("хосты resolved:", hosts)
    done("locks")


# ---------------------------------------------------------------- сеть (только registry)

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None          # любой 3xx превращается в HTTPError


# Прокси: urllib берёт их из переменных окружения и реестра Windows. Инструкция останавливается,
# если они заданы (Assert-NetEnv: HTTP(S)_PROXY и системный прокси Windows), поэтому на ПК соединение прямое.
_OPENER = urllib.request.build_opener(_NoRedirect)


def get_json(url):
    """HTTPS GET без перенаправлений. Временные ошибки сервера (HTTP 500/502/503/504) повторяются
    до 3 раз с паузой 3 с (на Windows VM npm registry один раз ответил 502). Исключение при:
    другом хосте/схеме, другом коде != 200, не-JSON типе, ответе > 20 МБ, ошибке разбора.
    Вызывающий превращает исключение в FAIL. Содержимое ответа никогда не «повторяется до успеха»."""
    for attempt in range(3):
        try:
            return _get_json_once(url)
        except urllib.error.HTTPError as ex:
            if ex.code not in (500, 502, 503, 504) or attempt == 2:
                raise
            print(f"  повтор {attempt + 1}/2 после HTTP {ex.code}: {url}")
            time.sleep(3)


def _get_json_once(url):
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or u.hostname not in QUERY_HOSTS:
        raise ValueError(f"запрещённый адрес {url}")
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": TOOL})
    with _OPENER.open(req, timeout=30) as r:
        if r.status != 200:
            raise ValueError(f"HTTP {r.status}")
        ctype = r.headers.get("Content-Type", "")
        if "json" not in ctype:
            raise ValueError(f"Content-Type {ctype}")
        body = r.read(20 * 1024 * 1024 + 1)
        if len(body) > 20 * 1024 * 1024:
            raise ValueError("ответ больше 20 МБ")
    return json.loads(body.decode("utf-8"))


def describe(ex):
    if isinstance(ex, urllib.error.HTTPError):
        return f"HTTP {ex.code} {ex.reason}"
    return f"{ex.__class__.__name__}: {ex}"


def cmd_registry(d):
    pyver = need_opt("py")
    req = read_reqlock(req_path(d))
    q = urllib.parse.quote
    for n, (v, hs) in sorted(req.items()):
        try:
            data = get_json(f"https://pypi.org/pypi/{q(n, safe='')}/{q(v, safe='')}/json")
            info = data["info"]
            if norm(info["name"]) != n or info["version"] != v:
                raise ValueError(f"PyPI вернул {info['name']} {info['version']}")
            files = {u["digests"]["sha256"]: u for u in data["urls"]}
            vulns = data.get("vulnerabilities") or []
        except Exception as ex:
            fail(f"PyPI {n}=={v}: {describe(ex)}")
            continue
        for vu in vulns:
            fail(f"PyPI {n}=={v}: известная уязвимость {vu.get('id')} {vu.get('aliases')}")
        names = []
        for h in hs:
            # (а) опубликован ли этот SHA-256 на PyPI для этого релиза
            u = files.get(h)
            if not u:
                fail(f"PyPI {n}=={v}: [опубликован] sha256 {h[:12]}… нет среди файлов релиза")
                continue
            print(f"ok  [опубликован] pypi {n}=={v} sha256 {h[:12]}… = {u['filename']}")
            names.append(u["filename"])
            if u.get("yanked"):
                fail(f"PyPI {n}=={v}: [опубликован] файл {u['filename']} отозван (yanked)")
            if urllib.parse.urlsplit(u["url"]).hostname != PY_FILE_HOST:
                fail(f"PyPI {n}=={v}: [опубликован] файл не на {PY_FILE_HOST}")
            # (б) совместим ли именно этот файл с CPython pyver win_amd64 (не free-threaded)
            if wheel_ok(u["filename"], pyver):
                print(f"ok  [совместим] {u['filename']} подходит для CPython {pyver} win_amd64")
            else:
                fail(f"PyPI {n}=={v}: [совместим] {u['filename']} НЕ подходит для CPython {pyver} win_amd64")
        if n in COMMENT_FILES and sorted(COMMENT_FILES[n]) != sorted(names):
            fail(f"{n}: комментарий в lock называет {COMMENT_FILES[n]}, а по хешу это {names}")

    lock = load_json(os.path.join(d, "package-lock.json"))
    for key, name, e in lock_entries(lock):
        if e.get("inBundle") or e.get("link"):
            continue
        v = e.get("version", "")
        try:
            meta = get_json(f"{NPM_REG}{q(name, safe='@')}/{q(v, safe='')}")
            dist = meta["dist"]
            if meta["name"] != name or meta["version"] != v:
                raise ValueError(f"registry вернул {meta['name']}@{meta['version']}")
        except Exception as ex:
            fail(f"npm {name}@{v}: {describe(ex)}")
            continue
        if dist.get("integrity") != e.get("integrity"):
            fail(f"npm {name}@{v}: integrity в registry != lock")
        if dist.get("tarball") != e.get("resolved"):
            fail(f"npm {name}@{v}: tarball в registry {dist.get('tarball')} != lock")
        for fld in ("os", "cpu"):
            if (meta.get(fld) or None) != (e.get(fld) or None):
                fail(f"npm {name}@{v}: {fld} в registry {meta.get(fld)} != lock {e.get(fld)}")
        sc = meta.get("scripts") or {}
        for k in ("preinstall", "install", "postinstall"):
            if k in sc:
                fail(f"npm {name}@{v}: в registry есть scripts.{k}")
        if meta.get("gypfile"):
            fail(f"npm {name}@{v}: gypfile (сборка нативного кода)")
        if meta.get("deprecated"):
            print(f"note npm {name}@{v}: помечен deprecated: {str(meta['deprecated'])[:80]}")
        print(f"ok  npm  {name}@{v}")
    done("registry")


# ---------------------------------------------------------------- pip

def cmd_pip_report(d, report):
    pyver = need_opt("py")
    req = read_reqlock(req_path(d))
    rep = load_json(report)
    env = rep.get("environment", {})
    want_env = {"python_full_version": pyver, "sys_platform": "win32",
                "platform_machine": "AMD64", "implementation_name": "cpython"}
    for k, v in want_env.items():
        if env.get(k) != v:
            fail(f"отчёт pip сделан не той средой: {k}={env.get(k)!r}, нужно {v!r}")
    got = {}
    for it in rep.get("install", []):
        try:
            n = norm(it["metadata"]["name"])
            v = it["metadata"]["version"]
            di = it["download_info"]
            url = di["url"]
            h = di["archive_info"]["hashes"]["sha256"]
        except (KeyError, TypeError) as ex:
            fail(f"запись отчёта без нужного поля: {describe(ex)}")
            continue
        if n in got:
            fail(f"{n}: дважды в отчёте")
        got[n] = (v, h)
        if urllib.parse.urlsplit(url).scheme != "https" or urllib.parse.urlsplit(url).hostname != PY_FILE_HOST:
            fail(f"{n}: источник {url}")
        if it.get("is_direct"):
            fail(f"{n}: прямой URL (is_direct)")
        if not wheel_ok(url.rsplit("/", 1)[-1], pyver):
            fail(f"{n}: {url.rsplit('/', 1)[-1]} не колесо для CPython {pyver} win_amd64")
    for n, (v, hs) in req.items():
        if n not in got:
            fail(f"{n}=={v} есть в lock, но pip не собирается его ставить")
        elif got[n][0] != v:
            fail(f"{n}: pip выбрал {got[n][0]}, в lock {v}")
        elif got[n][1] not in hs:
            fail(f"{n}: хеш выбранного файла {got[n][1]} не из lock")
    for n in got:
        if n not in req:
            fail(f"{n}: pip хочет поставить пакет, которого нет в lock")
    print(f"pip report: {len(got)} пакетов, lock: {len(req)}, среда {env.get('python_full_version')} {env.get('sys_platform')}")
    done("pip-report")


def same_path(a, b):
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def verify_pyc(pyc):
    """Сверка .pyc с исходником без запуска кода: заголовок (magic, метка времени/размер
    или хеш исходника) и сравнение объекта кода из .pyc с compile() исходника.
    compile() только строит объект кода и ничего не выполняет. Возвращает (ok, причина)."""
    import importlib.util
    import marshal
    d, fn = os.path.split(pyc)
    if os.path.basename(d).lower() != "__pycache__":
        return False, "pyc вне __pycache__"
    parts = fn.split(".")
    if parts[-1].lower() != "pyc" or len(parts) not in (3, 4) or parts[1].lower() != sys.implementation.cache_tag:
        return False, f"неожиданное имя/тег {fn}"
    opt = 0
    if len(parts) == 4:
        m = re.fullmatch(r"opt-([12])", parts[2].lower())
        if not m:
            return False, f"неожиданный уровень оптимизации {fn}"
        opt = int(m.group(1))
    src = os.path.join(os.path.dirname(d), parts[0] + ".py")
    try:
        sst = os.lstat(src)
    except FileNotFoundError:
        return False, "нет исходного .py"
    except OSError as ex:
        return False, f"исходник не проверен: {describe(ex)}"
    if is_link(sst) or not stat.S_ISREG(sst.st_mode):
        return False, f"исходник .py не обычный файл ({file_kind(sst)})"
    try:
        with open_regular(pyc) as f:
            data = f.read()
        with open_regular(src) as f:
            sb = f.read()
    except (OSError, NotRegular) as ex:
        return False, f"не прочитан: {describe(ex)}"
    if data[:4] != importlib.util.MAGIC_NUMBER:
        return False, "magic number не этой версии Python"
    flags = int.from_bytes(data[4:8], "little")
    if flags in (1, 3) and data[8:16] != importlib.util.source_hash(sb):
        return False, "хеш исходника в заголовке не совпал"
    if flags not in (0, 1, 3):
        return False, f"флаги заголовка {flags}"
    try:
        code = marshal.loads(data[16:])
        ref = compile(sb, src, "exec", dont_inherit=True, optimize=opt)
    except Exception as ex:
        return False, describe(ex)
    if code != ref:
        return False, "байткод отличается от компиляции исходника"
    return True, ""


WIN_RESERVED = {"con", "prn", "aux", "nul", "conin$", "conout$"} | {f"{p}{i}" for p in ("com", "lpt") for i in range(1, 10)}


def bad_segment(seg):
    """Причина, по которой компонент пути из RECORD недопустим, или None."""
    if seg in ("", "."):
        return "пустой компонент или '.'"
    if "\x00" in seg or ":" in seg:
        return "':' или NUL в имени (диск, поток NTFS)"
    if seg != seg.rstrip(". "):
        return "точка или пробел в конце имени (Windows их отбрасывает)"
    if seg.split(".")[0].lower().rstrip(" ") in WIN_RESERVED:
        return "зарезервированное имя устройства Windows"
    if any(ord(c) < 32 or c in '<>"|?*' for c in seg):
        return "недопустимый символ"
    return None


def resolve_in_prefix(prefix, start_rel, rel):
    """Путь rel из RECORD (относительно каталога start_rel внутри prefix) -> абсолютный путь
    строго внутри prefix. Разбор по компонентам без обращения к диску: абсолютные пути,
    диски, UNC, '..' за пределы prefix, странные имена -> ValueError. Возвращает
    (полный путь, список компонентов от prefix)."""
    if not rel or rel.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", rel) or os.path.isabs(rel):
        raise ValueError("абсолютный путь или путь с диском")
    parts = list(start_rel)
    for seg in re.split(r"[\\/]", rel):
        if seg == "..":
            if not parts:
                raise ValueError("выход за пределы venv через '..'")
            parts.pop()
            continue
        why = bad_segment(seg)
        if why:
            raise ValueError(why)
        parts.append(seg)
    if not parts:
        raise ValueError("путь указывает на сам venv")
    fp = os.path.join(prefix, *parts)
    if not inside(fp, prefix):
        raise ValueError("путь не внутри venv")
    return fp, parts


def check_chain(prefix, parts, want_dir=False):
    """lstat каждого компонента от prefix до файла: ни одной ссылки/junction/точки
    повторной обработки; промежуточные = каталоги; последний = обычный файл.
    Возвращает None (всё хорошо), 'missing' или текст причины."""
    cur = prefix
    for i, seg in enumerate(parts):
        cur = os.path.join(cur, seg)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return "missing"
        except OSError as ex:
            return f"lstat {cur}: {describe(ex)}"
        last = i == len(parts) - 1
        if is_link(st):
            return f"ссылка/junction на пути: {cur}"
        if not last and not stat.S_ISDIR(st.st_mode):
            return f"компонент пути не каталог ({file_kind(st)}): {cur}"
        if last and want_dir and not stat.S_ISDIR(st.st_mode):
            return f"не каталог ({file_kind(st)}): {cur}"
        if last and not want_dir and not stat.S_ISREG(st.st_mode):
            return f"не обычный файл ({file_kind(st)})"
    return None


def cmd_venv_match(d):
    import importlib.metadata as md
    import sysconfig
    pyver, base = need_opt("py"), need_opt("base")
    if platform.python_version() != pyver:
        fail(f"интерпретатор {platform.python_version()}, нужен {pyver}")
    if struct.calcsize("P") * 8 != 64:
        fail("интерпретатор не 64-битный")
    if sys.prefix == sys.base_prefix:
        fail("запущено не из venv")
    if not same_path(sys.prefix, os.path.join(d, ".venv")):
        fail(f"venv {sys.prefix}, ожидается {os.path.join(d, '.venv')}")
    if not same_path(sys.base_prefix, base):
        fail(f"базовый интерпретатор {sys.base_prefix}, ожидается {base}")
    prefix = key_of(sys.prefix)
    try:
        lk = link_in_chain(prefix)
        pst = os.lstat(prefix)
    except OSError as ex:
        fail(f"путь к venv не проверен: {describe(ex)}")
        done("venv-match")
        return
    if lk:
        fail(f"на пути к venv есть ссылка/junction: {lk} (файлы читались бы не из .venv)")
    if not stat.S_ISDIR(pst.st_mode):
        fail(f"venv не каталог: {prefix}")
    if FAILS:
        done("venv-match")
        return
    cfg = {}
    try:
        with open_regular(os.path.join(prefix, "pyvenv.cfg")) as f:
            for line in f.read().decode("utf-8").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip().lower()] = v.strip()
    except (OSError, NotRegular, UnicodeDecodeError) as ex:
        fail(f"pyvenv.cfg не прочитан: {describe(ex)}")
    # Windows: home = папка python.exe = base; Linux/macOS: base/bin
    if not (same_path(cfg.get("home", ""), base) or same_path(cfg.get("home", ""), os.path.join(base, "bin"))):
        fail(f"pyvenv.cfg home = {cfg.get('home')}")
    if cfg.get("include-system-site-packages", "").lower() != "false":
        fail("pyvenv.cfg: include-system-site-packages не false")
    if (cfg.get("version") or cfg.get("version_info")) != pyver:
        fail(f"pyvenv.cfg version = {cfg.get('version') or cfg.get('version_info')}")

    # Каталоги пакетов venv: строго внутри prefix, без ссылок на пути
    sites = set()
    for k in ("purelib", "platlib"):
        sp = key_of(sysconfig.get_path(k))
        if not inside(sp, prefix):
            fail(f"site-packages ({k}) вне venv: {sp}")
            continue
        why = check_chain(prefix, os.path.relpath(sp, prefix).split(os.sep), want_dir=True)
        if why:
            fail(f"site-packages ({k}): {'отсутствует' if why == 'missing' else why}")
            continue
        sites.add(sp)

    req = read_reqlock(req_path(d))
    inst, claimed, nohash = {}, set(), []
    n_hashed = 0
    for dist in md.distributions():
        dpath = getattr(dist, "_path", None)
        if dpath is None:
            fail(f"дистрибутив неизвестного типа {type(dist).__name__}: файлы проверить нельзя")
            continue
        dinfo = key_of(str(dpath))
        site = os.path.dirname(dinfo)
        if site not in sites or not inside(dinfo, prefix):
            fail(f"метаданные пакета вне site-packages venv: {dinfo}")
            continue
        start = os.path.relpath(site, prefix).split(os.sep)
        meta_ok = True
        for fn in ("METADATA", "RECORD"):
            why = check_chain(prefix, start + [os.path.basename(dinfo), fn])
            if why:
                fail(f"{os.path.basename(dinfo)}/{fn}: {'отсутствует' if why == 'missing' else why}")
                meta_ok = False
        if not meta_ok:
            continue
        try:
            with open_regular(os.path.join(dinfo, "RECORD")) as f:
                rec = f.read().decode("utf-8")
            n = norm(dist.metadata["Name"])
            ver = dist.version
        except (OSError, NotRegular, UnicodeDecodeError, KeyError, TypeError) as ex:
            fail(f"{os.path.basename(dinfo)}: метаданные не прочитаны: {describe(ex)}")
            continue
        if n in inst:
            fail(f"{n}: установлен дважды ({inst[n]} и {ver})")
        inst[n] = ver
        # RECORD читается напрямую: importlib.metadata.Distribution.files в Python 3.12+
        # молча пропускает отсутствующие на диске файлы (skip_missing_files), так что
        # по нему удалённый файл заметить нельзя. Путь каждой строки разбирается сам,
        # без locate_file(): только внутри venv, без ссылок, только обычные файлы.
        for row in csv.reader(rec.splitlines()):
            if not row or not row[0]:
                continue
            rel, hv = row[0], (row[1] if len(row) > 1 else "")
            try:
                fp, parts = resolve_in_prefix(prefix, start, rel)
            except ValueError as ex:
                fail(f"{n}: путь из RECORD отклонён ({ex}): {rel}")
                continue
            fp = key_of(fp)
            claimed.add(fp)
            why = check_chain(prefix, parts)
            if why == "missing":
                fail(f"{n}: файл из RECORD отсутствует: {rel}")
                continue
            if why:
                fail(f"{n}: файл из RECORD не проверен ({why}): {rel}")
                continue
            if not hv:
                nohash.append(fp)          # существует, но содержимое НЕ проверено
                continue
            mode, _, val = hv.partition("=")
            if mode not in ("sha256", "sha384", "sha512") or not val:
                fail(f"{n}: в RECORD неизвестный или слабый хеш для {rel}: {mode}")
                continue
            try:
                dg = hash_regular(fp, mode).digest()
            except (OSError, ValueError, NotRegular) as ex:
                fail(f"{n}: файл {rel} не проверен: {describe(ex)}")
                continue
            if base64.urlsafe_b64encode(dg).rstrip(b"=").decode() != val:
                fail(f"{n}: файл {rel} отличается от RECORD")
            n_hashed += 1
    for n, (v, _) in req.items():
        if inst.get(n) != v:
            fail(f"{n}: установлено {inst.get(n)}, в lock {v}")
    for n, v in inst.items():
        if n not in req and n != "pip":
            fail(f"лишний пакет в venv: {n}=={v}")

    # Каждый файл внутри venv должен принадлежать RECORD какого-то пакета или самому venv
    import venv as _venv
    tdir = os.path.join(os.path.dirname(_venv.__file__), "scripts")
    templates = set()
    for sub in ("common", "nt" if os.name == "nt" else "posix"):
        if os.path.isdir(os.path.join(tdir, sub)):
            templates |= {x.lower() if os.name == "nt" else x for x in os.listdir(os.path.join(tdir, sub))}
    scripts = key_of(os.path.join(prefix, "Scripts" if os.name == "nt" else "bin"))
    exe_re = r"^pythonw?\.exe$" if os.name == "nt" else r"^(python|python3|python3\.\d+|\U0001d70bthon)$"
    own, extra, pyc_rec, pyc_cache = [], [], 0, 0
    stack = [prefix]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                ents = sorted(it, key=lambda e: e.name)
        except OSError as ex:
            fail(f"каталог venv не прочитан: {cur}: {describe(ex)}")
            continue
        for ent in ents:
            p = key_of(ent.path)
            try:
                st = os.lstat(p)
            except OSError as ex:
                fail(f"lstat не удался: {p}: {describe(ex)}")
                continue
            name = os.path.basename(p)
            parent = os.path.dirname(p)
            if is_link(st):
                # ссылки допустимы только собственные ссылки venv на Linux/macOS
                if os.name != "nt" and ((parent == prefix and name == "lib64") or
                                        (parent == scripts and re.match(exe_re, name))):
                    own.append(p)
                else:
                    fail(f"ссылка/junction в venv (не пройдена): {p}")
                continue
            if stat.S_ISDIR(st.st_mode):
                stack.append(p)
                continue
            if not stat.S_ISREG(st.st_mode):
                fail(f"необычный объект в venv ({file_kind(st)}), не открыт: {p}")
                continue
            if p.lower().endswith(".pyc"):
                ok, why = verify_pyc(p)
                if not ok:
                    fail(f"pyc не соответствует исходнику ({why}): {p}")
                elif p in claimed:
                    pyc_rec += 1
                else:
                    pyc_cache += 1
                continue
            if p in claimed:
                continue
            if (parent == prefix and name in ("pyvenv.cfg", ".gitignore")) or \
               (parent == scripts and (name in templates or re.match(exe_re, name))):
                own.append(p)
            else:
                extra.append(p)
    for p in extra:
        fail(f"лишний файл в venv (нет ни в одном RECORD и не создан venv): {p}")
    kinds = {}
    for p in nohash:
        if p.lower().endswith(".pyc"):
            continue                       # проверены перекомпиляцией выше
        k = "RECORD" if p.lower().endswith("record") else os.path.splitext(p)[1] or "(без расширения)"
        kinds[k] = kinds.get(k, 0) + 1
    print(f"venv: {len(inst)} дистрибутивов; файлов в RECORD: {n_hashed + len(nohash)}")
    print(f"  содержимое сверено по SHA-256 из RECORD: {n_hashed}")
    print(f"  .pyc из RECORD (без хеша) сверены с исходником перекомпиляцией: {pyc_rec}")
    print(f"  .pyc-кеш, созданный Python после установки, сверен с исходником: {pyc_cache}")
    print(f"  только наличие (в RECORD без хеша, содержимое НЕ проверено): {sum(kinds.values())} {kinds}")
    print(f"  файлы самого venv (pyvenv.cfg, интерпретатор, activate-скрипты): {len(own)}")
    print(f"  лишних файлов: {len(extra)}")
    print(f"Python {platform.python_version()} {sys.executable}")
    done("venv-match")


# ---------------------------------------------------------------- npm

def platform_ok(e, os_, cpu):
    """Правило npm для полей os/cpu: пустой список = любая платформа; '!x' = кроме x."""
    for fld, val in (("os", os_), ("cpu", cpu)):
        lst = e.get(fld)
        if not lst:
            continue
        neg = [x[1:] for x in lst if x.startswith("!")]
        pos = [x for x in lst if not x.startswith("!")]
        if val in neg or (pos and val not in pos):
            return False
    return True


def is_link(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & REPARSE)


def disk_packages(nm_dir, prefix=""):
    """Все каталоги пакетов под node_modules: ключ вида node_modules/a/node_modules/@s/b.
    Ссылки (symlink/junction) не проходятся, а отмечаются как ошибка."""
    found, links = {}, []
    try:
        nst = os.lstat(nm_dir)
    except FileNotFoundError:
        return found, links
    except OSError as ex:
        fail(f"{nm_dir}: {describe(ex)}")
        return found, links
    if is_link(nst):
        links.append(nm_dir)
        return found, links
    if not stat.S_ISDIR(nst.st_mode):
        fail(f"{nm_dir}: не каталог ({file_kind(nst)})")
        return found, links
    try:
        ents = sorted(os.scandir(nm_dir), key=lambda x: x.name)
    except OSError as ex:
        fail(f"каталог не читается: {nm_dir}: {describe(ex)}")
        return found, links
    for ent in ents:
        if ent.name.startswith("."):
            continue
        try:
            st = os.lstat(ent.path)
        except OSError as ex:
            fail(f"свойства не читаются: {ent.path}: {describe(ex)}")
            continue
        if is_link(st):
            links.append(ent.path)
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        if ent.name.startswith("@"):
            try:
                subs = sorted(os.scandir(ent.path), key=lambda x: x.name)
            except OSError as ex:
                fail(f"каталог не читается: {ent.path}: {describe(ex)}")
                continue
            for s in subs:
                try:
                    sst = os.lstat(s.path)
                except OSError as ex:
                    fail(f"свойства не читаются: {s.path}: {describe(ex)}")
                    continue
                if is_link(sst):
                    links.append(s.path)
                elif stat.S_ISDIR(sst.st_mode):
                    key = f"{prefix}node_modules/{ent.name}/{s.name}"
                    found[key] = s.path
                    f2, l2 = disk_packages(os.path.join(s.path, "node_modules"), key + "/")
                    found.update(f2)
                    links += l2
        else:
            key = f"{prefix}node_modules/{ent.name}"
            found[key] = ent.path
            f2, l2 = disk_packages(os.path.join(ent.path, "node_modules"), key + "/")
            found.update(f2)
            links += l2
    return found, links


def owner_key(key):
    """Ближайший пакет-владелец для вложенного ключа node_modules/a/node_modules/b -> node_modules/a."""
    parts = key.split("/node_modules/")
    return "/node_modules/".join(parts[:-1]) if len(parts) > 1 else None


def resolve_dep(frm, name, pk):
    """Поиск зависимости как в Node: frm/node_modules/name, затем вверх до корня."""
    cur = frm
    while True:
        cand = (cur + "/node_modules/" + name) if cur else ("node_modules/" + name)
        if cand in pk:
            return cand
        if not cur:
            return None
        cur = owner_key(cur) or ""


def parse_ver(v):
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", v.strip())
    if not m:
        raise ValueError(f"версия {v!r} не в формате X.Y.Z")
    return tuple(int(x) for x in m.groups())


def _comparators(tok):
    """Один элемент диапазона semver -> список (оператор, версия). Только то, что встречается
    в lock; всё непонятное (pre-release, теги) -> ValueError, и проверка останавливается."""
    m = re.fullmatch(r"(\^|~|>=|<=|>|<|=)?v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?", tok)
    if not m:
        raise ValueError(f"не понимаю условие версии {tok!r}")
    op = m.group(1) or ""
    raw = [m.group(2), m.group(3), m.group(4)]
    parts = []
    for x in raw:
        if x is None or x in "xX*":
            break
        parts.append(int(x))
    n = len(parts)
    full = tuple(parts + [0] * (3 - n))
    if n == 0:
        return [] if op in ("", "=", ">=", "^", "~", "<=") else [("<", (0, 0, 0))]
    def bump(i):
        b = parts[:i + 1]
        b[i] += 1
        return tuple(b + [0] * (3 - len(b)))
    if op in ("", "="):
        return [("=", full)] if n == 3 else [(">=", full), ("<", bump(n - 1))]
    if op == ">=":
        return [(">=", full)]
    if op == ">":
        return [(">", full)] if n == 3 else [(">=", bump(n - 1))]
    if op == "<":
        return [("<", full)]
    if op == "<=":
        return [("<=", full)] if n == 3 else [("<", bump(n - 1))]
    if op == "~":
        return [(">=", full), ("<", bump(1 if n >= 2 else 0))]
    if op == "^":
        if parts[0] > 0 or n == 1:
            return [(">=", full), ("<", bump(0))]
        if n >= 2 and parts[1] > 0 or n == 2:
            return [(">=", full), ("<", bump(1))]
        return [(">=", full), ("<", bump(2))]
    raise ValueError(tok)


def range_ok(rng, v):
    for alt in rng.split("||"):
        alt = re.sub(r"(>=|<=|>|<|=|\^|~)\s+", r"\1", alt.strip())
        if " - " in alt:
            raise ValueError(f"диапазоны через дефис не поддержаны: {rng!r}")
        comps = []
        for tok in alt.split():
            comps += _comparators(tok)
        ok = True
        for op, w in comps:
            if not {"=": v == w, ">=": v >= w, ">": v > w, "<": v < w, "<=": v <= w}[op]:
                ok = False
                break
        if ok:
            return True
    return False


def engine_ok(e, node_v):
    eng = e.get("engines") or {}
    if isinstance(eng, list):
        return True                        # старый формат массива npm игнорирует
    for k, rng in eng.items():
        if k != "node":
            raise ValueError(f"engines.{k} не поддержан проверкой")
        if not range_ok(rng, node_v):
            return False
    return True


def cmd_npm_tree(d):
    os_, cpu = need_opt("os"), need_opt("cpu")
    lock = load_json(os.path.join(d, "package-lock.json"))
    pk = {k: e for k, e in lock["packages"].items() if k}

    # 1. Что ДОЛЖНО стоять на этой платформе: повторяет npm 11 (@npmcli/arborist,
    #    build-ideal-tree #checkEngineAndPlatform + optional-set + gather-dep-set).
    #    Необязательный пакет, не прошедший проверку ОС/CPU/engines, становится «inert»
    #    вместе со своим «необязательным множеством»: пакетами, которые нужны только ему.
    #    Проверено на настоящей Windows: npm 11.16.0 не ставит @img/sharp-wasm32 (у него
    #    нет os/cpu, но он нужен только пакетам для freebsd/webcontainers).
    node_v = parse_ver(need_opt("node"))
    order = list(pk)                       # порядок как в lock = порядок обхода в npm
    edges_out = {k: [] for k in [""] + order}
    edges_in = {k: [] for k in [""] + order}
    missing_opt = []                       # необязательные зависимости, которых нет в lock (норма npm)
    for frm in [""] + order:
        e = lock["packages"][frm]
        # Тип ребра по правилам npm 11 (@npmcli/arborist Node#loadDeps): peerDependencies
        # делятся по peerDependenciesMeta.optional на peer / peerOptional; dependencies =
        # обязательные; optionalDependencies ПЕРЕКРЫВАЮТ dependencies с тем же именем
        # (документация package.json); devDependencies учитываются только у корня.
        # Неоднозначный случай (имя и в dependencies/devDependencies, и в необязательных
        # peer) считается обязательным: строже, ложного OK не будет.
        meta = e.get("peerDependenciesMeta") or {}
        want = {}
        for name in (e.get("peerDependencies") or {}):
            want[name] = ("peerDependencies (optional)" if (meta.get(name) or {}).get("optional") is True
                          else "peerDependencies", (meta.get(name) or {}).get("optional") is True)
        req_flds = ["dependencies"] + (["devDependencies"] if frm == "" else [])
        for fld in req_flds:
            for name in (e.get(fld) or {}):
                want[name] = (fld, False)
        for name in (e.get("optionalDependencies") or {}):
            want[name] = ("optionalDependencies", True)
        for name, (fld, opt_) in want.items():
            to = resolve_dep(frm, name, pk)
            if to is None:
                if opt_:
                    missing_opt.append(f"{frm or 'корень'} -> {name} ({fld})")
                else:
                    fail(f"{frm or 'корень'}: обязательная зависимость {name} ({fld}) "
                         f"отсутствует в package-lock.json")
                continue
            ed = (frm, to, opt_)
            edges_out[frm].append(ed)
            edges_in[to].append(ed)

    inert = set()

    def gather_dep_set(start, keep_edge):
        deps = list(start)
        seen = set(start)
        i = 0
        while i < len(deps):
            for (_, to, _o) in edges_out[deps[i]]:
                if keep_edge(to, deps[i]) and to not in seen:
                    seen.add(to)
                    deps.append(to)
            i += 1
        changed = True
        while changed and seen:
            changed = False
            for dep in list(seen):
                for (frm, to, _o) in edges_in[dep]:
                    if frm not in seen and keep_edge(to, frm):
                        seen.discard(dep)
                        changed = True
                        break
        return seen

    def optional_set(node):
        st = [node]
        ss = {node}
        i = 0
        while i < len(st):
            for (frm, _to, opt) in edges_in[st[i]]:
                if not opt and frm not in ss:
                    ss.add(frm)
                    st.append(frm)
            i += 1
        return gather_dep_set(ss, lambda to, frm: to not in ss and frm not in inert)

    skipped = {}
    for key in order:
        e = pk[key]
        bad = None
        if not platform_ok(e, os_, cpu):
            bad = f"другая платформа {e.get('os')}/{e.get('cpu')}"
        elif e.get("libc"):
            bad = f"libc {e.get('libc')}"   # npm проверяет libc только на Linux; на Windows такой пакет не ставится
        else:
            try:
                if not engine_ok(e, node_v):
                    bad = f"engines {e.get('engines')} против Node {need_opt('node')}"
            except ValueError as ex:
                fail(f"{key}: {ex}")
                continue
        if bad is None:
            continue
        if not e.get("optional"):
            if e.get("devOptional"):
                fail(f"{key}: devOptional пакет не подходит ({bad}); такой случай не проверен на Windows")
            elif "другая платформа" in bad or "libc" in bad:
                fail(f"{key}: обязательный пакет не ставится на {os_}/{cpu}: {bad}")
            continue                       # engines у обязательного: npm только предупреждает и ставит
        if key in inert:
            continue
        for n in optional_set(key):
            if n not in inert and n != "":
                inert.add(n)
                skipped[n] = bad if n == key else f"нужен только для пропущенного {key}"

    expected = {}
    for key in sorted(pk, key=lambda k: k.count("/node_modules/")):
        if key in inert:
            continue
        par = owner_key(key)
        if par is not None and par not in expected:
            skipped[key] = f"родитель {par} не ставится"
            continue
        expected[key] = pk[key]

    # 2. Что реально лежит на диске
    disk, links = disk_packages(os.path.join(d, "node_modules"))
    for p in links:
        fail(f"ссылка/junction внутри node_modules: {p}")
    for key, e in expected.items():
        p = disk.get(key)
        if p is None:
            fail(f"не установлен {key}@{e.get('version')} ({'optional' if e.get('optional') else 'обязательный'})")
            continue
        try:
            m = load_json(os.path.join(p, "package.json"))
        except Exception as ex:
            fail(f"{key}: package.json не читается: {describe(ex)}")
            continue
        if m.get("name") != pkg_name_from_key(key) or m.get("version") != e.get("version"):
            fail(f"{key}: на диске {m.get('name')}@{m.get('version')}, в lock {e.get('version')}")
    for key in disk:
        if key not in expected:
            why = skipped.get(key, "нет в package-lock.json")
            fail(f"лишний пакет на диске: {key} ({why})")

    # 3. Скрытый lock npm совпадает с package-lock
    try:
        hidden = load_json(os.path.join(d, "node_modules", ".package-lock.json"))["packages"]
    except Exception as ex:
        fail(f"node_modules/.package-lock.json: {describe(ex)}")
        hidden = {}
    for k, e in hidden.items():
        w = pk.get(k)
        if w is None:
            fail(f"в .package-lock.json есть {k}, которого нет в package-lock.json")
            continue
        for f in ("version", "resolved", "integrity"):
            if e.get(f) != w.get(f):
                fail(f"{k}: {f} {e.get(f)} != lock {w.get(f)}")
    if set(hidden) != set(expected):
        fail(f".package-lock.json: {len(hidden)} записей, ожидается {len(expected)}")

    # 4. Обязательные платформенные пакеты, названные явно
    for name in OPT["require"]:
        key = f"node_modules/{name}"
        if key not in expected or key not in disk:
            fail(f"нет обязательного пакета {name}")
    native = sorted(k for k, e in expected.items() if e.get("os") or e.get("cpu"))
    print(f"платформа {os_}/{cpu}, Node {need_opt('node')}: ожидается {len(expected)}, на диске {len(disk)}, пропущено {len(skipped)}")
    for k in sorted(skipped):
        if not (pk[k].get("os") or pk[k].get("cpu")):
            print(f"  пропущен без os/cpu: {k}: {skipped[k]}")
    print("платформенные пакеты, которые должны стоять:", ", ".join(k.replace('node_modules/', '') for k in native))
    print(f"необязательных зависимостей нет в lock (npm их не ставит, это не ошибка): {len(missing_opt)}")
    for m in missing_opt:
        print(f"  {m}")
    done("npm-tree")


def cmd_npm_scripts(d):
    disk, links = disk_packages(os.path.join(d, "node_modules"))
    for p in links:
        fail(f"ссылка/junction внутри node_modules: {p}")
    for key, p in sorted(disk.items()):
        try:
            pj = load_json(os.path.join(p, "package.json"))
        except Exception as ex:
            fail(f"{key}: package.json не читается: {describe(ex)}")
            continue
        sc = pj.get("scripts") or {}
        for k in ("preinstall", "install", "postinstall"):
            if k in sc:
                fail(f"{key}: scripts.{k} = {str(sc[k])[:80]}")
        if os.path.exists(os.path.join(p, "binding.gyp")):
            fail(f"{key}: binding.gyp (сборка нативного кода)")
    print(f"проверено пакетов: {len(disk)}")
    if not disk:
        fail("node_modules пуст или отсутствует")
    done("npm-scripts")


# ---------------------------------------------------------------- логи

URL_RE = re.compile(r"\b(?:https?|ftp|file|git|ssh|git\+[a-z]+|svn|hg)://([^/\s\"'<>]*)", re.I)


def cmd_log_hosts(log, hosts):
    allowed = {h.lower() for h in hosts}
    seen = {}
    with open(log, encoding="utf-8", errors="replace") as f:
        for line in f:
            for m in URL_RE.finditer(line):
                h = m.group(1).lower().rsplit("@", 1)[-1].split(":")[0]
                seen[h] = seen.get(h, 0) + 1
                if h not in allowed:
                    fail(f"чужой хост '{h}': {line.strip()[:160]}")
    print("хосты в логе:", seen)
    if not seen:
        fail("в логе нет ни одного URL: лог пуст или не тот файл")
    done("log-hosts")


# ---------------------------------------------------------------- снимки

def file_hash(fp):
    """SHA-256 обычного файла; другой тип = NotRegular без открытия."""
    return hash_regular(fp).hexdigest()


def key_of(p):
    return os.path.normcase(os.path.abspath(p))


def cmd_snapshot(out, roots):
    excludes = [key_of(x) for x in OPT["exclude"]]
    required = [key_of(r) for r in roots]
    optional = [key_of(r) for r in OPT["optional"]]
    rootkeys = required + optional
    if not required:
        fail("не указан ни один обязательный путь")
    for r in required:
        if not os.path.lexists(r):
            fail(f"обязательный путь не существует: {r}")
    for ex in excludes:
        owners = [r for r in rootkeys if ex.startswith(r + os.sep)]
        if not owners:
            fail(f"исключение {ex} не лежит внутри ни одного пути снимка")
            continue
        # lstat, а не os.path.isdir: isdir идёт по ссылке, и ссылка/junction прошла бы как каталог
        try:
            est = os.lstat(ex)
        except OSError as e_:
            fail(f"исключение {ex} не существует или не читается: {describe(e_)}")
            continue
        if is_link(est):
            fail(f"исключение {ex} является ссылкой/junction: исключать можно только настоящий каталог")
        elif not stat.S_ISDIR(est.st_mode):
            fail(f"исключение {ex} не каталог ({file_kind(est)})")
        else:
            # на пути от корня снимка до исключения тоже не должно быть ссылок
            for r in owners:
                q = os.path.dirname(ex)
                while len(q) > len(r):
                    try:
                        if is_link(os.lstat(q)):
                            fail(f"исключение {ex} лежит за ссылкой/junction {q}")
                            break
                    except OSError as e_:
                        fail(f"{q}: {describe(e_)}")
                        break
                    q = os.path.dirname(q)
    if any(key_of(out) == r or key_of(out).startswith(r + os.sep) for r in rootkeys):
        fail("файл снимка не может лежать внутри проверяемых путей")
    if os.path.lexists(out):
        fail(f"файл снимка {out} уже существует: старый снимок не перезаписывается")
    if FAILS:
        done("snapshot")

    entries, counts = {}, {}
    for rk in rootkeys:
        n0 = len(entries)
        try:
            st = os.lstat(rk)
        except FileNotFoundError:
            entries[rk] = "MISSING"          # сюда попадают только необязательные пути
            counts[rk] = "нет (необязательный)"
            continue
        except OSError as ex:
            entries[rk] = "UNREADABLE"
            fail(f"{rk}: {describe(ex)}")
            continue
        if is_link(st):
            entries[rk] = "LINK " + safe_readlink(rk)
            fail(f"путь снимка сам является ссылкой/junction: {rk}")
            continue
        stack = [rk]
        if stat.S_ISREG(st.st_mode):
            stack = []
            record_file(entries, rk, st)
        while stack:
            cur = stack.pop()
            entries[cur] = "DIR"
            try:
                items = sorted(os.scandir(cur), key=lambda x: x.name)
            except OSError as ex:
                entries[cur] = "UNREADABLE"
                fail(f"{cur}: {describe(ex)}")
                continue
            for ent in items:
                p = key_of(ent.path)
                try:
                    est = os.lstat(p)
                except OSError as ex:
                    entries[p] = "UNREADABLE"
                    fail(f"{p}: {describe(ex)}")
                    continue
                if p in excludes:
                    entries[p] = "EXCLUDED"
                elif is_link(est):
                    entries[p] = "LINK " + safe_readlink(p)     # цель записывается, внутрь не идём
                elif stat.S_ISDIR(est.st_mode):
                    stack.append(p)
                elif stat.S_ISREG(est.st_mode):
                    record_file(entries, p, est)
                else:
                    entries[p] = "OTHER " + file_kind(est)     # FIFO/устройство/сокет: не открывается
        counts[rk] = len(entries) - n0
    snap = {"meta": {"tool": TOOL, "created": time.strftime("%Y-%m-%d %H:%M:%S"),
                     "roots": required, "optional": optional, "excludes": excludes}, "entries": entries}
    try:
        with open(out, "x", encoding="utf-8") as f:
            json.dump(snap, f, ensure_ascii=False, indent=0, sort_keys=True)
    except OSError as ex:
        fail(f"файл снимка {out} не записан: {describe(ex)}")
        done("snapshot")
    for rk, c in counts.items():
        print(f"  {rk}: {c}")
    kinds = {}
    for v in entries.values():
        k = v.split(" ", 1)[0]
        kinds[k] = kinds.get(k, 0) + 1
    print(f"снимок {out}: {len(entries)} записей {kinds}")
    done("snapshot")


def safe_readlink(p):
    try:
        return os.readlink(p)
    except OSError:
        return "?"


def record_file(entries, p, st):
    try:
        entries[p] = f"F {st.st_size} {file_hash(p)}"
    except (OSError, NotRegular) as ex:
        entries[p] = "UNREADABLE"
        fail(f"{p}: {describe(ex)}")


def cmd_diff(a, b):
    A, B = load_json(a), load_json(b)
    for k in ("roots", "optional", "excludes"):
        if A["meta"].get(k) != B["meta"].get(k):
            fail(f"снимки сделаны с разными {k}")
    for snap_name, S in (("до", A), ("после", B)):
        for r in S["meta"]["roots"]:
            if S["entries"].get(r) in (None, "MISSING"):
                fail(f"снимок «{snap_name}»: нет обязательного пути {r}")
    EA, EB = A["entries"], B["entries"]
    for k in sorted(set(EA) | set(EB)):
        va, vb = EA.get(k), EB.get(k)
        if va == "UNREADABLE" or vb == "UNREADABLE":
            fail(f"не прочитан: {k}")
        elif va != vb:
            state = "добавлен" if va is None else "удалён" if vb is None else "изменён"
            fail(f"{state}: {k}  [{va} -> {vb}]")
    print(f"сравнено {len(EA)} / {len(EB)} записей")
    done("diff")


# ---------------------------------------------------------------- вход

# ---------------------------------------------------------------- настройки и подлинность npm

NPM_EXPECT = {
    # то, что задаёт наш файл .npmrc (шаг 6) и что не должен переопределять никто другой
    "registry": "https://registry.npmjs.org/", "strict-ssl": True, "ignore-scripts": True,
    "audit": False, "fund": False, "update-notifier": False, "allow-git": "none",
    # значения по умолчанию, изменение которых меняет источник, проверку TLS или состав установки
    "ca": None, "cafile": None, "cert": None, "key": None, "proxy": None, "https-proxy": None,
    "script-shell": None, "node-options": None, "offline": False, "prefer-offline": False,
    "omit": [], "before": None, "force": False, "legacy-peer-deps": False, "package-lock": True,
    "package-lock-only": False, "install-links": False, "global": False, "dry-run": False,
    "os": None, "cpu": None, "libc": None, "foreground-scripts": False, "replace-registry-host": "npmjs",
    "workspaces": None,
}


NPM_PROJECT_KEYS = {"registry", "strict-ssl", "ignore-scripts", "audit", "fund", "update-notifier", "allow-git"}


def cmd_npm_config(cfg_json, cfg_ls):
    try:
        with open(cfg_json, encoding="utf-8-sig") as f:
            cfg = json.load(f)
        with open(cfg_ls, encoding="utf-8-sig") as f:
            ls = f.read()
    except (OSError, ValueError) as ex:
        fail(f"не читается вывод npm config: {describe(ex)}")
        done("npm-config")
    for k, want in NPM_EXPECT.items():
        if k not in cfg:
            fail(f"npm config: нет ключа {k} (другая версия npm?)")
        elif cfg[k] != want:
            fail(f"npm config: {k} = {cfg[k]!r}, ожидается {want!r}")
    if cfg.get("noproxy") not in ("", [], [""], None):
        fail(f"npm config: noproxy = {cfg.get('noproxy')!r}, ожидается пусто")
    for k, opt in (("userconfig", "userconfig"), ("globalconfig", "globalconfig"), ("cache", "cache")):
        if not same_path(str(cfg.get(k)), need_opt(opt)):
            fail(f"npm config: {k} = {cfg.get(k)!r}, ожидается {need_opt(opt)}")
    for k in cfg:
        if k.startswith("//") or re.fullmatch(r"@[^:]+:registry", k):
            fail(f"npm config: найдена настройка реестра или доступа {k} (подменяет источник пакетов)")
    sources = re.findall(r'^; "([^"]+)" config from (.*)$', ls, flags=re.M)
    if not sources:
        fail("npm config ls: не найдено ни одного раздела источника настроек")
    for kind, where in sources:
        where = where.strip()
        if kind == "project" and same_path(where, need_opt("project")):
            continue
        if kind == "cli":
            continue
        if kind == "builtin" and OPT["builtin"] and same_path(where, OPT["builtin"]):
            continue
        fail(f"npm берёт настройки из неподконтрольного источника: {kind} ({where})")
    if OPT["builtin"] and os.path.lexists(OPT["builtin"]):
        try:
            with open(OPT["builtin"], encoding="utf-8-sig") as f:
                lines = [x.strip() for x in f.read().splitlines()]
        except OSError as ex:
            fail(f"встроенный npmrc не читается: {describe(ex)}")
            lines = []
        for x in lines:
            if x and not x.startswith((";", "#")) and not re.fullmatch(r"prefix\s*=.*", x):
                fail(f"встроенный npmrc {OPT['builtin']} содержит не только prefix: {x}")
    proj = need_opt("project")
    try:
        with open(proj, encoding="utf-8-sig") as f:
            plines = [x.strip() for x in f.read().splitlines()]
    except OSError as ex:
        fail(f"файл проекта .npmrc не читается: {describe(ex)}")
        plines = []
    for x in plines:
        if not x or x.startswith((";", "#")):
            continue
        key = x.split("=", 1)[0].strip()
        if key not in NPM_PROJECT_KEYS:
            fail(f"{proj}: неожиданная строка {x!r} (разрешены только {', '.join(sorted(NPM_PROJECT_KEYS))})")
    for kind, where in sources:
        print(f"источник настроек npm: {kind} {where.strip()}")
    print(f"npm config: проверено {len(NPM_EXPECT) + 4} ключей; registry {cfg.get('registry')}, strict-ssl {cfg.get('strict-ssl')}, ignore-scripts {cfg.get('ignore-scripts')}")
    done("npm-config")


def tree_manifest(root, skip_root=()):
    """(относительный путь с '/', sha256) для всех файлов под root.
    Разрешены только обычные файлы и каталоги. Ссылка/junction, FIFO, устройство, сокет и
    любой другой тип = FAIL без открытия. Ошибка lstat/чтения каталога/чтения файла = FAIL
    с понятным текстом (без traceback). skip_root пропускает только обычные файлы."""
    out = []
    try:
        rst = os.lstat(root)
    except OSError as ex:
        fail(f"папка не читается: {root}: {describe(ex)}")
        return out
    if is_link(rst) or not stat.S_ISDIR(rst.st_mode):
        fail(f"{root}: не настоящий каталог ({file_kind(rst)})")
        return out
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            ents = sorted(os.scandir(cur), key=lambda x: x.name)
        except OSError as ex:
            fail(f"каталог не читается: {cur}: {describe(ex)}")
            continue
        for ent in ents:
            rel = os.path.relpath(ent.path, root).replace(os.sep, "/")
            try:
                st = os.lstat(ent.path)
            except OSError as ex:
                fail(f"свойства не читаются: {ent.path}: {describe(ex)}")
                continue
            if is_link(st):
                fail(f"ссылка/junction внутри дерева: {ent.path}")
                continue
            if stat.S_ISDIR(st.st_mode):
                stack.append(ent.path)
                continue
            if not stat.S_ISREG(st.st_mode):
                fail(f"нестандартный тип ({file_kind(st)}) внутри дерева, не открывается: {ent.path}")
                continue
            if rel in skip_root:
                continue
            try:
                out.append((rel, file_hash(ent.path)))
            except (OSError, NotRegular) as ex:
                fail(f"файл не прочитан: {ent.path}: {describe(ex)}")
    out.sort()
    return out


def cmd_npm_self(d):
    cli = os.path.join(d, "bin", "npm-cli.js")
    try:
        cst = os.lstat(cli)
        ok = stat.S_ISREG(cst.st_mode) and not is_link(cst)
    except OSError:
        ok = False
    if not ok:
        fail(f"{d}: это не папка npm (нет обычного файла bin/npm-cli.js)")
        done("npm-self")
    man = tree_manifest(d, skip_root=("npmrc",))
    dig = hashlib.sha256("".join(f"{r}\t{h}\n" for r, h in man).encode()).hexdigest()
    try:
        ver = load_json(os.path.join(d, "package.json")).get("version")
    except Exception as ex:
        ver = f"? ({describe(ex)})"
    if OPT["list"]:
        for r, h in man:
            print(f"{h}  {r}")
    print(f"npm {ver}: файлов {len(man)}, отпечаток {dig}")
    if os.path.lexists(os.path.join(d, "npmrc")):
        print("  встроенный npmrc не входит в отпечаток (его содержимое проверяет npm-config --builtin=)")
    exp = need_opt("expect")
    if dig != exp.lower():
        fail(f"отпечаток npm {dig} не равен ожидаемому {exp} (файлы npm отличаются от опубликованного npm 11.16.0)")
    done("npm-self")


def main(argv):
    # Вывод всегда UTF-8: в Windows без этого print() кириллицы падает (cp1252/cp437 в канале).
    # Окно PowerShell читает его как UTF-8 (шаг 0 INSTALL_CHECK).
    for s_ in (sys.stdout, sys.stderr):
        try:
            s_.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    if len(argv) < 2:
        print(__doc__)
        sys.exit(2)
    pos = []
    for x in argv[2:]:
        m = re.fullmatch(r"--(req|py|base|os|cpu|node|require|exclude|optional|userconfig|globalconfig|project|cache|builtin|expect)=(.+)", x)
        if x == "--list":
            OPT["list"] = True
        elif m:
            if m.group(1) in ("require", "exclude", "optional"):
                OPT[m.group(1)].append(m.group(2))
            else:
                OPT[m.group(1)] = m.group(2)
        elif x.startswith("--"):
            print(f"неизвестный флаг {x}")
            sys.exit(2)
        else:
            pos.append(x)
    arity = {"locks": 1, "registry": 1, "pip-report": 2, "venv-match": 1, "npm-tree": 1,
             "npm-scripts": 1, "log-hosts": -2, "snapshot": -1, "diff": 2, "npm-config": 2, "npm-self": 1}
    c = argv[1]
    if c not in arity or (arity[c] > 0 and len(pos) != arity[c]) or (arity[c] < 0 and len(pos) < -arity[c]):
        print(__doc__)
        sys.exit(2)
    try:
        _run(c, pos)
    except SystemExit:
        raise
    except BaseException as ex:            # любая непредусмотренная ошибка = FAIL текстом, без traceback
        tb = ex.__traceback__
        while tb is not None and tb.tb_next is not None:
            tb = tb.tb_next
        where = f"{os.path.basename(tb.tb_frame.f_code.co_filename)}:{tb.tb_lineno}" if tb is not None else "?"
        print(f"FAIL непредусмотренная ошибка {c}: {describe(ex)} (место: {where}); проверка НЕ выполнена")
        print(f"RESULT {c}: FAIL (1)")
        sys.exit(1)


def _run(c, pos):
    {"locks": lambda: cmd_locks(pos[0]),
     "registry": lambda: cmd_registry(pos[0]),
     "pip-report": lambda: cmd_pip_report(pos[0], pos[1]),
     "venv-match": lambda: cmd_venv_match(pos[0]),
     "npm-tree": lambda: cmd_npm_tree(pos[0]),
     "npm-scripts": lambda: cmd_npm_scripts(pos[0]),
     "log-hosts": lambda: cmd_log_hosts(pos[0], pos[1:]),
     "snapshot": lambda: cmd_snapshot(pos[0], pos[1:]),
     "diff": lambda: cmd_diff(pos[0], pos[1]),
     "npm-config": lambda: cmd_npm_config(pos[0], pos[1]),
     "npm-self": lambda: cmd_npm_self(pos[0])}[c]()


if __name__ == "__main__":
    main(sys.argv)
