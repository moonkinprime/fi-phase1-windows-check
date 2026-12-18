"""verify_locks.py, редакция 6 (18.12.2026). Проверки для INSTALL_CHECK.md, только стандартная библиотека.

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

TOOL = "verify_locks rev6"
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
    """name -> (version, [sha256...]). Разрешены только: комментарии, пустые строки,
    'имя==версия \\' и '--hash=sha256:<64 hex>'. Любая другая строка (опция pip, URL,
    путь, имя без точной версии) = FAIL."""
    with open(path, encoding="utf-8") as f:
        text = f.read().replace("\r\n", "\n")
    out, cur = {}, None
    for i, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            c = re.match(r"#\s*([A-Za-z0-9_.+!-]+\.whl),", line)
            if c and cur:
                COMMENT_FILES.setdefault(cur, []).append(c.group(1))
            continue
        if line.endswith("\\"):
            line = line[:-1].strip()
        m = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9.+!-]+)", line)
        h = re.fullmatch(r"--hash=sha256:([0-9a-f]{64})", line)
        if m:
            cur = norm(m.group(1))
            if cur in out:
                fail(f"{OPT['req']}:{i} повтор {cur}")
            out[cur] = (m.group(2), [])
        elif h and cur:
            out[cur][1].append(h.group(1))
        else:
            fail(f"{OPT['req']}:{i} неожиданная строка: {line[:80]}")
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
    if not os.path.isfile(src):
        return False, "нет исходного .py"
    with open(pyc, "rb") as f:
        data = f.read()
    with open(src, "rb") as f:
        sb = f.read()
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


def cmd_venv_match(d):
    import importlib.metadata as md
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
    cfg = {}
    with open(os.path.join(sys.prefix, "pyvenv.cfg"), encoding="utf-8") as f:
        for line in f:
            if "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip().lower()] = v.strip()
    # Windows: home = папка python.exe = base; Linux/macOS: base/bin
    if not (same_path(cfg.get("home", ""), base) or same_path(cfg.get("home", ""), os.path.join(base, "bin"))):
        fail(f"pyvenv.cfg home = {cfg.get('home')}")
    if cfg.get("include-system-site-packages", "").lower() != "false":
        fail("pyvenv.cfg: include-system-site-packages не false")
    if (cfg.get("version") or cfg.get("version_info")) != pyver:
        fail(f"pyvenv.cfg version = {cfg.get('version') or cfg.get('version_info')}")

    req = read_reqlock(req_path(d))
    inst, claimed, nohash = {}, set(), []
    n_hashed = 0
    for dist in md.distributions():
        n = norm(dist.metadata["Name"])
        if n in inst:
            fail(f"{n}: установлен дважды ({inst[n]} и {dist.version})")
        inst[n] = dist.version
        # RECORD читается напрямую: importlib.metadata.Distribution.files в Python 3.12+
        # молча пропускает отсутствующие на диске файлы (skip_missing_files), так что
        # по нему удалённый файл заметить нельзя.
        rec = dist.read_text("RECORD")
        if rec is None:
            fail(f"{n}: нет RECORD, состав файлов проверить нельзя")
            continue
        for row in csv.reader(rec.splitlines()):
            if not row or not row[0]:
                continue
            rel, hv = row[0], (row[1] if len(row) > 1 else "")
            fp = key_of(str(dist.locate_file(rel)))
            claimed.add(fp)
            if not os.path.lexists(fp):
                fail(f"{n}: файл из RECORD отсутствует: {rel}")
                continue
            if not hv:
                nohash.append(fp)          # существует, но содержимое НЕ проверено
                continue
            mode, _, val = hv.partition("=")
            if mode not in ("sha256", "sha384", "sha512") or not val:
                fail(f"{n}: в RECORD неизвестный или слабый хеш для {rel}: {mode}")
                continue
            try:
                with open(fp, "rb") as f:
                    dg = hashlib.new(mode, f.read()).digest()
            except (OSError, ValueError) as ex:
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
    scripts = key_of(os.path.join(sys.prefix, "Scripts" if os.name == "nt" else "bin"))
    exe_re = r"^pythonw?\.exe$" if os.name == "nt" else r"^(python|python3|python3\.\d+|\U0001d70bthon)$"
    own, extra, pyc_rec, pyc_cache = [], [], 0, 0
    stack = [key_of(sys.prefix)]
    while stack:
        cur = stack.pop()
        for ent in os.scandir(cur):
            p = key_of(ent.path)
            st = os.lstat(p)
            if stat.S_ISDIR(st.st_mode) and not is_link(st):
                stack.append(p)
                continue
            if p.lower().endswith(".pyc") and not is_link(st):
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
            name = os.path.basename(p)
            parent = os.path.dirname(p)
            if (parent == key_of(sys.prefix) and name in ("pyvenv.cfg", ".gitignore", "lib64")) or \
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
    if not os.path.isdir(nm_dir):
        return found, links
    for ent in sorted(os.scandir(nm_dir), key=lambda x: x.name):
        if ent.name.startswith("."):
            continue
        st = os.lstat(ent.path)
        if is_link(st):
            links.append(ent.path)
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        if ent.name.startswith("@"):
            subs = [s for s in sorted(os.scandir(ent.path), key=lambda x: x.name)]
            for s in subs:
                sst = os.lstat(s.path)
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
    for frm in [""] + order:
        e = lock["packages"][frm]
        kinds = [("dependencies", False), ("optionalDependencies", True), ("peerDependencies", None)]
        if frm == "":
            kinds.append(("devDependencies", False))
        for fld, opt in kinds:
            for name in (e.get(fld) or {}):
                if opt is None:
                    opt_ = bool(((e.get("peerDependenciesMeta") or {}).get(name) or {}).get("optional"))
                else:
                    opt_ = opt
                to = resolve_dep(frm, name, pk)
                if to is None:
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
    h = hashlib.sha256()
    with open(fp, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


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
        if not any(ex.startswith(r + os.sep) for r in rootkeys):
            fail(f"исключение {ex} не лежит внутри ни одного пути снимка")
        elif not os.path.isdir(ex):
            fail(f"исключение {ex} не существует или не каталог")
    if any(key_of(out) == r or key_of(out).startswith(r + os.sep) for r in rootkeys):
        fail("файл снимка не может лежать внутри проверяемых путей")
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
                    entries[p] = "OTHER"
        counts[rk] = len(entries) - n0
    snap = {"meta": {"tool": TOOL, "created": time.strftime("%Y-%m-%d %H:%M:%S"),
                     "roots": required, "optional": optional, "excludes": excludes}, "entries": entries}
    with open(out, "x", encoding="utf-8") as f:
        json.dump(snap, f, ensure_ascii=False, indent=0, sort_keys=True)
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
    except OSError as ex:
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
    """(относительный путь с '/', sha256) для всех файлов; ссылки = FAIL и не проходятся."""
    out = []
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            ents = list(os.scandir(cur))
        except OSError as ex:
            fail(f"каталог не читается: {cur}: {describe(ex)}")
            continue
        for ent in ents:
            st = os.lstat(ent.path)
            rel = os.path.relpath(ent.path, root).replace(os.sep, "/")
            if is_link(st):
                fail(f"ссылка/junction внутри дерева: {ent.path}")
                continue
            if stat.S_ISDIR(st.st_mode):
                stack.append(ent.path)
                continue
            if rel in skip_root:
                continue
            out.append((rel, file_hash(ent.path)))
    out.sort()
    return out


def cmd_npm_self(d):
    if not os.path.isfile(os.path.join(d, "bin", "npm-cli.js")):
        fail(f"{d}: это не папка npm (нет bin/npm-cli.js)")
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
