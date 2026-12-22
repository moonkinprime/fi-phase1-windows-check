#!/usr/bin/env python3
"""Машинная сверка редакции 7.4.1 (не часть инструкции, только стандартная библиотека).

  python -I check_manifest741.py source <корень репозитория>
      манифест 7.4.1 = тесты в ci/rev741_tests.ps1 = REQ741_ALL/REQ741_ADMIN в ci/harness72.ps1; SHA-256 файлов
      манифеста; старые файлы тестов: число WT не меньше, чем в 9a70d48, изменённые = с причиной; плюс сверка 7.4
      (ci/check_manifest74.py source: тесты R74 не потеряны)
  python -I check_manifest741.py runs <корень репозитория> <summary.txt> [<summary.txt> ...]
      таблицы PASS/FAIL/SKIP/N/A по каждому тесту R741 и R74 и по группам; суммы считаются здесь же (с тегом R741)
      и сверяются со строкой «ИТОГ ТЕСТОВ» прогона; метаданные (ОС, права, Defender) из «R741 DATA | RUN»
  python -I check_manifest741.py files <файл SHA256SUMS> <каталог>
      как в check_manifest74.py

Код выхода 0 только если всё сошлось. Отсутствующий обязательный тест = FAIL, SKIP обязательного = FAIL.
"""
import hashlib, importlib.util, json, os, re, sys

LINE = re.compile(r'^(WT|CI|ISO|FT|R7|R71|R72|R73|R74|R741|PY314|REQ|H72|CRASH) (PASS|FAIL|SKIP)\b(?: \| (\S+)(?: (.*))?)?')
COUNT = re.compile(r'^(WT|CI|ISO|FT|R7|R71|R72|R73|R74|R741|PY314|REQ|H72|CRASH) (PASS|FAIL|SKIP)')   # = Finish-Run
WT_RE = re.compile(r"(?m)^\s*WT ['\"]")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True   # без __pycache__ в репозитории


def m74():
    spec = importlib.util.spec_from_file_location('check_manifest74', os.path.join(HERE, 'check_manifest74.py'))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


def load(root, name):
    with open(os.path.join(root, 'ci', name), encoding='utf-8') as f:
        return json.load(f)


def cmd_source(root):
    m = load(root, 'manifest741.json')
    src = open(os.path.join(root, 'ci', 'rev741_tests.ps1'), encoding='utf-8-sig').read()
    har = open(os.path.join(root, 'ci', 'harness72.ps1'), encoding='utf-8-sig').read()
    ids = re.findall(r"(?m)^\s*WT ['\"]([A-Za-z0-9]+(?:-[A-Za-z0-9]+)+) ", src)
    def req(name):
        mm = re.search(r'\$global:%s = @\(([^)]*)\)' % name, har)
        return re.findall(r"'([^']+)'", mm.group(1)) if mm else None
    errs = []
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup: errs.append('ID повторяются: ' + ', '.join(dup))
    man = [t['id'] for t in m['tests']]
    if sorted(set(ids)) != sorted(man): errs.append('тесты и манифест различаются: %s / %s' % (sorted(set(ids) - set(man)), sorted(set(man) - set(ids))))
    r_all, r_adm = req('REQ741_ALL'), req('REQ741_ADMIN')
    if r_all is None or r_adm is None: errs.append('в harness72.ps1 нет REQ741_ALL/REQ741_ADMIN')
    else:
        if sorted(r_all) != sorted(t['id'] for t in m['tests'] if t['mode'] == 'all'): errs.append('REQ741_ALL != манифест')
        if sorted(r_adm) != sorted(t['id'] for t in m['tests'] if t['mode'] == 'admin'): errs.append('REQ741_ADMIN != манифест')
    miss = [g for g in m['groups_required'] if g not in {t['group'] for t in m['tests']}]
    if miss: errs.append('группы без тестов: ' + ', '.join(miss))
    for p, h in m['files'].items():
        fp = os.path.join(root, p)
        if not os.path.isfile(fp): errs.append('нет файла ' + p); continue
        h2 = hashlib.sha256(open(fp, 'rb').read()).hexdigest()
        if h2 != h: errs.append('SHA-256 %s %s != манифест %s' % (p, h2, h))
    # rev7.6 (AUDIT-010): WT верит логу только после Invoke-Checked, VL и Compare-Lines инструкции, поэтому тестам запрещено
    # объявлять функции с этими именами (в том числе в тексте для Invoke-Expression). Исключение: сам TESTFIX-04
    ban = re.compile(r'(?i)\bfunction\s+((global|script|local|private):)?(Invoke-Checked|VL|Compare-Lines)\s*(\([^)]*\)\s*)?\{'
                     r'|function:\\?((global|script|local|private):)?(Invoke-Checked|VL|Compare-Lines)(?![\w-])')
    a, b = src.find('# TESTFIX-04 (rev7.6'), src.find('# ======== SEPNODE (rev7.5)')
    if a < 0 or b < a: errs.append('в rev741_tests.ps1 не найдены границы TESTFIX-04')
    for n in sorted(os.listdir(os.path.join(root, 'ci'))):
        if n.endswith('.ps1'):
            x = open(os.path.join(root, 'ci', n), encoding='utf-8-sig').read()
            if n == 'rev741_tests.ps1' and 0 <= a < b: x = x[:a] + x[b:]
            errs += ['%s: тест объявляет функцию инструкции: %s' % (n, z.group(0)) for z in ban.finditer(x)]
    chg = []
    for p, v in m['legacy'].items():
        fp = os.path.join(root, p); b = open(fp, 'rb').read()
        wt = len(WT_RE.findall(b.decode('utf-8-sig')))
        if wt < v['wt74']: errs.append('%s: WT %d < %d в 9a70d48' % (p, wt, v['wt74']))
        if hashlib.sha256(b).hexdigest() != v['sha74']:
            chg.append(p)
            if not v['reason']: errs.append('%s изменён без причины' % p)
        elif v['reason']: errs.append('%s: причина изменения указана, но файл как в 9a70d48' % p)
    print('тестов R741 в файле: %d, в манифесте: %d (all %d, admin %d); файлов в манифесте %d; старых файлов %d, изменены: %s' % (
        len(set(ids)), len(man), sum(t['mode'] == 'all' for t in m['tests']), sum(t['mode'] == 'admin' for t in m['tests']),
        len(m['files']), len(m['legacy']), ', '.join(chg) or 'нет'))
    for e in errs: print('ОШИБКА: ' + e)
    print('SOURCE741 ' + ('OK' if not errs else 'FAIL'))
    print('-- сверка 7.4 (check_manifest74.py source):')
    r74 = m74().cmd_source(root)
    return 0 if not errs and r74 == 0 else 1


def parse(path):
    lines = [l.rstrip('\r\n') for l in open(path, encoding='utf-8-sig', errors='strict')]
    res, meta, itog = {}, None, None
    for l in lines:
        mm = LINE.match(l)
        if mm and mm.group(3): res.setdefault((mm.group(1), mm.group(3)), []).append((mm.group(2), mm.group(4) or ''))
        if l.startswith('R741 DATA | RUN | '): meta = l[len('R741 DATA | RUN | '):]
        mi = re.match(r'^ИТОГ ТЕСТОВ: PASS (\d+), FAIL (\d+), SKIP (\d+)$', l)
        if mi: itog = tuple(int(x) for x in mi.groups())
    own = [0, 0, 0]
    for l in lines:
        mm = COUNT.match(l)
        if mm:
            k = {'PASS': 0, 'FAIL': 1, 'SKIP': 2}[mm.group(2)]
            if mm.group(1) in ('REQ', 'H72') and k == 2: continue
            if mm.group(1) == 'CRASH' and k != 1: continue
            own[k] += 1
    crash = [l for l in lines if l.startswith('CRASH FAIL')]
    req = [l for l in lines if l.startswith('REQ ')]
    return res, meta, itog, tuple(own), crash, req


def cmd_runs(root, paths):
    m, mo = load(root, 'manifest741.json'), load(root, 'manifest74.json')
    bad = 0; cols = []
    for p in paths:
        res, meta, itog, own, crash, req = parse(p)
        if meta is None: print('ОШИБКА: %s: нет «R741 DATA | RUN» (тесты 7.4.1 не запускались)' % p); bad += 1; meta = '?'
        adm = re.search(r'администратор (True|False)', meta)
        mode = 'admin' if adm and adm.group(1) == 'True' else 'nonadmin'
        osn = 'Windows Server 2025' if 'Server 2025' in meta else ('Windows 11' if 'Windows 11' in meta else '?')
        dfd = re.search(r'Defender (realtime \S+)', meta)
        cols.append(dict(p=p, meta=meta, mode=mode, os=osn, defender=dfd.group(1).rstrip(',') if dfd else '?', res=res, itog=itog, own=own, crash=crash, req=req))
    print('## Прогоны\n')
    print('| # | ОС | права | Defender | файл | ИТОГ прогона P/F/S | пересчёт здесь | совпадает | CRASH | REQ FAIL |')
    print('|---|---|---|---|---|---|---|---|---|---|')
    for n, c in enumerate(cols, 1):
        same = c['itog'] == c['own']; rf = [l for l in c['req'] if l.startswith('REQ FAIL')]
        if not same or c['crash'] or rf: bad += 1
        print('| %d | %s | %s | %s | %s | %s | %s | %s | %d | %d |' % (n, c['os'], c['mode'], c['defender'], c['p'], '/'.join(map(str, c['itog'])) if c['itog'] else 'нет',
              '/'.join(map(str, c['own'])), 'да' if same else 'НЕТ', len(c['crash']), len(rf)))
    gsum = {}
    def table(title, tag, tests):
        nonlocal bad
        print('\n## %s\n' % title)
        print('| ID | группа | права | ожидается | ' + ' | '.join('#%d' % i for i in range(1, len(cols) + 1)) + ' |')
        print('|---|---|---|---|' + '---|' * len(cols))
        for t in tests:
            row = []
            for n, c in enumerate(cols):
                r = c['res'].get((tag, t['id']))
                if t['mode'] == 'admin' and c['mode'] != 'admin' and not r: st = 'N/A'
                elif not r: st = 'НЕТ (=FAIL)'
                elif len(r) > 1: st = 'ДВАЖДЫ (=FAIL)'
                else: st = r[0][0] if r[0][0] != 'SKIP' else 'SKIP (=FAIL)'
                if st not in ('PASS', 'N/A'): bad += 1
                row.append(st)
                g = gsum.setdefault((tag, t['group'], n), [0, 0, 0, 0]); g[{'PASS': 0, 'N/A': 3, 'SKIP (=FAIL)': 2}.get(st, 1)] += 1
            print('| %s | %s | %s | %s | %s |' % (t['id'], t['group'], t['mode'], t['expect'], ' | '.join(row)))
    table('Тесты R741 по ID', 'R741', m['tests'])
    table('Тесты R74 по ID (редакция 7.4, должны проходить и в 7.4.1)', 'R74', mo['r74_tests'])
    print('\n## Группы R741 (PASS/FAIL/SKIP/N/A)\n')
    print('| группа | ' + ' | '.join('#%d' % i for i in range(1, len(cols) + 1)) + ' |')
    print('|---|' + '---|' * len(cols))
    for g in m['groups_required']:
        cells = []
        for n in range(len(cols)):
            s = gsum.get(('R741', g, n), [0, 0, 0, 0])
            if s[0] == 0 or s[1] or s[2]: bad += 1
            cells.append('%d/%d/%d/%d' % tuple(s))
        print('| %s | %s |' % (g, ' | '.join(cells)))
    tot = {}
    for n, c in enumerate(cols):
        for (tag, i), r in c['res'].items():
            for st, _ in r: tot.setdefault((tag, n), [0, 0, 0])[{'PASS': 0, 'FAIL': 1, 'SKIP': 2}[st]] += 1
    tags = sorted({t for t, _ in tot})
    print('\n## Все теги прогона (строки с ID; P/F/S)\n')
    print('| тег | ' + ' | '.join('#%d' % i for i in range(1, len(cols) + 1)) + ' |')
    print('|---|' + '---|' * len(cols))
    for t in tags: print('| %s | %s |' % (t, ' | '.join('%d/%d/%d' % tuple(tot.get((t, n), [0, 0, 0])) for n in range(len(cols)))))
    need = {(r['os'], r['mode']) for r in m['runs_required']}; have = {(c['os'], c['mode']) for c in cols}
    lack = sorted(need - have)
    print('\nобязательные прогоны: есть %d из %d%s' % (len(need) - len(lack), len(need), ('; нет: ' + ', '.join('%s %s' % x for x in lack)) if lack else ''))
    if lack: bad += 1
    print('RUNS741 ' + ('OK' if bad == 0 else 'FAIL (%d)' % bad))
    return 0 if bad == 0 else 1


if __name__ == '__main__':
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == 'source': sys.exit(cmd_source(a[1]))
    if len(a) >= 3 and a[0] == 'runs': sys.exit(cmd_runs(a[1], a[2:]))
    if len(a) == 3 and a[0] == 'files': sys.exit(m74().cmd_files(a[1], a[2]))
    print(__doc__); sys.exit(2)
