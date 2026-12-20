#!/usr/bin/env python3
"""Машинная сверка редакции 7.4 (не часть инструкции, только стандартная библиотека).

  python -I check_manifest74.py source <корень репозитория>
      манифест = тесты в ci/rev74_tests.ps1 = списки REQ74_ALL/REQ74_ADMIN в ci/harness72.ps1
  python -I check_manifest74.py runs <корень репозитория> <summary.txt> [<summary.txt> ...]
      таблица PASS/FAIL/SKIP/N/A по каждому R74-тесту и по группам, суммы считаются здесь же
      и сверяются со строкой «ИТОГ ТЕСТОВ» самого прогона; метаданные прогона из строки «R74 DATA | RUN»
  python -I check_manifest74.py files <файл SHA256SUMS> <каталог>
      каждый файл из списка существует и его SHA-256 совпадает; лишних файлов в каталоге нет

Код выхода 0 только если всё сошлось. Отсутствующий обязательный тест = FAIL, SKIP обязательного = FAIL.
"""
import hashlib, json, os, re, sys

LINE = re.compile(r'^(WT|CI|ISO|FT|R7|R71|R72|R73|R74|PY314|REQ|H72|CRASH) (PASS|FAIL|SKIP)\b(?: \| (\S+)(?: (.*))?)?')
# тот же счёт, что у Finish-Run (ci/harness72.ps1): строка начинается с «ТЕГ PASS|FAIL|SKIP»
COUNT = re.compile(r'^(WT|CI|ISO|FT|R7|R71|R72|R73|R74|PY314|REQ|H72|CRASH) (PASS|FAIL|SKIP)')


def load_manifest(root):
    with open(os.path.join(root, 'ci', 'manifest74.json'), encoding='utf-8') as f:
        return json.load(f)


def cmd_source(root):
    m = load_manifest(root)
    with open(os.path.join(root, 'ci', 'rev74_tests.ps1'), encoding='utf-8-sig') as f:
        src = f.read()
    with open(os.path.join(root, 'ci', 'harness72.ps1'), encoding='utf-8-sig') as f:
        har = f.read()
    ids = re.findall(r"WT ['\"]([A-Z0-9]+-[0-9A-Z]+)", src)
    ids += re.findall(r"'(ADVPROXY-\d\d) [^']*' = @\(", src)
    ids += re.findall(r"@\('(REGTYPE-0\d)'", src)
    def req(name):
        mm = re.search(r'\$global:%s = @\(([^)]*)\)' % name, har)
        return re.findall(r"'([^']+)'", mm.group(1)) if mm else None
    r_all, r_adm = req('REQ74_ALL'), req('REQ74_ADMIN')
    man = [t['id'] for t in m['r74_tests']]
    errs = []
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup: errs.append('ID повторяются в тестах: ' + ', '.join(dup))
    if sorted(set(ids)) != sorted(man): errs.append('тесты и манифест различаются: только в тестах %s; только в манифесте %s' % (sorted(set(ids) - set(man)), sorted(set(man) - set(ids))))
    if r_all is None or r_adm is None: errs.append('в harness72.ps1 нет REQ74_ALL/REQ74_ADMIN')
    else:
        m_all = [t['id'] for t in m['r74_tests'] if t['mode'] == 'all']
        m_adm = [t['id'] for t in m['r74_tests'] if t['mode'] == 'admin']
        if sorted(r_all) != sorted(m_all): errs.append('REQ74_ALL != манифест (all): %s' % sorted(set(r_all) ^ set(m_all)))
        if sorted(r_adm) != sorted(m_adm): errs.append('REQ74_ADMIN != манифест (admin): %s' % sorted(set(r_adm) ^ set(m_adm)))
    groups = {t['group'] for t in m['r74_tests']} | {g['group'] for g in m['legacy_groups']}
    miss = [g for g in m['groups_required'] if g not in groups]
    if miss: errs.append('группы без тестов: ' + ', '.join(miss))
    print('тестов R74 в файле: %d, в манифесте: %d (all %d, admin %d); групп обязательных %d, покрыто %d' % (
        len(set(ids)), len(man), sum(t['mode'] == 'all' for t in m['r74_tests']), sum(t['mode'] == 'admin' for t in m['r74_tests']),
        len(m['groups_required']), len(m['groups_required']) - len(miss)))
    for e in errs: print('ОШИБКА: ' + e)
    print('SOURCE ' + ('OK' if not errs else 'FAIL'))
    return 0 if not errs else 1


def parse_summary(path):
    with open(path, encoding='utf-8-sig', errors='strict') as f:
        lines = [l.rstrip('\r\n') for l in f]
    res, meta, itog = {}, None, None
    for l in lines:
        mm = LINE.match(l)
        if mm and mm.group(3):
            key = (mm.group(1), mm.group(3))
            res.setdefault(key, []).append((mm.group(2), mm.group(4) or ''))
        if l.startswith('R74 DATA | RUN | '): meta = l[len('R74 DATA | RUN | '):]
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
    return res, meta, itog, tuple(own)


def cmd_runs(root, paths):
    m = load_manifest(root)
    bad = 0
    cols = []
    for p in paths:
        res, meta, itog, own = parse_summary(p)
        if meta is None:
            print('ОШИБКА: %s: нет строки «R74 DATA | RUN» (тесты 7.4 не запускались)' % p); bad += 1; meta = '?'
        adm = re.search(r'администратор (True|False)', meta)
        mode = 'admin' if adm and adm.group(1) == 'True' else 'nonadmin'
        cols.append((p, meta, mode, res, itog, own))
    print('## Прогоны\n')
    print('| # | файл | режим | метаданные | ИТОГ прогона (PASS/FAIL/SKIP) | пересчёт здесь | совпадает |')
    print('|---|---|---|---|---|---|---|')
    for n, (p, meta, mode, res, itog, own) in enumerate(cols, 1):
        same = itog == own
        if not same: bad += 1
        print('| %d | %s | %s | %s | %s | %s | %s |' % (n, p, mode, meta.replace('|', '/'), '/'.join(map(str, itog)) if itog else 'нет', '/'.join(map(str, own)), 'да' if same else 'НЕТ'))
    print('\n## Тесты R74 по ID\n')
    print('| ID | группа | режим | ожидается | ' + ' | '.join('#%d' % i for i in range(1, len(cols) + 1)) + ' |')
    print('|---|---|---|---|' + '---|' * len(cols))
    gsum = {}
    for t in m['r74_tests']:
        row = []
        for n, (p, meta, mode, res, itog, own) in enumerate(cols):
            r = res.get(('R74', t['id']))
            if t['mode'] == 'admin' and mode != 'admin' and not r: st = 'N/A'
            elif not r: st = 'НЕТ (=FAIL)'
            elif len(r) > 1: st = 'ДВАЖДЫ (=FAIL)'
            else: st = r[0][0] if r[0][0] != 'SKIP' else 'SKIP (=FAIL)'
            if st not in ('PASS', 'N/A'): bad += 1
            row.append(st)
            g = gsum.setdefault((t['group'], n), [0, 0, 0, 0]); g[{'PASS': 0, 'N/A': 3}.get(st, 1 if st != 'SKIP (=FAIL)' else 2)] += 1
        print('| %s | %s | %s | %s | %s |' % (t['id'], t['group'], t['mode'], t['expect'], ' | '.join(row)))
    for g in m['legacy_groups']:
        for n, (p, meta, mode, res, itog, own) in enumerate(cols):
            for (tag, i), r in res.items():
                if g['tag'] != '*' and tag != g['tag']: continue
                if 'id_re' in g and not re.search(g['id_re'], i): continue
                if 'name_re' in g and not re.search(g['name_re'], r[0][1]): continue
                for st, _ in r:
                    s = gsum.setdefault((g['group'], n), [0, 0, 0, 0]); s[{'PASS': 0, 'FAIL': 1, 'SKIP': 2}[st]] += 1
    print('\n## Группы (R74 + тесты прошлых редакций; группы пересекаются, один тест может входить в несколько)\n')
    print('| группа | ' + ' | '.join('#%d PASS/FAIL/SKIP/N/A' % i for i in range(1, len(cols) + 1)) + ' |')
    print('|---|' + '---|' * len(cols))
    for gname in m['groups_required'] + ['PROOF']:
        cells = []
        for n in range(len(cols)):
            s = gsum.get((gname, n), [0, 0, 0, 0])
            if s[0] + s[1] + s[2] == 0 and gname != 'PROOF': bad += 1
            cells.append('%d/%d/%d/%d' % tuple(s))
        print('| %s | %s |' % (gname, ' | '.join(cells)))
    need = {(r['os'], r['mode']) for r in m['runs_required']}
    have = set()
    for p, meta, mode, *_ in cols:
        osn = 'Windows Server 2025' if 'Server 2025' in meta else ('Windows 11' if re.search(r'Windows 11', meta) else '?')
        have.add((osn, mode))
    lack = sorted(need - have)
    print('\nобязательные прогоны: есть %d из %d%s' % (len(need) - len(lack), len(need), ('; нет: ' + ', '.join('%s %s' % x for x in lack)) if lack else ''))
    if lack: bad += 1
    print('RUNS ' + ('OK' if bad == 0 else 'FAIL (%d)' % bad))
    return 0 if bad == 0 else 1


def cmd_files(sums, base):
    bad = 0
    listed = set()
    with open(sums, encoding='utf-8') as f:
        for l in f:
            l = l.rstrip('\r\n')
            if not l: continue
            mm = re.match(r'^([0-9a-f]{64})  (.+)$', l)
            if not mm: print('ОШИБКА формата: %r' % l); bad += 1; continue
            rel = mm.group(2); listed.add(rel)
            fp = os.path.join(base, rel)
            if not os.path.isfile(fp): print('НЕТ ФАЙЛА: ' + rel); bad += 1; continue
            h = hashlib.sha256(open(fp, 'rb').read()).hexdigest()
            if h != mm.group(1): print('ХЕШ НЕ ТОТ: %s %s' % (rel, h)); bad += 1
    extra = []
    for d, _, fs in os.walk(base):
        for x in fs:
            rel = os.path.relpath(os.path.join(d, x), base).replace(os.sep, '/')
            if rel not in listed and os.path.abspath(os.path.join(d, x)) != os.path.abspath(sums): extra.append(rel)
    for e in sorted(extra): print('ФАЙЛ НЕ В СПИСКЕ: ' + e); bad += 1
    print('FILES %s (%d в списке)' % ('OK' if bad == 0 else 'FAIL (%d)' % bad, len(listed)))
    return 0 if bad == 0 else 1


if __name__ == '__main__':
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == 'source': sys.exit(cmd_source(a[1]))
    if len(a) >= 3 and a[0] == 'runs': sys.exit(cmd_runs(a[1], a[2:]))
    if len(a) == 3 and a[0] == 'files': sys.exit(cmd_files(a[1], a[2]))
    print(__doc__); sys.exit(2)
