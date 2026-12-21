#!/usr/bin/env python3
"""CI-AUDIT доказательств редакции 7.4 (раздел 8 задания 7.4.1). Не часть инструкции, только стандартная библиотека + git.

  python3 -I ci/audit_rev74.py <репозиторий> <папка пакета 7.4 (phase1-locks)>

Ничего не восстанавливает и не исправляет: только сверяет то, что лежит в пакете 7.4, с коммитом 9a70d48,
ветками результатов в том же репозитории и логами заданий. Каждая проверка печатает AUDIT OK / AUDIT FAIL / AUDIT NOTE.
"""
import hashlib, importlib.util, io, json, os, re, subprocess, sys, contextlib

sys.dont_write_bytecode = True
BASE = '9a70d48d2fd6debea521acef0ca2335a0d7af2ba'
RUNS = [('windows11_rev74/admin', 'results/summary.txt', 'win11-14-1-admin', 'Windows 11', 'admin'),
        ('windows11_rev74/nonadmin', 'results/nonadmin/summary.txt', 'win11-14-1-nonadmin', 'Windows 11', 'nonadmin'),
        ('windows_run43/admin', 'results/summary.txt', 'results-43-1-admin', 'Windows Server 2025', 'admin'),
        ('windows_run43/nonadmin', 'results/nonadmin/summary.txt', 'results-43-1-nonadmin', 'Windows Server 2025', 'nonadmin')]
res = {'OK': 0, 'FAIL': 0, 'NOTE': 0}


def out(kind, what, detail=''):
    res[kind] += 1
    print('AUDIT %s | %s%s' % (kind, what, (' | ' + detail) if detail else ''))


def git(repo, *a):
    return subprocess.run(['git', '-C', repo] + list(a), capture_output=True, check=True).stdout


def sha(b): return hashlib.sha256(b).hexdigest()


def mod(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


def wt_blocks(src):
    """(ID, текст вызова WT целиком, ожидание STOP/OK, msgLike, тег) для каждого WT в файле тестов"""
    r = []
    starts = list(re.finditer(r"(?m)^[ \t]*(?:\S.*?; )?WT (['\"])(.+?)\1 \{", src))
    for k, mm in enumerate(starts):
        lim = starts[k + 1].start() if k + 1 < len(starts) else len(src)
        ends = list(re.finditer(r"\} \$(true|false)(?: '([^']*)')?(?: '([A-Z0-9]+)')?", src[mm.end():lim]))
        if not ends: continue
        end = ends[-1]
        r.append((mm.group(2).split(' ')[0], mm.group(2), src[mm.end():mm.end() + end.start()], 'STOP' if end.group(1) == 'true' else 'OK', end.group(2) or '', end.group(3) or 'WT'))
    return r


def main(repo, pkg):
    print('# CI-AUDIT доказательств редакции 7.4 (коммит %s), пакет %s' % (BASE[:7], pkg))
    # 1. Список SHA-256 пакета 7.4
    c74 = mod(os.path.join(repo, 'ci', 'check_manifest74.py'), 'c74')
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf): rc = c74.cmd_files(os.path.join(pkg, 'SHA256SUMS_rev74.txt'), pkg)
    lines = buf.getvalue().splitlines()
    extra = [l for l in lines if l.startswith('ФАЙЛ НЕ В СПИСКЕ: ')]
    hard = [l for l in lines if l.startswith(('НЕТ ФАЙЛА', 'ХЕШ НЕ ТОТ', 'ОШИБКА'))]
    nl = sum(1 for l in open(os.path.join(pkg, 'SHA256SUMS_rev74.txt')) if l.strip())
    out('OK' if not hard else 'FAIL', '1 SHA256SUMS_rev74.txt: все перечисленные файлы есть и совпадают', '%d в списке, расхождений %d %s' % (nl, len(hard), '; '.join(hard[:5])))
    if extra:
        outside = [e for e in extra if not e.split(': ', 1)[1].startswith(('archive_', 'evidence/rev73', 'evidence/diag72', 'tests/', 'windows-check/'))]
        out('NOTE', '1b файлы папки пакета, не входящие в список 7.4 (архивы прошлых редакций и общие файлы)', '%d, из них вне архивов/общих папок: %s' % (len(extra), ', '.join(e.split(': ', 1)[1] for e in outside[:8]) or 'нет'))
    # 2. Снимок репозитория в пакете = дерево коммита 9a70d48
    tree = {l.split('\t', 1)[1]: l.split()[2] for l in git(repo, 'ls-tree', '-r', BASE).decode().splitlines()}
    snap = os.path.join(pkg, 'windows-check'); diff = []; seen = set()
    for d, _, fs in os.walk(snap):
        for x in fs:
            rel = os.path.relpath(os.path.join(d, x), snap).replace(os.sep, '/'); seen.add(rel)
            if rel not in tree: diff.append('лишний ' + rel); continue
            if sha(open(os.path.join(d, x), 'rb').read()) != sha(git(repo, 'cat-file', 'blob', tree[rel])): diff.append('другой ' + rel)
    missing = [p for p in tree if p not in seen and not p.startswith('.github/')]
    out('OK' if not diff else 'FAIL', '2 папка windows-check/ пакета = файлы коммита 9a70d48 (без .github)', 'файлов %d, расхождений %d %s; нет в снимке (кроме .github): %d %s' % (len(seen), len(diff), '; '.join(diff[:5]), len(missing), ', '.join(missing[:5])))
    # 3. Инструкция и входные файлы пакета = payload 9a70d48
    bad = []
    for f in ('INSTALL_CHECK.md', 'requirements-py314.lock', 'package.json', 'package-lock.json', 'verify_locks.py'):
        if sha(open(os.path.join(pkg, f), 'rb').read()) != sha(git(repo, 'show', '%s:payload/%s' % (BASE, f))): bad.append(f)
    out('OK' if not bad else 'FAIL', '3 INSTALL_CHECK.md и 4 входных файла в корне пакета = payload/ коммита 9a70d48', ', '.join(bad) or 'все 5 совпадают')
    # 4. Манифест 7.4 = тесты = обязательные списки (на файлах коммита)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf): rc = c74.cmd_source(snap)
    out('OK' if rc == 0 else 'FAIL', '4 check_manifest74.py source на файлах 9a70d48', buf.getvalue().splitlines()[0])
    # 5. Результаты: сводки пакета = ветки результатов в репозитории; задания брали коммит 9a70d48; ИТОГ в логе задания
    for d, s, br, osn, mode in RUNS:
        p = os.path.join(pkg, d, s)
        mine = open(p, 'rb').read()
        try:
            git(repo, 'fetch', '-q', 'origin', '+refs/heads/%s:refs/remotes/origin/%s' % (br, br))
            rem = git(repo, 'show', 'origin/%s:%s' % (br, s))
            same = sha(mine) == sha(rem)
        except subprocess.CalledProcessError as e:
            same = None
        jl = open(os.path.join(pkg, d, 'job_log.txt'), encoding='utf-8', errors='replace').read()
        co = ('+%s' % BASE) in jl and ('%s -> origin/rev74' % BASE) in jl
        it_sum = re.search(r'(?m)^ИТОГ ТЕСТОВ: (PASS \d+, FAIL \d+, SKIP \d+)', mine.decode('utf-8-sig')).group(1)
        it_job = re.findall(r'ИТОГ ТЕСТОВ: (PASS \d+, FAIL \d+, SKIP \d+)', jl)
        job_ok = (it_job and it_job[-1] == it_sum) if osn.startswith('Windows Server') else None
        txt = mine.decode('utf-8-sig')
        meta = re.search(r'(?m)^R74 DATA \| RUN \| (.*)$', txt).group(1)
        detail = 'сводка = ветка %s: %s; задание забрало %s: %s; ИТОГ сводки %s; ИТОГ в логе задания: %s' % (
            br, {True: 'да', False: 'НЕТ', None: 'ветки нет'}[same], BASE[:7], 'да' if co else 'НЕТ', it_sum,
            (it_job[-1] if it_job else 'нет') if job_ok is not None else 'нет в логе (Windows 11 работает в VM; итог виден только в сводке, привязка через ветку и сборку CD из этого коммита)')
        ok = same and co and (job_ok in (True, None))
        out('OK' if ok else 'FAIL', '5 %s %s: происхождение сводки' % (osn, mode), detail)
        sha_in_meta = re.search(r'sha ([0-9a-f]{40})', meta)
        out('NOTE', '5b %s %s: строка RUN самой сводки' % (osn, mode), 'коммит в строке RUN: %s (переменные GitHub внутри VM и у обычного пользователя не передавались; в 7.4.1 добавлен ci/run_meta.txt и тест CI-AUDIT-03)' % (sha_in_meta.group(1)[:7] if sha_in_meta else 'нет'))
    # 6. Пересчёт итогов и таблиц check_manifest74 runs; сравнение с файлом пакета
    paths = [os.path.join(pkg, d, s) for d, s, *_ in RUNS]
    buf = io.StringIO()
    cwd = os.getcwd(); os.chdir(pkg)
    try:
        with contextlib.redirect_stdout(buf): rc = c74.cmd_runs(snap, [os.path.relpath(p, pkg) for p in paths])
    finally: os.chdir(cwd)
    mine = [l for l in buf.getvalue().splitlines() if l.strip()]
    theirs = [l for l in open(os.path.join(pkg, 'evidence/rev74/check_manifest74_runs.txt'), encoding='utf-8').read().splitlines() if l.strip() and not l.startswith('# ')]
    out('OK' if rc == 0 and mine == theirs else 'FAIL', '6 check_manifest74.py runs заново на 4 сводках = файл пакета evidence/rev74/check_manifest74_runs.txt', 'код %d, строк %d/%d, совпадают: %s, последняя строка: %s' % (rc, len(mine), len(theirs), mine == theirs, mine[-1]))
    # 7. Каждая строка R74: «ожидалось» = ожидание манифеста; таблица tables/tests_rev74.md = сводки
    man = json.load(open(os.path.join(snap, 'ci/manifest74.json'), encoding='utf-8'))
    exp = {t['id']: t['expect'] for t in man['r74_tests']}; man_mode = {t['id']: t['mode'] for t in man['r74_tests']}
    bad = []
    stat = {}
    for n, p in enumerate(paths):
        for l in open(p, encoding='utf-8-sig'):
            mm = re.match(r'^R74 (PASS|FAIL) \| (\S+) .*\| ожидалось (СТОП|OK), получено (СТОП|OK) \|', l)
            if not mm: continue
            e = 'STOP' if mm.group(3) == 'СТОП' else 'OK'
            stat[(mm.group(2), n)] = mm.group(1)
            if exp.get(mm.group(2)) != e: bad.append('%s #%d ожидалось %s, в манифесте %s' % (mm.group(2), n + 1, e, exp.get(mm.group(2))))
            if mm.group(1) == 'PASS' and mm.group(3) != mm.group(4): bad.append('%s #%d PASS, но получено не то, что ожидалось' % (mm.group(2), n + 1))
    out('OK' if not bad else 'FAIL', '7 каждая строка R74 в 4 сводках: ожидание = манифест, PASS только при совпадении ожидаемого и полученного', '%d строк; %s' % (len(stat), '; '.join(bad[:5]) or 'расхождений нет'))
    tab = open(os.path.join(pkg, 'tables/tests_rev74.md'), encoding='utf-8').read()
    order = [3, 2, 1, 0]  # колонки таблицы: Server2025? нет: Win11 admin, Win11 обычный, Server admin, Server обычный = RUNS 0,1,2,3
    bad = []
    for l in tab.splitlines():
        c = [x.strip() for x in l.strip('|').split('|')]
        if len(c) < 9 or c[0] not in exp: continue
        for k, col in enumerate(c[-4:]):
            s = stat.get((c[0], k))
            want = s if s else 'нет'
            if not s and col.startswith('N/A') and man_mode.get(c[0]) == 'admin' and k in (1, 3): continue   # N/A = тест администратора в прогоне обычного пользователя
            if col != want: bad.append('%s колонка %d: таблица %s, сводка %s' % (c[0], k + 1, col, want))
    out('OK' if not bad else 'FAIL', '7b таблица tables/tests_rev74.md = результаты 4 сводок', '; '.join(bad[:5]) or 'совпадает')
    # 8. Заглушки: тесты R74, которые не могут не пройти
    src = open(os.path.join(snap, 'ci/rev74_tests.ps1'), encoding='utf-8-sig').read()
    stubs = []; pos = []
    for tid, name, body, e, msg, tag in wt_blocks(src):
        if tag != 'R74': continue
        b = re.sub(r'(?m)#.*$', '', body).strip()
        if not b or (e == 'STOP' and re.fullmatch(r"throw\s+['\"][^'\"$]*['\"]", b)): stubs.append(tid)
        elif e == 'OK' and not re.search(r'\bNeed\b|\bthrow\b|-ne |-notlike|-eq ', b): pos.append('%s: %s' % (tid, re.sub(r'\s+', ' ', b)[:110]))
    out('OK' if not stubs else 'FAIL', '8 заглушки среди тестов R74 (пустое тело или безусловный throw без проверки)', ', '.join(stubs) or 'нет')
    out('NOTE', '8b тесты R74 «успешный путь» без своей проверки: проходят, если вызванная функция инструкции не остановилась (функции fail-closed); не заглушки, но доказывают только отсутствие ложного СТОП', '%d: %s' % (len(pos), ' || '.join(pos)))
    # 9. Старые тесты: 7.3 (main) -> 9a70d48: число тестов, изменения ожиданий
    m73 = git(repo, 'rev-parse', 'origin/main').decode().strip()
    files = [l for l in git(repo, 'ls-tree', '--name-only', m73, 'ci/').decode().split() if re.match(r'ci/(win|isolation|fault|rev7\d*)_tests\.ps1$', l)]
    chg = []; cnt = []
    for f in files:
        a = wt_blocks(git(repo, 'show', '%s:%s' % (m73, f)).decode('utf-8-sig')); b = wt_blocks(git(repo, 'show', '%s:%s' % (BASE, f)).decode('utf-8-sig'))
        cnt.append('%s %d->%d' % (f.split('/')[1], len(a), len(b)))
        if len(b) < len(a): chg.append('%s: тестов меньше' % f)
        bi = {(x[5], x[1]): x for x in b}; bid = {}
        for x in b: bid.setdefault((x[5], x[0]), []).append(x)
        for x in a:
            y = bi.get((x[5], x[1])); ren = ''
            if not y:
                same_id = bid.get((x[5], x[0]), []) if x[5] != 'WT' else []
                if len(same_id) != 1: chg.append('%s %s «%s»: НЕТ в 9a70d48' % (f.split('/')[1], x[5], x[1][:70])); continue
                y = same_id[0]; ren = ' [название: «%s» -> «%s»]' % (x[1][:60], y[1][:60])
            if (y[3], y[4]) != (x[3], x[4]): chg.append('%s %s %s: ожидание %s «%s» -> %s «%s»%s' % (f.split('/')[1], x[5], x[0], x[3], x[4][:70], y[3], y[4][:70], ren))
            elif y[2] != x[2] or ren:
                import difflib
                d = [l.strip() for l in difflib.unified_diff(x[2].splitlines(), y[2].splitlines(), lineterm='', n=0) if l[:1] in '+-' and not l.startswith(('+++', '---'))]
                chg.append('%s %s %s: тело%s: %s' % (f.split('/')[1], x[5], x[0], ren, ' ## '.join(t[:120] for t in d[:2])))
    out('NOTE', '9 старые тесты 7.3 (%s) -> 7.4 (9a70d48): число WT по файлам' % m73[:7], '; '.join(cnt))
    out('NOTE', '9b изменения старых тестов 7.3 -> 7.4 (review 7.4 называл только R72 A0, R72 X9, R73 R15): %d' % len(chg), '')
    for c in chg: print('    ' + c)
    # 10. Defender по сводкам
    for d, s, br, osn, mode in RUNS:
        meta = re.search(r'(?m)^R74 DATA \| RUN \| (.*)$', open(os.path.join(pkg, d, s), encoding='utf-8-sig').read()).group(1)
        dfd = re.search(r'Defender realtime (\S+)', meta).group(1)
        out('NOTE', '10 Defender %s %s' % (osn, mode), 'realtime %s' % dfd)
    print('ИТОГ АУДИТА: OK %d, FAIL %d, NOTE %d' % (res['OK'], res['FAIL'], res['NOTE']))
    return 0 if res['FAIL'] == 0 else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1], sys.argv[2]))
