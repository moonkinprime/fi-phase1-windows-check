#!/usr/bin/env python3
"""Строгая сверка прогонов, редакция 7.4.2 (не часть инструкции, только стандартная библиотека).

Закрывает замечания аудитора к 7.4.1:
  AUDIT-001  условия среды из строки «R741 DATA | RUN» теперь влияют на результат: ОС и её тип, PowerShell 5.1,
             Defender (realtime, on-access, служба), исключения Defender (у администратора ровно «[]»; обычный
             пользователь их видеть не может, тогда «[]» обязано быть у администратора того же прогона GitHub);
  AUDIT-002  ровно одна сводка на каждую обязательную пару (ОС, права); дубли и неизвестные пары = FAIL;
  AUDIT-003  паспорт прогона обязателен; commit = ожидаемый (полные 40 знаков); workflow соответствует ОС;
             job = права; (run, attempt, job) не повторяются; attempt — число; SHA-256 каждой сводки обязан
             совпасть со строкой эталонного списка (--sums, формат sha256sum), и источник этой строки обязан быть
             веткой результатов того же прогона (workflow, number, attempt, job из паспорта). Эталон для 7.4.1 строится из веток
             результатов, которые записали сами задания GitHub (results-<n>-1-*, win11-<n>-1-*), а не из пакета.

  python -I check_runs742.py <корень репозитория> <ожидаемый commit, 40 знаков> --sums <эталон> <summary.txt> [...]
      каждая сводка ищется в эталоне по SHA-256 и по имени «метка:путь» (метка = ветка результатов), см. ci/sums_from_git742.py

Сначала выполняется прежняя проверка check_manifest741.py runs (без изменений, её результат обязателен),
затем проверки 7.4.2. Код выхода 0 и строка «RUNS742 OK» только если сошлось всё.
"""
import hashlib, importlib.util, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
PREFIX = 'R741 DATA | RUN | '


def cm741():
    spec = importlib.util.spec_from_file_location('check_manifest741', os.path.join(HERE, 'check_manifest741.py'))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


def run_lines(path):
    """Все строки RUN сводки (обязана быть ровно одна)."""
    out = []
    with open(path, encoding='utf-8-sig', errors='strict') as f:
        for l in f:
            l = l.rstrip('\r\n')
            if l.startswith(PREFIX): out.append(l[len(PREFIX):])
    return out


def parse_meta(meta):
    """Строка RUN -> словарь полей. Отсутствующее поле = None (дальше это ошибка)."""
    parts = [p.strip() for p in meta.split(' | ')]
    d = {'os_name': None, 'os_build': None, 'product_type': None, 'ps': None, 'admin': None,
         'defender': {}, 'exclusions': None, 'passport': {}}
    for p in parts:
        m = re.match(r'^ОС (.+?) сборка (\d+) ProductType (\d+)$', p)
        if m: d['os_name'], d['os_build'], d['product_type'] = m.group(1), m.group(2), m.group(3); continue
        m = re.match(r'^PS (\S+)$', p)
        if m: d['ps'] = m.group(1); continue
        m = re.match(r'^администратор (True|False)$', p)
        if m: d['admin'] = m.group(1); continue
        if p.startswith('Defender '):
            for kv in p[len('Defender '):].split(', '):
                k, _, v = kv.rpartition(' ')
                if k: d['defender'][k] = v
            continue
        if p.startswith('исключения Defender '): d['exclusions'] = p[len('исключения Defender '):]; continue
        if p.startswith('commit '):
            for kv in p.split(' ; '):
                k, _, v = kv.partition(' ')
                if k in d['passport']: d['passport'][k] = None   # повтор ключа = испорченный паспорт
                else: d['passport'][k] = v
    return d


def gates(runs, expected_commit, req):
    """runs: [(путь, sha256, [строки RUN])]. Возвращает (список ошибок, таблица строк)."""
    errs, rows, seen_pair, seen_job = [], [], {}, {}
    admin_excl = {}   # (run, attempt) -> исключения у администратора (замечание аудитора к 7.4.2: не только run)
    parsed = []
    if not re.fullmatch(r'[0-9a-f]{40}', expected_commit or ''):
        errs.append('ожидаемый commit должен быть 40 шестнадцатеричных знаков')
    for path, sha, lines in runs:
        e = []
        if len(lines) != 1:
            errs.append('%s: строк «R741 DATA | RUN» %d, нужна ровно 1' % (path, len(lines))); parsed.append(None); continue
        d = parse_meta(lines[0]); pp = d['passport']
        osn = None
        for name, o in req['os'].items():
            if d['os_name'] and re.search(o['name_regex'], d['os_name']): osn = name
        mode = {'True': 'admin', 'False': 'nonadmin'}.get(d['admin'])
        if osn is None: e.append('ОС не из списка: %r' % d['os_name'])
        elif d['product_type'] != req['os'][osn]['product_type']: e.append('ProductType %r, нужен %s' % (d['product_type'], req['os'][osn]['product_type']))
        if mode is None: e.append('нет поля «администратор True/False»')
        if not d['ps'] or not re.search(req['ps_regex'], d['ps']): e.append('PowerShell %r, нужен 5.1' % d['ps'])
        for k, v in req['defender'].items():
            if d['defender'].get(k) != v: e.append('Defender %s = %r, нужно %s' % (k, d['defender'].get(k), v))
        for k in ('commit', 'workflow', 'run', 'attempt', 'number', 'job'):
            if not pp.get(k): e.append('паспорт: нет или повторено поле %s' % k)
        if pp.get('commit') and pp['commit'] != expected_commit: e.append('commit %s, ожидался %s' % (pp['commit'], expected_commit))
        if osn and pp.get('workflow') and pp['workflow'] != req['os'][osn]['workflow']: e.append('workflow %r не для %s' % (pp['workflow'], osn))
        if mode and pp.get('job') and pp['job'] != mode: e.append('job %r, а права %s' % (pp['job'], mode))
        if pp.get('run') and not re.fullmatch(r'\d+', pp['run']): e.append('run %r не число' % pp['run'])
        if pp.get('attempt') and not re.fullmatch(r'[1-9]\d*', pp['attempt']): e.append('attempt %r не число' % pp['attempt'])
        if pp.get('number') and not re.fullmatch(r'[1-9]\d*', pp['number']): e.append('number %r не число' % pp['number'])
        ex = d['exclusions']
        if ex is None: e.append('нет поля «исключения Defender»')
        elif mode == 'admin':
            if ex != req['exclusions_admin']: e.append('исключения Defender %s (нужно [])' % ex)
            elif pp.get('run') and pp.get('attempt'): admin_excl[(pp['run'], pp['attempt'])] = ex
        elif mode == 'nonadmin' and ex != req['exclusions_admin'] and not ex.startswith(req['exclusions_nonadmin_na_prefix']):
            e.append('исключения Defender %s' % ex)
        key = (pp.get('run'), pp.get('attempt'), pp.get('job'))
        if all(key):
            if key in seen_job: e.append('прогон run %s attempt %s job %s уже был в %s' % (key + (seen_job[key],)))
            else: seen_job[key] = path
        pair = (osn, mode)
        if osn and mode:
            if pair in seen_pair: e.append('пара %s %s уже была в %s (дубль)' % (osn, mode, seen_pair[pair]))
            else: seen_pair[pair] = path
            if {'os': osn, 'mode': mode} not in req['required']: e.append('пара %s %s не обязательная (лишняя)' % pair)
        parsed.append((path, sha, d, osn, mode, e))
    for item in parsed:
        if item is None: continue
        path, sha, d, osn, mode, e = item
        ex, run, att = d['exclusions'], d['passport'].get('run'), d['passport'].get('attempt')
        if mode == 'nonadmin' and ex is not None and ex.startswith(req['exclusions_nonadmin_na_prefix']) and admin_excl.get((run, att)) != req['exclusions_admin']:
            e.append('обычный пользователь не видит исключения, а у администратора прогона run %s attempt %s «[]» не подтверждено' % (run, att))
        rows.append((path, sha, osn or '?', mode or '?', d['ps'], d['defender'].get('realtime'), d['defender'].get('on-access'), ex,
                     d['passport'].get('commit'), d['passport'].get('workflow'), d['passport'].get('run'), d['passport'].get('job'), e))
        errs += ['%s: %s' % (path, x) for x in e]
    for r in req['required']:
        if (r['os'], r['mode']) not in seen_pair: errs.append('нет обязательного прогона %s %s' % (r['os'], r['mode']))
    return errs, rows


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()


def check_sums(runs, sums, req):
    """Каждая сводка обязана быть в эталоне, и запись эталона обязана указывать на ветку результатов
    именно этого прогона: <префикс workflow>-<number>-<attempt>-<job>@<коммит ветки>:<путь>, где префикс,
    number, attempt и job берутся из паспорта сводки. Одна и та же сводка дважды = ошибка."""
    errs, used = [], {}
    for p, h, lines in runs:
        if h not in sums: errs.append('%s: SHA-256 %s нет в эталоне' % (p, h)); continue
        if h in used: errs.append('%s: та же сводка, что %s' % (p, used[h])); continue
        used[h] = p
        pp = parse_meta(lines[0])['passport'] if len(lines) == 1 else {}
        pref = req['source_branch_prefix'].get(pp.get('workflow') or '')
        want = '%s-%s-%s-%s' % (pref, pp.get('number'), pp.get('attempt'), pp.get('job')) if pref else None
        labels = sums[h]
        ok = [l for l in labels if want and re.fullmatch(re.escape(want) + r'@[0-9a-f]{40}:\S+', l)]
        if not ok:
            errs.append('%s: SHA-256 есть в эталоне, но источник %s не ветка этого прогона (ожидалась %s@<коммит>:<путь>)' % (p, ', '.join(labels), want or '?'))
    return errs


def load_sums(path):
    out = {}
    with open(path, encoding='utf-8') as f:
        for n, l in enumerate(f, 1):
            l = l.rstrip('\r\n')
            if not l: continue
            m = re.fullmatch(r'([0-9a-f]{64})  (\S.*)', l)
            if not m: raise SystemExit('эталон %s, строка %d: не формат sha256sum' % (path, n))
            out.setdefault(m.group(1), []).append(m.group(2))
    return out


def main(a):
    if len(a) < 5 or a[2] != '--sums': print(__doc__); return 2
    root, commit, sums_path, paths = a[0], a[1], a[3], a[4:]
    sums = load_sums(sums_path)
    with open(os.path.join(root, 'ci', 'runs742.json'), encoding='utf-8') as f: req = json.load(f)
    print('# Проверка 7.4.1 (check_manifest741.py runs, без изменений)\n')
    base = cm741().cmd_runs(root, paths)
    runs = [(p, sha256(p), run_lines(p)) for p in paths]
    errs, rows = gates(runs, commit, req)
    errs += check_sums(runs, sums, req)
    print('\n# Проверки 7.4.2 (AUDIT-001..003)\n')
    print('ожидаемый commit: %s' % commit)
    print('эталон SHA-256: %s (SHA-256 самого эталона %s)\n' % (sums_path, sha256(sums_path)))
    print('| файл | SHA-256 | ОС | права | PS | realtime | on-access | исключения | commit | workflow | run | job | ошибок |')
    print('|---|---|---|---|---|---|---|---|---|---|---|---|---|')
    for r in rows: print('| ' + ' | '.join(str(x) for x in r[:-1]) + ' | %d |' % len(r[-1]))
    for p, h, _ in runs: print('эталон для %s: %s' % (p, ', '.join(sums.get(h, ['НЕТ']))))
    for x in errs: print('ОШИБКА 7.4.2: ' + x)
    ok = base == 0 and not errs
    print('\nRUNS742 ' + ('OK' if ok else 'FAIL (проверка 7.4.1: %s; ошибок 7.4.2: %d)' % ('OK' if base == 0 else 'FAIL', len(errs))))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
