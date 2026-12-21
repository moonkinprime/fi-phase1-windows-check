#!/usr/bin/env python3
"""Тесты check_runs742.gates (редакция 7.4.2): каждое нарушение по отдельности даёт свою ошибку (проверяется её текст), исходный набор — ни одной.

  python -I test_check_runs742.py            (только стандартная библиотека, без Windows)

Строки RUN собраны по образцу настоящих сводок 7.4.1 (Win11 №15, Server №47).
"""
import importlib.util, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('check_runs742', os.path.join(HERE, 'check_runs742.py'))
cr = importlib.util.module_from_spec(spec); spec.loader.exec_module(cr)
REQ = json.load(open(os.path.join(HERE, 'runs742.json'), encoding='utf-8'))
C = '113a6d92bc57fd0448c31b6c1f49efab97dd4f66'
NA = '[N/A: Must be an administrator to view exclusions]'


def line(os_='w11', admin=True, ps='5.1.26100.9444', rt='True', oa='True', svc='True', ex=None, commit=C, wf=None, run=None, job=None, attempt='1', extra=''):
    w = os_ == 'w11'
    name = 'Microsoft Windows 11 Enterprise Evaluation 10.0.26300 сборка 26300 ProductType 1' if w else 'Microsoft Windows Server 2025 Datacenter 10.0.26100 сборка 26100 ProductType 3'
    ex = ex if ex is not None else ('[]' if admin else NA)
    wf = wf or ('win11' if w else 'windows-check'); run = run or ('50768082854' if w else '50768071026'); job = job or ('admin' if admin else 'nonadmin')
    return ('ОС %s | PS %s | администратор %s | Defender realtime %s, on-access %s, IOAV True, служба %s, режим Normal | исключения Defender %s | '
            'commit %s ; workflow %s ; run %s ; attempt %s ; number 1 ; job %s%s ; os x') % (name, ps, admin, rt, oa, svc, ex, commit, wf, run, attempt, job, extra)


def good():
    return [('w11a', 's', [line('w11', True)]), ('w11n', 's', [line('w11', False)]),
            ('srva', 's', [line('srv', True)]), ('srvn', 's', [line('srv', False)])]


def with_(i, l): r = good(); r[i] = (r[i][0], 's', l); return r


CASES = [   # (имя, прогоны, ожидаемый commit, обязательные фрагменты ошибок; [] = ошибок быть не должно)
    ('CTRL-OK', good(), C, []),
    ('A1-defender-realtime-off', with_(0, [line('w11', True, rt='False')]), C, ['Defender realtime']),
    ('A1-defender-onaccess-off', with_(2, [line('srv', True, oa='False')]), C, ['Defender on-access']),
    ('A1-defender-service-off', with_(1, [line('w11', False, svc='False')]), C, ['Defender служба']),
    ('A1-defender-field-missing', with_(0, [line('w11', True).replace('Defender realtime True, ', 'Defender ')]), C, ['Defender realtime = None']),
    ('A1-ps7', with_(2, [line('srv', True, ps='7.5.4')]), C, ['PowerShell']),
    ('A1-ps-missing', with_(3, [line('srv', False).replace('PS 5.1.26100.9444 | ', '')]), C, ['PowerShell None']),
    ('A1-exclusions-admin', with_(0, [line('w11', True, ex="['C:\\']")]), C, ['(нужно [])', 'не подтверждено']),
    ('A1-exclusions-nonadmin-real', with_(1, [line('w11', False, ex="['D:\\']")]), C, ['w11n: исключения Defender']),
    ('A1-nonadmin-NA-admin-unconfirmed', with_(0, [line('w11', True, run='1')]), C, ['не подтверждено']),
    ('A1-os-unknown', with_(0, [line('w11', True).replace('Windows 11 Enterprise', 'Windows 10 Pro')]), C, ['ОС не из списка', 'нет обязательного прогона Windows 11 admin']),
    ('A1-producttype', with_(2, [line('srv', True).replace('ProductType 3', 'ProductType 1')]), C, ['ProductType']),
    ('A2-duplicate-pair', good() + [('dup', 's', [line('w11', True, run='999')])], C, ['(дубль)']),
    ('A2-missing-pair', good()[:3], C, ['нет обязательного прогона Windows Server 2025 nonadmin']),
    ('A2-duplicate-replaces', [good()[0], good()[0], good()[2], good()[3]], C, ['(дубль)', 'уже был', 'нет обязательного прогона Windows 11 nonadmin']),
    ('A2-two-run-lines', with_(0, [line('w11', True), line('w11', True)]), C, ['строк «R741 DATA | RUN» 2']),
    ('A2-no-run-line', with_(3, []), C, ['строк «R741 DATA | RUN» 0', 'нет обязательного прогона Windows Server 2025 nonadmin']),
    ('A3-wrong-commit', with_(0, [line('w11', True, commit='0' * 40)]), C, ['ожидался ' + C]),
    ('A3-short-commit', with_(1, [line('w11', False, commit='113a6d9')]), C, ['commit 113a6d9, ожидался']),
    ('A3-expected-not-40', good(), '113a6d9', ['40 шестнадцатеричных']),
    ('A3-no-passport', with_(2, [line('srv', True).split(' | commit ')[0]]), C, ['поле commit', 'поле run', 'поле job']),
    ('A3-workflow-mismatch', with_(2, [line('srv', True, wf='win11')]), C, ['workflow']),
    ('A3-job-mismatch', with_(0, [line('w11', True, job='nonadmin')]), C, ['job \'nonadmin\', а права admin']),
    ('A3-same-run-job-twice', good() + [('again', 's', [line('srv', False)])], C, ['уже был', '(дубль)']),
    ('A3-passport-key-repeated', with_(0, [line('w11', True, extra=' ; commit ' + C)]), C, ['поле commit']),
    # после перепроверки аудитором (7.4.2, REOPENED AUDIT-001/003):
    ('A1-admin-other-attempt', with_(0, [line('w11', True, attempt='2')]), C, ['attempt 1 «[]» не подтверждено']),
    ('A3-attempt-not-number', with_(2, [line('srv', True, attempt='x')]), C, ['attempt \'x\' не число']),
    ('A3-attempt-zero', with_(3, [line('srv', False, attempt='0')]), C, ['attempt \'0\' не число']),
    ('A3-number-missing', with_(1, [line('w11', False).replace(' ; number 1', '')]), C, ['поле number']),
]

def rl(os_, admin, **k): return [line(os_, admin, **k)]
LA, LB = 'a' * 64, 'b' * 64
SUMS = {LA: ['win11-1-1-admin@' + 'c' * 40 + ':results/summary.txt'], LB: ['results-1-1-nonadmin@' + 'd' * 40 + ':results/nonadmin/summary.txt']}
SUM_CASES = [   # (имя, [(путь, sha, строки RUN)], обязательные фрагменты ошибок[, свой эталон]); number в line() = 1
    ('S-CTRL-OK', [('p1', LA, rl('w11', True)), ('p2', LB, rl('srv', False))], []),
    ('S-not-in-reference', [('p1', LA, rl('w11', True)), ('p2', 'e' * 64, rl('srv', False))], ['p2: SHA-256 ' + 'e' * 64 + ' нет в эталоне']),
    ('S-same-summary-twice', [('p1', LA, rl('w11', True)), ('p2', LA, rl('w11', True))], ['p2: та же сводка, что p1']),
    # после второй перепроверки (AUDIT-003): хеш есть, но запись эталона от другого прогона
    ('S-source-other-job', [('p1', LB, rl('srv', True))], ['не ветка этого прогона (ожидалась results-1-1-admin']),
    ('S-source-other-workflow', [('p1', LA, rl('srv', True))], ['не ветка этого прогона (ожидалась results-1-1-admin']),
    ('S-source-other-attempt', [('p1', LA, rl('w11', True, attempt='2'))], ['ожидалась win11-1-2-admin']),
    ('S-source-label-garbage', [('p1', 'f' * 64, rl('w11', True))], ['не ветка этого прогона'], {'f' * 64: ['win11-1-1-admin']}),   # без @коммит:путь
]


def main():
    bad = 0
    for name, runs, commit, want in CASES:
        errs, _ = cr.gates(runs, commit, REQ)
        miss = [w for w in want if not any(w in e for e in errs)]
        ok = (not errs) if not want else (not miss)
        print('%s | %s | ожидалось: %s | ошибок %d%s' % ('PASS' if ok else 'FAIL', name, 'без ошибок' if not want else ', '.join(want), len(errs),
              ('' if ok else ' | нет: ' + ', '.join(miss) + ' | есть: ' + ' ; '.join(errs))))
        if not ok: bad += 1
    for name, runs, want, *own in SUM_CASES:
        errs = cr.check_sums(runs, own[0] if own else SUMS, REQ)
        miss = [w for w in want if not any(w in e for e in errs)]
        ok = (not errs) if not want else (not miss)
        print('%s | %s | ожидалось: %s | ошибок %d%s' % ('PASS' if ok else 'FAIL', name, 'без ошибок' if not want else ', '.join(want), len(errs),
              ('' if ok else ' | нет: ' + ', '.join(miss) + ' | есть: ' + ' ; '.join(errs))))
        if not ok: bad += 1
    n = len(CASES) + len(SUM_CASES)
    print('ТЕСТЫ check_runs742: %d из %d PASS' % (n - bad, n))
    return 0 if bad == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
