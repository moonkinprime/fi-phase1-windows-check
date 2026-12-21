#!/usr/bin/env python3
"""Эталон SHA-256 сводок из веток результатов, которые записали сами задания GitHub (редакция 7.4.2).

  python -I sums_from_git742.py <git-репозиторий> <ветка:путь> [<ветка:путь> ...]  > эталон.txt

Каждая строка: «<sha256>  <ветка>@<коммит ветки>:<путь>». Ветки нужно предварительно получить (git fetch origin <ветка>).
Читает объекты git напрямую (git cat-file), рабочую копию не трогает.
"""
import hashlib, subprocess, sys

sys.dont_write_bytecode = True


def main(a):
    if len(a) < 2: print(__doc__); return 2
    repo = a[0]
    for spec in a[1:]:
        br, _, path = spec.partition(':')
        ref = subprocess.run(['git', '-C', repo, 'rev-parse', '--verify', 'refs/remotes/origin/' + br + '^{commit}'],
                             capture_output=True, text=True, check=True).stdout.strip()
        blob = subprocess.run(['git', '-C', repo, 'cat-file', 'blob', ref + ':' + path], capture_output=True, check=True).stdout
        print('%s  %s@%s:%s' % (hashlib.sha256(blob).hexdigest(), br, ref, path))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
