#!/usr/bin/env python3
"""Inspect Git-visible files, the index and reachable history without printing secret values."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
MAX_SIZE = 512 * 1024
PATTERNS = {
    'private key header': rb'-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----',
    'Antelope private key': rb'PVT_[A-Z0-9]+_[A-Za-z0-9_+/=-]{25,}',
    'WIF or wallet password': rb'(?<![A-Za-z0-9])(?:PW)?(?:5[HJK][1-9A-HJ-NP-Za-km-z]{49}|[KL][1-9A-HJ-NP-Za-km-z]{51})(?![A-Za-z0-9])',
    'access token': rb'(?:github_pat_|gh[pousr]_|glpat-|sk-[a-zA-Z0-9_-]{8}|xox[baprs]-)[a-zA-Z0-9_-]{16,}',
    'cloud access key': rb'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b',
    'credential in URL': rb'https?://[^/\s@]+:[^/\s@]+@',
    'bearer token': rb'(?i)\bBearer[ \t]+[a-z0-9._~+/=-]{20,}',
    'credential literal': rb'''(?i)\b(?:password|passwd|api[_-]?key|access[_-]?token|secret[_-]?key|private[_-]?key|mnemonic)\b["']?\s*[:=]\s*["'][^"'\r\n]{8,}["']''',
    'machine-specific path': rb'''(?:/(?:home|Users|tmp|private/tmp|root|opt|var/tmp)/[a-zA-Z0-9_.-]+|[A-Za-z]:\\Users\\|~[/]code/)''',
}


def git(*args, data=None):
    return subprocess.check_output(['git', *args], cwd=ROOT, input=data)


def entries(data):
    for entry in data.split(b'\0'):
        if entry:
            meta, path = entry.split(b'\t', 1)
            mode, kind, oid = meta.split()
            # ls-files --stage uses 'mode oid stage', ls-tree uses 'mode type oid'.
            yield mode, oid if kind in (b'blob', b'commit') else kind, path


def inspect(target, data):
    if b'\0' in data:
        return [f'{target}: binary content']
    findings = []
    for name, pattern in PATTERNS.items():
        for match in re.finditer(pattern, data):
            line = data.count(b'\n', 0, match.start()) + 1
            findings.append(f'{target}:{line}: {name}')
    return findings


def outgoing_commits():
    # Git can push an object by ID even when it has no local branch.
    for line in sys.stdin.buffer:
        _, oid, _, _ = line.split()
        if not re.fullmatch(rb'[0-9a-f]{40}|[0-9a-f]{64}', oid):
            sys.exit('Invalid pre-push object ID.')
        if oid.strip(b'0'):
            if git('cat-file', '-t', oid).strip() == b'tag':
                if inspect('outgoing tag', git('cat-file', 'tag', oid)):
                    sys.exit('Review the outgoing tag for sensitive data.')
            yield git('rev-parse', '--verify', oid + b'^{commit}').strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pre-push', action='store_true', help='Read outgoing refs from Git on stdin')
    args = parser.parse_args()
    if not (ROOT / '.git').exists():
        sys.exit('Initialize this test repository with git init -b main before scanning.')
    if Path(os.fsdecode(git('rev-parse', '--show-toplevel').strip())).resolve() != ROOT:
        sys.exit('The test directory must be the root of its own Git repository.')
    names = set()
    seen = set()
    problems = []

    def check_blob(mode, oid, path):
        names.add(path)
        if mode not in (b'100644', b'100755'):
            problems.append(f'{os.fsdecode(path)}: symlink, submodule or non-regular file')
            return
        if oid in seen:
            return
        seen.add(oid)
        label = f'{os.fsdecode(path)} [{oid[:10].decode()}]'
        if int(git('cat-file', '-s', oid)) > MAX_SIZE:
            problems.append(f'{label}: oversized file')
        else:
            problems.extend(inspect(label, git('cat-file', 'blob', oid)))

    for row in entries(git('ls-files', '--stage', '-z')):
        check_blob(*row)
    tips = list(outgoing_commits()) if args.pre_push else []
    commits = git('rev-list', '--all', *tips).splitlines()
    for commit in commits:
        problems.extend(inspect('commit ' + commit[:10].decode(), git('show', '-s', '--format=%B', commit)))
        for row in entries(git('ls-tree', '-rz', commit)):
            check_blob(*row)

    paths = git('ls-files', '-z', '--cached', '--others', '--exclude-standard').split(b'\0')
    for path in filter(None, paths):
        names.add(path)
        relative = os.fsdecode(path)
        file = ROOT / relative
        if file.is_symlink():
            problems.append(f'{relative}: symlink')
        elif file.exists():
            if not file.is_file() or file.stat().st_size > MAX_SIZE:
                problems.append(f'{relative}: oversized or non-regular file')
            else:
                problems.extend(inspect(relative, file.read_bytes()))

    if not names:
        sys.exit('No files to check.')
    # Also catch previously tracked files or files force-added through .gitignore.
    result = subprocess.run(['git', 'check-ignore', '--no-index', '-z', '--stdin'], cwd=ROOT,
                            input=b'\0'.join(sorted(names)) + b'\0', stdout=subprocess.PIPE)
    if result.returncode not in (0, 1):
        sys.exit('git check-ignore failed.')
    problems.extend(f'{os.fsdecode(p)}: ignored file in index or history'
                    for p in result.stdout.split(b'\0') if p)
    if problems:
        for problem in sorted(set(problems)):
            print(problem, file=sys.stderr)
        sys.exit('Review the flagged files before publishing. Matched values are not printed.')
    print(f'PASS: {len(names)} paths, {len(seen)} Git blobs, {len(commits)} commits checked.')


if __name__ == '__main__':
    main()
