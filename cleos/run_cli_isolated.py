#!/usr/bin/env python3
"""Run the unchanged CLI assertions with isolated ports and test files."""

from pathlib import Path
import argparse
import datetime
import difflib
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys


def reserve_port(preferred=None):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(('127.0.0.1', preferred or 0))
    return listener


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, default=os.environ.get('SPRING_BUILD'),
                        required=not os.environ.get('SPRING_BUILD'))
    parser.add_argument('--output', type=Path, default=Path(__file__).resolve().parent / 'runs')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Assertions must be enabled')
    base = args.output.expanduser().resolve()
    base.mkdir(parents=True, exist_ok=True)
    build = args.build.expanduser().resolve()
    source = build / 'tests/cli_test.py'
    run = base / ('cli-isolated-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    run.mkdir()
    (run / 'programs').symlink_to(build / 'programs', target_is_directory=True)
    contracts = run / 'unittests/contracts'
    contracts.mkdir(parents=True)
    for name in ('eosio.token', 'eosio.system'):
        shutil.copytree(build / 'unittests/contracts' / name, contracts / name)

    reserved = {name: reserve_port() for name in ('http', 'p2p', 'unavailable')}
    for candidate in range(9200, 9300):
        try:
            reserved['wallet'] = reserve_port(candidate)
            break
        except OSError:
            continue
    assert 'wallet' in reserved
    ports = {name: listener.getsockname()[1] for name, listener in reserved.items()}
    original = source.read_text()
    body = original
    changes = [
        ('set(range(8888, 8889))', '{' + str(ports['http']) + '}'),
        ('nodeos test port 8888', 'nodeos test port ' + str(ports['http'])),
        ('WalletMgr(True)', f"WalletMgr(True, nodeosPort={ports['http']}, port={ports['wallet']}, host='127.0.0.1')"),
        ("Node('localhost', 8888,", f"Node('127.0.0.1', {ports['http']},"),
        ('--max-transaction-time=-1 ', f"--max-transaction-time=-1 --http-server-address=127.0.0.1:{ports['http']} --p2p-listen-endpoint=127.0.0.1:{ports['p2p']} "),
        ('http://127.0.0.1:12345', f"http://127.0.0.1:{ports['unavailable']}"),
        ("'./programs/cleos/cleos',", f"'./programs/cleos/cleos', '--wallet-url', 'http://127.0.0.1:{ports['wallet']}',"),
    ]
    for old, new in changes:
        assert old in body, old
        body = body.replace(old, new)
    # TestHarness may be a source-tree symlink. Pin only executable locations.
    harness_import = 'from TestHarness import Account, Node, ReturnType, Utils, WalletMgr'
    assert harness_import in body
    body = body.replace(harness_import, harness_import + '\n' + '\n'.join(
        f"Utils.{name} = {str(build / 'programs' / program / program)!r}"
        for name, program in [('EosClientPath', 'cleos'), ('EosServerPath', 'nodeos'), ('EosWalletPath', 'keosd')]
    ))
    isolated = run / 'cli_test_isolated.py'
    isolated.write_text(body)
    (run / 'isolation.diff').write_text(''.join(difflib.unified_diff(
        original.splitlines(True), body.splitlines(True),
        fromfile=str(source), tofile=str(isolated))))
    assert original.count('assert(') == body.count('assert(')
    environment = os.environ.copy()
    environment['PYTHONPATH'] = str(build / 'tests')
    environment['PYTHONDONTWRITEBYTECODE'] = '1'
    command = [sys.executable, str(isolated)]
    metadata = {
        'source': str(source), 'source_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
        'isolated_sha256': hashlib.sha256(isolated.read_bytes()).hexdigest(),
        'command': command, 'cwd': str(run), 'PYTHONPATH': environment['PYTHONPATH'], 'ports': ports,
        'assertion_expressions_retained': original.count('assert('),
        'binaries': {program: hashlib.sha256((build / 'programs' / program / program).read_bytes()).hexdigest()
                     for program in ('nodeos', 'cleos', 'keosd')},
        'started_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    (run / 'manifest.json').write_text(json.dumps(metadata, indent=2) + '\n')
    for listener in reserved.values():
        listener.close()
    print(json.dumps({'run': str(run), 'ports': ports}), flush=True)
    with (run / 'cli-tests.log').open('w') as output:
        process = subprocess.Popen(command, cwd=run, env=environment, stdout=output, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        try:
            code = process.wait(timeout=240)
        except subprocess.TimeoutExpired:
            code = 124
        finally:
            if process.poll() is None or code != 0:
                # This group was created only for this test, never for existing nodeos processes.
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
    metadata['exit_code'] = code
    metadata['finished_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    metadata['source_unchanged'] = hashlib.sha256(source.read_bytes()).hexdigest() == metadata['source_sha256']
    metadata['log_sha256'] = hashlib.sha256((run / 'cli-tests.log').read_bytes()).hexdigest()
    (run / 'manifest.json').write_text(json.dumps(metadata, indent=2) + '\n')
    (base / 'cli-isolated-latest.json').write_text(json.dumps({'run': str(run), 'exit_code': code}, indent=2) + '\n')
    print(json.dumps({'run': str(run), 'exit_code': code, 'source_unchanged': metadata['source_unchanged']}), flush=True)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
