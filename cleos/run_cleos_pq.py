#!/usr/bin/env python3
"""Validate cleos PQ signing against isolated real nodeos and keosd processes."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import traceback
import urllib.error
import urllib.request


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class Test:
    def __init__(self, args):
        self.args = args
        self.run = args.output / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
        self.run.mkdir(parents=True)
        self.private = self.run / 'private'
        self.private.mkdir(mode=0o700)
        self.wallet_dir = self.private / 'wallet'
        self.wallet_dir.mkdir()
        self.sock = self.private / 'wallet.sock'
        # Unix-domain paths have a small platform-specific length limit.
        assert len(str(self.sock)) < 104
        self.url = f'http://127.0.0.1:{free_port()}'
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.secrets = []
        self.processes = {}
        self.sequence = 0
        self.result = {'cases': [], 'transactions': [], 'run_directory': str(self.run),
                       'framework': 'Real nodeos + keosd, cleos commands, Python standard library',
                       'binaries': {}, 'process_exit_codes': []}
        for program in ('nodeos', 'keosd', 'cleos'):
            path = args.build / 'programs' / program / program
            self.result['binaries'][program] = {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
        if args.legacy_keosd:
            self.result['binaries']['legacy_keosd'] = {
                'path': str(args.legacy_keosd), 'sha256': hashlib.sha256(args.legacy_keosd.read_bytes()).hexdigest()}

    def save(self, name, value):
        (self.run / name).write_text(json.dumps(value, indent=2) + '\n')

    def check(self, label, value, **details):
        self.result['cases'].append({'name': label, 'passed': bool(value), **details})
        self.save('results.json', self.result)
        print(('PASS ' if value else 'FAIL ') + label, flush=True)
        assert value, label

    def redact(self, text):
        for secret in self.secrets:
            text = text.replace(secret, '[REDACTED]')
        return re.sub(r'PVT_[A-Z0-9]+_[1-9A-HJ-NP-Za-km-z]+|\b(?:PW)?5[HJK][1-9A-HJ-NP-Za-km-z]{49}\b',
                      '[REDACTED PRIVATE KEY]', text)

    def cli(self, args, stdin=None, success=True, sensitive=False):
        command = [str(self.args.build / 'programs/cleos/cleos'), '--url', self.url,
                   '--wallet-url', 'unix://' + str(self.sock), '--no-auto-keosd'] + [str(a) for a in args]
        completed = subprocess.run(command, input=stdin, text=True, capture_output=True, timeout=40)
        self.sequence += 1
        self.save(f'cleos-{self.sequence:03}.json', {
            'command': [self.redact(arg) for arg in command], 'exit_code': completed.returncode,
            'stdin': '[not recorded]' if stdin is not None else None,
            'stdout': '[sensitive output omitted]' if sensitive else self.redact(completed.stdout),
            'stderr': '[sensitive output omitted]' if sensitive else self.redact(completed.stderr)})
        if success:
            detail = '[sensitive output omitted]' if sensitive else self.redact(completed.stderr)[-1000:]
            assert completed.returncode == 0, f'cleos command {self.sequence} failed: {detail}'
        return completed

    def cli_json(self, args, **kwargs):
        return json.loads(self.cli(args, **kwargs).stdout)

    def rpc(self, route, body=None):
        request = urllib.request.Request(self.url + '/v1/' + route,
                                        data=json.dumps(body or {}).encode(),
                                        headers={'Content-Type': 'application/json'})
        with self.http.open(request, timeout=10) as response:
            return json.load(response)

    def wait(self, condition, timeout=60):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for process, _ in self.processes.values():
                assert process.poll() is None, 'A test process exited unexpectedly'
            try:
                value = condition()
                if value:
                    return value
            except (urllib.error.URLError, ConnectionError, FileNotFoundError):
                pass
            time.sleep(0.2)
        raise AssertionError('Timed out waiting for test condition')

    def start(self, name, arguments, binary=None):
        log = (self.run / f'{name}-{self.sequence}.log').open('w')
        process = subprocess.Popen([str(binary or self.args.build / 'programs' / name / name)] + arguments,
                                   cwd=self.run, stdout=log, stderr=subprocess.STDOUT)
        self.processes[name] = (process, log)

    def stop(self, name):
        if name not in self.processes:
            return
        process, log = self.processes.pop(name)
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=25)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        log.close()
        self.result['process_exit_codes'].append({'program': name, 'exit_code': process.returncode})
        self.check(name + ' exits cleanly', process.returncode == 0)

    def start_wallet(self, binary=None):
        assert 'keosd' not in self.processes
        self.sock.unlink(missing_ok=True)
        config = self.private / 'keosd-config'
        config.mkdir(exist_ok=True)
        (config / 'config.ini').write_text('')
        self.start('keosd', ['--config-dir', str(config), '--data-dir', str(self.private / 'keosd-data'),
                            '--wallet-dir', str(self.wallet_dir), '--unix-socket-path', str(self.sock),
                            '--http-server-address', ''], binary=binary)
        self.wait(lambda: self.sock.exists())
        self.wait(lambda: self.cli(['wallet', 'list'], success=False).returncode == 0)

    def generate(self, kind):
        response = self.cli(['create', 'key', '--type', kind, '--to-console'], sensitive=True)
        secret = re.search(r'Private key: (\S+)', response.stdout).group(1)
        public = re.search(r'Public key: (\S+)', response.stdout).group(1)
        self.secrets.append(secret)
        return secret, public

    def import_key(self, secret):
        self.cli(['wallet', 'import', '-n', 'pq', '--private-key'], stdin=secret + '\n')

    def unlock(self):
        self.cli(['wallet', 'unlock', '-n', 'pq', '--password'], stdin=self.password + '\n')

    def permission(self, permission, public, actor='pqcleos', authorization=None, extra=()):
        return ['set', 'account', 'permission', actor, permission, public,
                'owner' if permission == 'active' else 'active', '-p', authorization or actor + '@active',
                '-j', '--expiration', '120'] + list(extra)

    def record_transaction(self, label, response, pq=True):
        trx_id = response['transaction_id']
        block_num = response['processed']['block_num']
        self.wait(lambda: self.rpc('chain/get_info')['last_irreversible_block_num'] >= block_num)
        block = self.rpc('chain/get_block', {'block_num_or_id': str(block_num)})
        transaction = next(item['trx'] for item in block['transactions']
                           if isinstance(item['trx'], dict) and item['trx']['id'] == trx_id)
        if pq:
            self.check(label + ': exactly one PQ signature', len(transaction['signatures']) == 1 and
                       transaction['signatures'][0].startswith('SIG_MLDSA87_'))
        self.check(label + ': irreversible and producer signature K1', block['producer_signature'].startswith('SIG_K1_'))
        self.result['transactions'].append({'label': label, 'id': trx_id, 'block_num': block_num,
                                            'pq_only': pq, 'signatures': transaction['signatures']})
        self.save('results.json', self.result)

    def signed_file(self, unsigned, secret=None, public=None, suffix='signed'):
        source = self.run / (suffix + '-unsigned.json')
        source.write_text(json.dumps(unsigned))
        args = ['sign', source, '--chain-id', self.chain_id]
        if public:
            args += ['--public-key', public]
        signed = self.cli_json(args, stdin=None if public else secret + '\n')
        path = self.run / (suffix + '.json')
        path.write_text(json.dumps(signed))
        return path, signed

    def run_suite(self):
        bootstrap_private, bootstrap_public = self.generate('K1')
        pq_private, pq_public = self.generate('MLDSA87')
        owner_private, owner_public = self.generate('MLDSA87')
        self.check('cleos generates random PQ keys', pq_public != owner_public and pq_private.startswith('PVT_MLDSA87_'))
        self.save('public-keys.json', {'bootstrap': bootstrap_public, 'active': pq_public, 'owner': owner_public})
        self.start_wallet(self.args.legacy_keosd)
        password_file = self.private / 'password.txt'
        self.cli(['wallet', 'create', '-n', 'pq', '--file', password_file])
        self.password = password_file.read_text().strip()
        self.secrets.append(self.password)
        self.import_key(bootstrap_private)
        if self.args.legacy_keosd:
            legacy_r1_private, legacy_r1_public = self.generate('R1')
            self.import_key(legacy_r1_private)
            self.cli(['wallet', 'lock', '-n', 'pq'])
            self.stop('keosd')
            self.start_wallet()
            self.cli(['wallet', 'open', '-n', 'pq'])
            self.unlock()
            self.check('new keosd reads K1/R1 wallet written by old binary',
                       {bootstrap_public, legacy_r1_public}.issubset(self.cli_json(['wallet', 'keys'])))
        for private in (pq_private, owner_private):
            self.import_key(private)
        keys = self.cli_json(['wallet', 'keys'])
        self.check('wallet imports and lists PQ keys', pq_public in keys and owner_public in keys)
        generated = self.cli(['wallet', 'create_key', '-n', 'pq', 'MLDSA87']).stdout
        rotated_public = re.search(r'PUB_MLDSA87_[1-9A-HJ-NP-Za-km-z]+', generated).group(0)
        self.check('wallet creates a PQ key', rotated_public not in keys)
        self.cli(['wallet', 'lock', '-n', 'pq'])
        locked_keys = self.cli(['wallet', 'keys'], success=False)
        self.check('locked wallet refuses public key listing', locked_keys.returncode != 0)
        self.unlock()
        self.check('unlock restores PQ keys', rotated_public in self.cli_json(['wallet', 'keys']))

        config = self.private / 'node-config'
        config.mkdir()
        (config / 'config.ini').write_text('signature-provider = ' + bootstrap_public + '=KEY:' + bootstrap_private + '\n')
        genesis = self.run / 'genesis.json'
        genesis.write_text(json.dumps({'initial_timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S'),
                                       'initial_key': bootstrap_public}))
        self.peer_port = free_port()
        self.start('nodeos', ['--config-dir', str(config), '--data-dir', str(self.run / 'chain-data'),
                             '--genesis-json', str(genesis), '--http-server-address', self.url.removeprefix('http://'),
                             '--p2p-listen-endpoint', '127.0.0.1:' + str(self.peer_port),
                             '--plugin', 'eosio::chain_api_plugin', '--plugin', 'eosio::producer_api_plugin',
                             '--producer-name', 'eosio', '--enable-stale-production', '--wasm-runtime', 'eos-vm',
                             '--chain-state-db-size-mb', '256', '--chain-state-db-guard-size-mb', '16',
                             '--validation-mode', 'full', '--http-max-response-time-ms', '1000'])
        self.wait(lambda: self.rpc('chain/get_info')['last_irreversible_block_num'] >= 2)
        self.chain_id = self.rpc('chain/get_info')['chain_id']
        self.result['chain_id'] = self.chain_id
        features = self.rpc('producer/get_supported_protocol_features', {'exclude_disabled': False, 'exclude_unactivatable': False})
        feature_map = {item['value']: feature['feature_digest'] for feature in features
                       for item in feature['specification'] if item['name'] == 'builtin_feature_codename'}
        self.rpc('producer/schedule_protocol_feature_activations', {'protocol_features_to_activate': [feature_map['PREACTIVATE_FEATURE']]})
        def activated():
            return {item['feature_digest'] for item in self.rpc('chain/get_activated_protocol_features', {'limit': 100})['activated_protocol_features']}
        self.wait(lambda: feature_map['PREACTIVATE_FEATURE'] in activated())
        bios = self.args.source / 'libraries/testing/contracts/old_versions/v1.7.0-develop-preactivate_feature/eosio.bios'
        self.cli(['set', 'contract', 'eosio', bios, '-p', 'eosio@active', '-j'])
        for feature in ('WEBAUTHN_KEY', 'MLDSA87_AUTH'):
            if feature == 'MLDSA87_AUTH':
                rejected = self.cli(['create', 'account', 'eosio', 'pqbefore', owner_public, pq_public,
                                     '-p', 'eosio@active', '-j'], success=False)
                self.check('cleos PQ permission rejected before activation', rejected.returncode != 0 and
                           'Unactivated key type' in rejected.stderr + rejected.stdout)
                unsigned = self.cli_json(self.permission('pqbefore', bootstrap_public, actor='eosio',
                                                         extra=('--skip-sign', '--dont-broadcast')))
                premature, _ = self.signed_file(unsigned, secret=pq_private, suffix='before-activation')
                rejected = self.cli(['push', 'transaction', premature, '--skip-sign', '-j'], success=False)
                rejection = json.loads(rejected.stdout)['processed']
                self.check('cleos PQ signature rejected before activation',
                           rejection['except']['code'] == 3010016 and rejection.get('receipt') is None)
            self.cli(['push', 'action', 'eosio', 'activate', json.dumps({'feature_digest': feature_map[feature]}), '-p', 'eosio@active', '-j'])
            self.wait(lambda: feature_map[feature] in activated())
        self.check('only account authorization features activated', activated() == {feature_map[n] for n in ('PREACTIVATE_FEATURE', 'WEBAUTHN_KEY', 'MLDSA87_AUTH')})
        created = self.cli_json(['create', 'account', 'eosio', 'pqcleos', owner_public, pq_public, '-p', 'eosio@active', '-j'])
        self.record_transaction('bootstrap PQ account using K1', created, pq=False)
        response = self.cli_json(self.permission('pqfirst', pq_public))
        self.record_transaction('cleos automatic wallet signing', response)
        account = self.rpc('chain/get_account', {'account_name': 'pqcleos'})
        self.check('PQ transaction changes permission state', any(p['perm_name'] == 'pqfirst' for p in account['permissions']))

        unsigned = self.cli_json(self.permission('pqoffline', pq_public, extra=('--skip-sign', '--dont-broadcast')))
        offline_file, offline = self.signed_file(unsigned, secret=pq_private, suffix='offline')
        self.check('cleos offline sign emits PQ signature', len(offline['signatures']) == 1 and offline['signatures'][0].startswith('SIG_MLDSA87_'))
        self.record_transaction('cleos offline sign then push', self.cli_json(['push', 'transaction', offline_file, '--skip-sign', '-j']))
        from scope_checks import run_scope_checks
        run_scope_checks(self, bootstrap_private, bootstrap_public, pq_private, pq_public, offline['signatures'][0])
        unsigned = self.cli_json(self.permission('pqexplicit', pq_public, extra=('--skip-sign', '--dont-broadcast')))
        explicit_file, _ = self.signed_file(unsigned, public=pq_public, suffix='explicit')
        self.record_transaction('cleos sign with explicit public key', self.cli_json(['push', 'transaction', explicit_file, '--skip-sign', '-j']))
        chosen = self.cli_json(self.permission('pqchosen', pq_public, extra=('--skip-sign', '--dont-broadcast')))
        chosen_file = self.run / 'chosen-key-unsigned.json'
        chosen_file.write_text(json.dumps(chosen))
        self.record_transaction('cleos push with bare PQ sign-with key',
                                self.cli_json(['push', 'transaction', chosen_file, '--sign-with', pq_public, '-j']))

        self.cli(['wallet', 'lock', '-n', 'pq'])
        denied = self.cli(['sign', self.run / 'explicit-unsigned.json', '--chain-id', self.chain_id, '--public-key', pq_public], success=False)
        self.check('locked wallet cannot sign', denied.returncode != 0)
        self.unlock()
        self.stop('keosd')
        backup = self.private / 'backup.wallet'
        shutil.copy2(self.wallet_dir / 'pq.wallet', backup)
        self.wallet_dir = self.private / 'restored-wallet'
        self.wallet_dir.mkdir()
        shutil.copy2(backup, self.wallet_dir / 'pq.wallet')
        self.start_wallet()
        self.cli(['wallet', 'open', '-n', 'pq'])
        self.unlock()
        self.check('restored encrypted wallet contains PQ keys', {pq_public, owner_public, rotated_public}.issubset(self.cli_json(['wallet', 'keys'])))
        self.record_transaction('PQ signing after wallet backup restore', self.cli_json(self.permission('pqrestore', pq_public)))

        exported = self.cli(['wallet', 'private_keys', '-n', 'pq', '--password'], stdin=self.password + '\n', sensitive=True).stdout
        # Password prompting can precede the JSON output on stdout.
        exported_keys = json.loads(exported[exported.index('['):])
        rotated_private = next(secret for public, secret in exported_keys if public == rotated_public)
        self.secrets.append(rotated_private)
        self.check('wallet private key export preserves PQ seed encoding', dict(exported_keys)[pq_public] == pq_private and rotated_private.startswith('PVT_MLDSA87_'))
        self.record_transaction('PQ active key rotation', self.cli_json(self.permission('active', rotated_public, authorization='pqcleos@owner')))
        unsigned = self.cli_json(self.permission('pqnewkey', rotated_public, extra=('--skip-sign', '--dont-broadcast')))
        old_file, _ = self.signed_file(unsigned, secret=pq_private, suffix='old-key')
        rejected = self.cli(['push', 'transaction', old_file, '--skip-sign', '-j'], success=False)
        rejection = json.loads(rejected.stdout)['processed']
        self.check('old active key cannot authorize after rotation',
                   rejection['except']['code'] == 3090003 and rejection.get('receipt') is None)
        new_file, _ = self.signed_file(unsigned, secret=rotated_private, suffix='new-key')
        self.record_transaction('restored exported new key authorizes', self.cli_json(['push', 'transaction', new_file, '--skip-sign', '-j']))
        self.cli(['wallet', 'remove_key', '-n', 'pq', pq_public, '--password'], stdin=self.password + '\n')
        self.check('wallet removes retired PQ key', pq_public not in self.cli_json(['wallet', 'keys']))
        self.import_key(pq_private)
        self.check('wallet reimports a PQ seed backup', pq_public in self.cli_json(['wallet', 'keys']))
        malformed = self.cli(['wallet', 'import', '-n', 'pq', '--private-key'], stdin=pq_private[:-1] + '0\n', success=False)
        self.check('malformed private key rejected without disclosure', malformed.returncode != 0 and pq_private[:-1] not in malformed.stderr + malformed.stdout)
        self.result['final_info'] = self.rpc('chain/get_info')
        self.check('consensus remains legacy during CLI tests', feature_map['SAVANNA'] not in activated())

    def finish(self):
        errors = []
        for name in list(self.processes):
            try:
                self.stop(name)
            except Exception:
                errors.append(self.redact(traceback.format_exc()))
        try:
            # Keep useful public evidence, but remove local test private material.
            for log in self.run.glob('*.log'):
                body = log.read_text(errors='replace')
                redacted = self.redact(body)
                if body != redacted:
                    self.result.setdefault('redacted_logs', []).append(log.name)
                    log.write_text(redacted)
            self.check('service logs contain no test secrets', not self.result.get('redacted_logs'))
        except Exception:
            errors.append(self.redact(traceback.format_exc()))
        finally:
            try:
                shutil.rmtree(self.private)
                self.result['private_test_material_removed'] = True
            except Exception:
                errors.append(self.redact(traceback.format_exc()))
        if errors:
            self.result['cleanup_errors'] = errors
            self.result['status'] = 'failed'
        self.save('results.json', self.result)
        return not errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path, default=os.environ.get('SPRING_BUILD'),
                        required=not os.environ.get('SPRING_BUILD'))
    parser.add_argument('--source', type=Path, default=os.environ.get('SPRING_SOURCE'),
                        required=not os.environ.get('SPRING_SOURCE'))
    parser.add_argument('--legacy-keosd', type=Path)
    parser.add_argument('--output', type=Path, default=Path(tempfile.gettempdir()) / 'pq-cleos-runs')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Assertions must be enabled')
    for name in ('build', 'source', 'output', 'legacy_keosd'):
        path = getattr(args, name)
        if path is not None:
            setattr(args, name, path.expanduser().resolve())
    os.umask(0o077)
    test = Test(args)
    code = 0
    try:
        test.run_suite()
        test.result['status'] = 'passed'
    except Exception:
        code = 1
        test.result['status'] = 'failed'
        test.result['error'] = test.redact(traceback.format_exc())
        print(test.result['error'], flush=True)
    finally:
        if not test.finish():
            code = 1
    print('RESULTS ' + str(test.run / 'results.json'), flush=True)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
