#!/usr/bin/env python3
"""Check automatic and explicit key selection against a fresh local nodeos and keosd."""
import argparse
from datetime import datetime, timezone
from http.client import HTTPConnection
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import traceback
from urllib.error import HTTPError


PQ = ('MLDSA87', 'FALCON1024', 'MLDSA65', 'FALCON512')
ACTOR = 'walletdemo'
ALLOW_RETIRED = '--allow-retired-signature'


def build_test(helper):
    class SelectionTest(helper.Test):
        def setup(self):
            self.start_wallet()
            password = self.private / 'password'
            self.cli(['wallet', 'create', '-n', 'pq', '--file', password])
            self.secrets.append(password.read_text().strip())
            self.keys = {}
            self.signers = {}
            for algorithm in ('K1', 'R1', *PQ):
                secret, self.keys[algorithm] = self.generate(algorithm)
                self.import_key(secret)
                self.signers[algorithm] = secret
                if algorithm == 'K1':
                    producer = secret
            self.save('public-keys.json', self.keys)

            config = self.private / 'node-config'
            config.mkdir()
            (config / 'config.ini').write_text('signature-provider = ' + self.keys['K1'] + '=KEY:' + producer + '\n')
            self.save('genesis.json', {'initial_timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S'),
                                       'initial_key': self.keys['K1']})
            self.start('nodeos', ['--config-dir', str(config), '--data-dir', str(self.run / 'data'),
                                  '--genesis-json', str(self.run / 'genesis.json'),
                                  '--http-server-address', self.url.removeprefix('http://'),
                                  '--p2p-listen-endpoint', '127.0.0.1:' + str(helper.free_port()),
                                  '--plugin', 'eosio::chain_api_plugin', '--plugin', 'eosio::producer_api_plugin',
                                  '--producer-name', 'eosio', '--enable-stale-production', '--wasm-runtime', 'eos-vm',
                                  '--chain-state-db-size-mb', '128', '--chain-state-db-guard-size-mb', '16',
                                  '--chain-threads', '1', '--vote-threads', '1', '--net-threads', '1', '--http-threads', '1',
                                  '--validation-mode', 'full', '--http-max-response-time-ms', '1000',
                                  '--resource-monitor-space-absolute-gb', '20'])
            self.wait(lambda: self.rpc('chain/get_info')['last_irreversible_block_num'] >= 2)
            self.chain_id = self.rpc('chain/get_info')['chain_id']
            self.result['chain_id'] = self.chain_id
            features = self.rpc('producer/get_supported_protocol_features',
                                {'exclude_disabled': False, 'exclude_unactivatable': False})
            self.features = {s['value']: f['feature_digest'] for f in features for s in f['specification']
                             if s['name'] == 'builtin_feature_codename'}
            self.rpc('producer/schedule_protocol_feature_activations',
                     {'protocol_features_to_activate': [self.features['PREACTIVATE_FEATURE']]})
            self.wait(lambda: self.features['PREACTIVATE_FEATURE'] in self.activated())
            bios = self.args.source / 'libraries/testing/contracts/old_versions/v1.7.0-develop-preactivate_feature/eosio.bios'
            self.cli(['set', 'contract', 'eosio', bios, '-p', 'eosio@active', '-j'])
            self.activate('WEBAUTHN_KEY')
            for algorithm in PQ:
                self.activate(algorithm + '_AUTH')
            # R1 owner can modify the active authority even after K1 retirement.
            self.submit(['create', 'account', 'eosio', ACTOR, self.keys['R1'], self.keys['K1'], '-p', 'eosio@active', '-j'])
            self.disabled = set()
            self.check_inventory()

        def activated(self):
            reply = self.rpc('chain/get_activated_protocol_features', {'limit': 100})
            return {f['feature_digest']: f['activation_block_num'] for f in reply['activated_protocol_features']}

        def activate(self, feature):
            body = json.dumps({'feature_digest': self.features[feature]})
            self.cli(['push', 'action', 'eosio', 'activate', body, '-p', 'eosio@active', '-j'])
            # The producer sees pending features before get_info publishes the new head.
            block = self.wait(lambda: self.activated().get(self.features[feature]))
            self.wait(lambda: self.rpc('chain/get_info')['head_block_num'] >= block)
            self.result.setdefault('activation_blocks', {})[feature] = block

        def check_inventory(self):
            values = self.rpc('chain/get_info')['disabled_transaction_signature_types']
            self.check('get_info reports exactly the active retirement gates', set(values) == self.disabled, disabled=values)
            self.check('keosd still lists all signing keys', set(self.cli_json(['wallet', 'keys'])) == set(self.keys.values()))

        def retire(self, algorithm):
            self.activate('DISABLE_' + algorithm + '_TRANSACTION_SIGNATURES')
            self.disabled.add(algorithm)
            self.check_inventory()

        def submit(self, command, label=None, expected=()):
            reply = self.cli_json(command)
            trace = reply['processed']
            assert not trace.get('except') and trace['receipt']['status'] == 'executed', label or 'setup'
            number = trace['block_num']
            self.wait(lambda: self.rpc('chain/get_info')['last_irreversible_block_num'] >= number)
            block = self.rpc('chain/get_block', {'block_num_or_id': str(number)})
            receipt, = [item for item in block['transactions'] if isinstance(item['trx'], dict)
                        and item['trx']['id'] == reply['transaction_id']]
            assert receipt['status'] == 'executed' and block['producer_signature'].startswith('SIG_K1_')
            if label:
                signatures = receipt['trx']['signatures']
                schemes = sorted(sig.split('_', 2)[1] for sig in signatures)
                self.result['transactions'].append({'label': label, 'id': reply['transaction_id'],
                                                    'block_num': number, 'block_id': block['id'], 'schemes': schemes})
                self.check(label + ': exact irreversible signatures', schemes == sorted(expected), actual=schemes)

        def active(self, threshold, *weights):
            authority = {'threshold': threshold, 'accounts': [], 'waits': [],
                         'keys': [{'key': self.keys[alg], 'weight': weight} for alg, weight in weights]}
            self.submit(self.permission('active', json.dumps(authority), actor=ACTOR, authorization=ACTOR + '@owner'))
            account = self.rpc('chain/get_account', {'account_name': ACTOR})
            auth, = [p['required_auth'] for p in account['permissions'] if p['perm_name'] == 'active']
            for alg, _ in weights:
                if alg in PQ:
                    assert any(k['key'].startswith('PUB_' + alg + 'ID_') for k in auth['keys'])

        def unsigned(self, name):
            command = self.permission(name, self.keys['R1'], actor=ACTOR)
            return command, self.cli_json([*command, '--skip-sign', '--dont-broadcast'])

        def required(self, transaction, keys):
            request = {'transaction': transaction, 'available_keys': [self.keys[key] for key in keys]}
            return self.rpc('chain/get_required_keys', request)['required_keys']

        def automatic(self, name, *expected):
            command, transaction = self.unsigned(name)
            # Confirm the RPC resolves stored typed IDs to the original full public keys.
            forward = self.required(transaction, self.keys)
            reverse = self.required(transaction, reversed(self.keys))
            self.check(name + ': RPC independent of candidate order',
                       forward == reverse and sorted(forward) == sorted(self.keys[alg] for alg in expected))
            self.submit(command, name, expected)

        def refused(self, label, command, stdin=None, error=None):
            # Observe the real HTTP endpoints without tracing key imports or credentials.
            response = self.cli(['--http-verbose', *command], stdin=stdin, success=False)
            calls = re.findall(r'POST (/v1/[^ ]+) HTTP/', response.stderr)
            self.check(label + ': rejected before wallet signing or broadcast',
                       response.returncode != 0 and '/v1/chain/get_info' in calls
                       and (not error or error in response.stderr)
                       and not any(route.startswith(('/v1/wallet/sign_', '/v1/chain/send_', '/v1/chain/push_'))
                                   for route in calls), calls=calls)

        def insufficient(self, name):
            command, transaction = self.unsigned(name)
            try:
                self.required(transaction, self.keys)
            except HTTPError as error:
                detail = json.load(error)['error']
                self.check(name + ': RPC cannot reach threshold',
                           detail['code'] == 3090003 and detail['name'] == 'unsatisfied_authorization')
            else:
                raise AssertionError('Unsatisfied threshold returned a signing set')
            self.refused(name, command)
            self.check(name + ': no permission was created',
                       not any(p['perm_name'] == name for p in self.rpc('chain/get_account', {'account_name': ACTOR})['permissions']))

        def wallet_sign(self, transaction, algorithm, disabled=None):
            params = [transaction, [self.keys[algorithm]], self.chain_id]
            if disabled is not None:
                params.append(disabled)
            connection = HTTPConnection('localhost', timeout=10)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
                stream.settimeout(10)
                stream.connect(str(self.sock))
                connection.sock = stream
                connection.request('POST', '/v1/wallet/sign_transaction', json.dumps(params),
                                   {'Content-Type': 'application/json', 'Connection': 'close'})
                with connection.getresponse() as response:
                    return response.status, json.load(response)

        def wallet_policy(self, transaction, retired, allowed):
            label = 'keosd ' + retired
            status, signed = self.wallet_sign(transaction, retired)
            self.check(label + ': three-argument signing remains compatible',
                       status == 201 and len(signed['signatures']) == 1
                       and signed['signatures'][0].startswith('SIG_' + retired + '_'), status=status)
            status, live = self.wallet_sign(transaction, allowed, [retired])
            self.check(label + ': policy permits a different algorithm',
                       status == 201 and len(live['signatures']) == 1
                       and live['signatures'][0].startswith('SIG_' + allowed + '_'), status=status)
            for case, trx, key in [('requested key', transaction, retired), ('existing signature', signed, allowed)]:
                status, result = self.wallet_sign(trx, key, [retired])
                error = result.get('error', {})
                self.check(label + ': policy rejects retired ' + case,
                           status >= 400 and error.get('name') == 'disabled_signature_type'
                           and error.get('code') == 3010017, status=status, error=error.get('name'))

        def override_signed(self, label, command, expected, stdin=None, prior=None):
            reply = self.cli(['--http-verbose', *command, ALLOW_RETIRED], stdin=stdin)
            calls = re.findall(r'POST (/v1/[^ ]+) HTTP/', reply.stderr)
            self.check(label + ': warns and signs without automatic selection or broadcast',
                       ('Warning: ' + ALLOW_RETIRED) in reply.stderr and '/v1/chain/get_info' in calls
                       and ('/v1/wallet/sign_transaction' in calls) == (stdin is None)
                       and not any(route.startswith(('/v1/chain/send_', '/v1/chain/push_',
                                                     '/v1/chain/get_required_keys')) for route in calls), calls=calls)
            signed = json.loads(reply.stdout)
            path = self.run / (label + '.json')
            path.write_text(reply.stdout)
            recovered = self.cli_json(['validate', 'signatures', path, '--chain-id', self.chain_id])
            self.check(label + ': all signatures recover the requested public keys',
                       len(signed['signatures']) == len(expected)
                       and sorted(recovered) == sorted(self.keys[alg] for alg in expected)
                       and (prior is None or signed['signatures'][:-1] == prior), algorithms=expected)
            return path

        def override_rejected(self, label, command, stdin=None):
            reply = self.cli(['--http-verbose', *command, ALLOW_RETIRED], stdin=stdin, success=False)
            calls = re.findall(r'POST (/v1/[^ ]+) HTTP/', reply.stderr)
            self.check(label + ': invalid override rejected before signing or broadcast',
                       reply.returncode != 0 and ('ERROR: ' + ALLOW_RETIRED) in reply.stderr and not reply.stdout.strip()
                       and not any(route.startswith(('/v1/wallet/sign_', '/v1/chain/send_', '/v1/chain/push_',
                                                     '/v1/chain/get_required_keys')) for route in calls), calls=calls)

        def override_policy(self, algorithm, name, path, allowed):
            key = self.keys[algorithm]
            secret = self.signers[algorithm] + '\n'
            sign = ['sign', path, '--public-key', key]
            push = ['push', 'transaction', path, '--sign-with', key]
            signed = self.override_signed(name + '-public', sign, [algorithm])
            self.override_signed(name + '-private', ['sign', path, '--private-key'], [algorithm], stdin=secret)
            self.override_signed(name + '-push', [*push, '--dont-broadcast'], [algorithm])
            keys = json.dumps([key, self.keys[allowed]])
            self.override_signed(name + '-multi', ['push', 'transaction', path, '--sign-with', keys, '--dont-broadcast'],
                                 [algorithm, allowed])
            prior = json.loads(signed.read_text())['signatures']
            self.override_signed(name + '-append', ['sign', signed, '--public-key', self.keys[allowed]],
                                 [algorithm, allowed], prior=prior)
            self.override_signed(name + '-push-append',
                                 ['push', 'transaction', signed, '--sign-with', self.keys[allowed], '--dont-broadcast'],
                                 [algorithm, allowed], prior=prior)

            # A valid key on stdin must not implicitly opt the user into signing.
            self.override_rejected(name + ' implicit private key', ['sign', path], stdin=secret)
            self.override_rejected(name + ' conflicting key options', [*sign, '--private-key'], stdin=secret)
            self.override_rejected(name + ' automatic selection', ['push', 'transaction', path, '--dont-broadcast'])
            self.override_rejected(name + ' empty explicit list',
                                   ['push', 'transaction', path, '--sign-with', '[]', '--dont-broadcast'])
            self.override_rejected(name + ' skip signing', [*push, '--dont-broadcast', '--skip-sign'])
            self.override_rejected(name + ' read only', [*push, '--dont-broadcast', '--read'])
            self.override_rejected(name + ' sign and broadcast', [*sign, '--push-transaction'])
            self.override_rejected(name + ' private key and broadcast',
                                   ['sign', path, '--private-key', '--push-transaction'], stdin=secret)
            self.override_rejected(name + ' chain ID and broadcast',
                                   [*sign, '--chain-id', self.chain_id, '--push-transaction'])
            self.override_rejected(name + ' push and broadcast', push)

            # Separately submit the exact export to verify the chain still enforces retirement.
            packed = self.cli_json(['convert', 'pack_transaction', signed])
            try:
                result = self.rpc('chain/send_transaction2', {'transaction': packed, 'return_failure_trace': True})
            except HTTPError as error:
                detail = json.load(error)['error']
            else:
                trace = result['processed']
                assert not trace.get('receipt'), 'Unexpected receipt for a retired signature'
                detail = trace.get('except') or {}
            self.check(name + ': nodeos enforces retirement on separate broadcast',
                       detail.get('code') == 3010017 and detail.get('name') == 'disabled_signature_type',
                       code=detail.get('code'), error=detail.get('name'))
            account = self.rpc('chain/get_account', {'account_name': ACTOR})
            self.check(name + ': rejected transaction did not create a permission',
                       not any(p['perm_name'] == name for p in account['permissions']))

        def explicit(self, algorithm, name):
            _, transaction = self.unsigned(name)
            allowed = 'K1' if algorithm == 'MLDSA87' else 'FALCON512'
            self.wallet_policy(transaction, algorithm, allowed)
            path = self.run / (name + '.json')
            path.write_text(json.dumps(transaction))
            key = self.keys[algorithm]
            self.refused(name + ' --sign-with', ['push', 'transaction', path, '--sign-with', key, '-j'])
            sign = ['sign', path, '--public-key', key]
            self.refused(name + ' online sign', sign, error='3010017')
            self.refused(name + ' local private key', ['sign', path, '--private-key'],
                         stdin=self.signers[algorithm] + '\n', error='3010017')
            self.refused(name + ' sign and push', [*sign, '--chain-id', self.chain_id, '--push-transaction'])
            other_chain = '01' * 32
            self.refused(name + ' mismatched chain', [*sign, '--chain-id', other_chain, '--push-transaction'],
                         error='Chain ID does not match')
            offline = self.cli(['--http-verbose', *sign, '--chain-id', self.chain_id])
            signed = self.run / (name + '-signed.json')
            signed.write_text(offline.stdout)
            self.refused(name + ' already signed with retired key',
                         ['sign', signed, '--public-key', self.keys['FALCON512']], error='3010017')
            signatures = json.loads(offline.stdout)['signatures']
            self.check(name + ': explicit offline signing preserves the requested key',
                       '/v1/chain/' not in offline.stderr and '/v1/wallet/sign_transaction' in offline.stderr
                       and len(signatures) == 1 and signatures[0].startswith('SIG_' + algorithm + '_'))
            self.override_policy(algorithm, name, path, allowed)

        def run_suite(self):
            self.setup()
            self.automatic('classiconly', 'K1')
            for algorithm, name in zip(PQ, ('preferone', 'prefertwo', 'preferthree', 'preferfour')):
                self.active(1, ('K1', 1), (algorithm, 1))
                self.automatic(name, algorithm)
            _, transaction = self.unsigned('explicitkey')
            self.check('K1 remains available when the wallet lacks the authorized PQ key',
                       self.required(transaction, ['K1', 'MLDSA87']) == [self.keys['K1']])
            path = self.run / 'explicitkey.json'
            path.write_text(json.dumps(transaction))
            self.submit(['push', 'transaction', path, '--sign-with', self.keys['K1'], '-j'],
                        'explicit live K1 takes precedence', ('K1',))
            self.active(2, ('K1', 2), ('MLDSA87', 1), ('FALCON512', 1))
            self.automatic('pqthreshold', 'MLDSA87', 'FALCON512')
            self.active(2, ('K1', 2), ('R1', 1), ('MLDSA87', 1))
            self.automatic('complement', 'R1', 'MLDSA87')
            self.active(2, ('K1', 1), ('R1', 1), ('MLDSA87', 1))
            command, transaction = self.unsigned('twothree')
            forward = self.required(transaction, self.keys)
            reverse = self.required(transaction, reversed(self.keys))
            expected = [a for a, key in self.keys.items() if key in forward]
            self.check('2 of 3 uses one PQ and one classical key in either order',
                       forward == reverse and len(expected) == 2 and 'MLDSA87' in expected
                       and ('K1' in expected or 'R1' in expected))
            self.submit(command, 'twothree', expected)

            # A delegated PQ key must compete with the direct classical keys.
            self.submit(['create', 'account', 'eosio', 'pqdelegate', self.keys['R1'], self.keys['FALCON512'],
                         '-p', 'eosio@active', '-j'])
            delegated = {'threshold': 2, 'waits': [],
                         'keys': [{'key': self.keys[alg], 'weight': 1} for alg in ('K1', 'R1')],
                         'accounts': [{'permission': {'actor': 'pqdelegate', 'permission': 'active'}, 'weight': 1}]}
            self.submit(self.permission('active', json.dumps(delegated), actor=ACTOR, authorization=ACTOR + '@owner'))
            command, transaction = self.unsigned('delegated')
            selected = self.required(transaction, self.keys)
            expected = [a for a, key in self.keys.items() if key in selected]
            self.check('2 of 3 includes the delegated PQ key',
                       len(expected) == 2 and 'FALCON512' in expected and ('K1' in expected or 'R1' in expected))
            self.submit(command, 'delegated', expected)

            self.active(2, ('K1', 1), ('MLDSA87', 1))
            self.automatic('mixed', 'K1', 'MLDSA87')
            self.retire('MLDSA87')
            self.insufficient('notmet')
            self.active(1, ('K1', 1), ('MLDSA87', 1))
            self.automatic('fallback', 'K1')
            self.explicit('MLDSA87', 'oldpq')

            # Keep governance available after K1 transaction signatures are retired.
            self.submit(self.permission('active', self.keys['MLDSA65'], actor='eosio', authorization='eosio@owner'))
            self.submit(['set', 'account', 'permission', 'eosio', 'owner', self.keys['FALCON512'], '-p', 'eosio@owner', '-j'])
            self.active(1, ('K1', 1), ('FALCON512', 1))
            self.retire('K1')
            self.submit(self.permission('governance', self.keys['R1'], actor='eosio'),
                        'eosio can still authorize after K1 retirement', ('MLDSA65',))
            self.automatic('stillpq', 'FALCON512')
            self.explicit('K1', 'oldk')
            self.active(1, ('K1', 1), ('R1', 1))
            self.automatic('rremaining', 'R1')
            self.active(1, ('K1', 1), ('MLDSA87', 1))
            self.insufficient('bothretired')

    return SelectionTest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, default=Path(tempfile.gettempdir()) / 'pq-selection-runs')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Assertions must be enabled')
    sys.dont_write_bytecode = True
    os.umask(0o077)
    args.legacy_keosd = None
    for option in ('build', 'source', 'output'):
        setattr(args, option, getattr(args, option).resolve())
    path = Path(__file__).resolve().parents[1] / 'cleos/run_cleos_pq.py'
    spec = importlib.util.spec_from_file_location('cleos_test', path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    test = build_test(helper)(args)
    try:
        test.run_suite()
        test.result['status'] = 'passed'
    except Exception:
        test.result['status'] = 'failed'
        test.result['error'] = test.redact(traceback.format_exc())
        print(test.result['error'], flush=True)
    finally:
        clean = test.finish()
    print('RESULTS ' + str(test.run / 'results.json'), flush=True)
    return 0 if clean and test.result['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
