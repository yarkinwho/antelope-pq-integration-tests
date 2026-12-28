#!/usr/bin/env python3
"""Exercise native WharfKit PQ signing against isolated real Spring processes."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import sys
import traceback


class WharfKitTest:
    def __init__(self, args):
        sys.dont_write_bytecode = True
        helper = args.cleos_harness or Path(__file__).resolve().parents[1] / 'cleos/run_cleos_pq.py'
        spec = importlib.util.spec_from_file_location('cleos_pq_helpers', helper)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.base = module.Test(args)
        self.free_port = module.free_port
        self.node_sequence = 0
        self.node_pids = []
        self.backup = self.private / 'sdk-seeds.json'
        self.driver = Path(__file__).with_name('driver.mjs')
        self.result['framework'] = 'Real nodeos + keosd; native WharfKit Session.transact in fresh Node processes'
        self.result['sdk'] = {
            'source': str(args.wharfkit),
            'commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=args.wharfkit, text=True).strip(),
            'node': subprocess.check_output([args.node, '--version'], text=True).strip(),
            'driver_sha256': hashlib.sha256(self.driver.read_bytes()).hexdigest(),
            'runner_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'helper_sha256': hashlib.sha256(helper.read_bytes()).hexdigest(),
        }
        self.result['sdk']['packages'] = {}
        for name in ('antelope', 'signing-request', 'session', 'wallet-plugin-privatekey'):
            package_dir = args.wharfkit / 'packages' / name
            package = json.loads((package_dir / 'package.json').read_text())
            entry = package_dir / package['main']
            self.result['sdk']['packages'][package['name']] = {
                'version': package['version'], 'entry': str(entry),
                'sha256': hashlib.sha256(entry.read_bytes()).hexdigest()}

    def __getattr__(self, name):
        return getattr(self.base, name)

    def sdk(self, command, expected_error=None, **options):
        payload = {'command': command, 'url': self.url, **options}
        invocation = [self.args.node, str(self.driver), '--wharfkit', str(self.args.wharfkit)]
        completed = subprocess.run(invocation, input=json.dumps(payload), text=True,
                                   capture_output=True, timeout=90)
        self.node_sequence += 1
        public_output = self.redact(completed.stdout)
        public_error = self.redact(completed.stderr)
        self.save(f'sdk-{self.node_sequence:03}.json', {
            'command': invocation, 'operation': command, 'stdin': '[not recorded]',
            'exit_code': completed.returncode, 'stdout': public_output,
            'stderr': public_error})
        assert public_output == completed.stdout and public_error == completed.stderr, 'SDK attempted to disclose a test secret'
        assert completed.stdout, 'SDK produced no JSON result: ' + self.redact(completed.stderr)[-1500:]
        output = json.loads(completed.stdout)
        self.node_pids.append(output['pid'])
        if expected_error is None:
            assert completed.returncode == 0 and output['ok'], self.redact(output.get('error', 'SDK failed'))
        else:
            rejections = [entry for entry in output['requests']
                          if entry['path'].endswith('/send_transaction2') and entry.get('exception')]
            exceptions = [entry['exception'] for entry in rejections]
            self.check(expected_error['label'], completed.returncode != 0 and not output['ok'] and
                       any((expected_error.get('code') is None or
                            entry['exception'].get('code') == expected_error['code']) and
                           (entry.get('receipt') or {}).get('status') != 'executed'
                           for entry in rejections),
                       exceptions=exceptions)
        return output

    def authority(self, public):
        return {'threshold': 1, 'keys': [{'key': public, 'weight': 1}], 'accounts': [], 'waits': []}

    def new_account(self, account, owner, active):
        return {'action': {
            'account': 'eosio', 'name': 'newaccount', 'authorization': [{'actor': 'eosio', 'permission': 'active'}],
            'data': {'creator': 'eosio', 'name': account,
                     'owner': self.authority(owner), 'active': self.authority(active)}}}

    def permission_action(self, permission, public, actor='pqwharfkit', authorization=None):
        authorization = authorization or actor + '@active'
        authorizer, permission_name = authorization.split('@')
        return {'action': {
            'account': 'eosio', 'name': 'updateauth', 'authorization': [{'actor': authorizer, 'permission': permission_name}],
            'data': {'account': actor, 'permission': permission,
                     'parent': 'owner' if permission == 'active' else 'active',
                     'auth': self.authority(public)}}}

    def transact(self, label, action, key='active', expected_error=None, broadcast=True, **options):
        output = self.sdk('transact', backup=str(self.backup), key=key, args=action,
                          chainId=self.chain_id, permissionLevel='pqwharfkit@' + ('owner' if key == 'owner' else 'active'),
                          broadcast=broadcast, expected_error=expected_error, **options)
        if expected_error is None:
            self.check(label + ': SDK produced exactly one PQ signature', len(output['signatures']) == 1 and
                       output['signatures'][0].startswith('SIG_MLDSA87_'))
            if broadcast:
                response = output['response']
                self.check(label + ': SDK response contains an executed receipt',
                           response['processed'].get('except') is None and
                           response['processed']['receipt']['status'] == 'executed')
                self.record_transaction(label, response)
        return output

    def start_chain(self, bootstrap_private, bootstrap_public):
        config = self.private / 'node-config'
        config.mkdir()
        (config / 'config.ini').write_text('signature-provider = ' + bootstrap_public + '=KEY:' + bootstrap_private + '\n')
        genesis = self.run / 'genesis.json'
        genesis.write_text(json.dumps({'initial_timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S'),
                                       'initial_key': bootstrap_public}))
        self.start('nodeos', ['--config-dir', str(config), '--data-dir', str(self.run / 'chain-data'),
                             '--genesis-json', str(genesis), '--http-server-address', self.url.removeprefix('http://'),
                             '--p2p-listen-endpoint', '127.0.0.1:' + str(self.free_port()),
                             '--plugin', 'eosio::chain_api_plugin', '--plugin', 'eosio::producer_api_plugin',
                             '--producer-name', 'eosio', '--enable-stale-production', '--wasm-runtime', 'eos-vm',
                             '--chain-state-db-size-mb', '256', '--chain-state-db-guard-size-mb', '16',
                             '--validation-mode', 'full', '--http-max-response-time-ms', '1000'])
        self.wait(lambda: self.rpc('chain/get_info')['last_irreversible_block_num'] >= 2)
        self.base.chain_id = self.rpc('chain/get_info')['chain_id']
        self.result['chain_id'] = self.chain_id
        features = self.rpc('producer/get_supported_protocol_features', {'exclude_disabled': False, 'exclude_unactivatable': False})
        return {item['value']: feature['feature_digest'] for feature in features
                for item in feature['specification'] if item['name'] == 'builtin_feature_codename'}

    def activated(self):
        return {item['feature_digest'] for item in self.rpc('chain/get_activated_protocol_features', {'limit': 100})['activated_protocol_features']}

    def activate(self, digest):
        self.cli(['push', 'action', 'eosio', 'activate', json.dumps({'feature_digest': digest}), '-p', 'eosio@active', '-j'])
        self.wait(lambda: digest in self.activated())

    def run_suite(self):
        generated = self.sdk('generate', backup=str(self.backup))
        public = generated['publicKeys']
        secrets = json.loads(self.backup.read_text())
        self.secrets.extend(secrets.values())
        self.save('public-keys.json', public)
        self.check('SDK creates distinct owner, active and replacement PQ keys', len(set(public.values())) == 3)
        self.check('SDK seed backup is private', stat.S_IMODE(self.backup.stat().st_mode) == 0o600)
        for name, passed in generated['checks'].items():
            self.check('SDK local verification: ' + name, passed)

        bootstrap_private, bootstrap_public = self.generate('K1')
        native_private, native_public = self.generate('MLDSA87')
        derived = self.sdk('derive', privateKey=native_private)
        self.check('cleos seed derives the same public key in WharfKit', derived['publicKey'] == native_public)
        self.start_wallet()
        password_file = self.private / 'wallet-password'
        self.cli(['wallet', 'create', '-n', 'pq', '--file', password_file])
        self.base.password = password_file.read_text().strip()
        self.secrets.append(self.password)
        self.import_key(bootstrap_private)
        self.import_key(secrets['active'])
        self.check('WharfKit seed derives the same public key in keosd', public['active'] in self.cli_json(['wallet', 'keys']))

        features = self.start_chain(bootstrap_private, bootstrap_public)
        self.rpc('producer/schedule_protocol_feature_activations', {'protocol_features_to_activate': [features['PREACTIVATE_FEATURE']]})
        self.wait(lambda: features['PREACTIVATE_FEATURE'] in self.activated())
        bios = self.args.source / 'libraries/testing/contracts/old_versions/v1.7.0-develop-preactivate_feature/eosio.bios'
        self.cli(['set', 'contract', 'eosio', bios, '-p', 'eosio@active', '-j'])
        self.activate(features['WEBAUTHN_KEY'])
        self.sdk('transact', privateKey=bootstrap_private, chainId=self.chain_id, permissionLevel='eosio@active',
                 args=self.new_account('pqbefore', public['owner'], public['active']),
                 expected_error={'label': 'SDK PQ authority rejected before feature activation', 'code': 3010015})
        self.sdk('transact', backup=str(self.backup), chainId=self.chain_id, permissionLevel='eosio@active',
                 args=self.permission_action('pqbefore', bootstrap_public, actor='eosio'),
                 expected_error={'label': 'SDK PQ signature rejected before feature activation', 'code': 3010016})
        self.activate(features['MLDSA87_AUTH'])
        self.check('Only account authorization features activated', self.activated() ==
                   {features[name] for name in ('PREACTIVATE_FEATURE', 'WEBAUTHN_KEY', 'MLDSA87_AUTH')})

        created = self.sdk('transact', privateKey=bootstrap_private, chainId=self.chain_id, permissionLevel='eosio@active',
                           args=self.new_account('pqwharfkit', public['owner'], public['active']))
        self.record_transaction('SDK bootstrap account with K1', created['response'], pq=False)
        account = self.sdk('account', account='pqwharfkit')['account']
        permissions = {item['perm_name']: item['required_auth']['keys'] for item in account['permissions']}
        self.check('SDK decodes distinct PQ owner and active authorities',
                   permissions['owner'][0]['key'] == public['owner'] and permissions['active'][0]['key'] == public['active'])

        first = self.transact('WharfKit native PQ transaction', self.permission_action('pqfirst', public['active']))
        account = self.sdk('account', account='pqwharfkit')['account']
        self.check('SDK PQ transaction changes chain permission state', any(item['perm_name'] == 'pqfirst' for item in account['permissions']))

        unsigned = self.transact('SDK prepares interoperability transaction',
                                 self.permission_action('pqinterop', public['active']), broadcast=False)
        filename = self.run / 'interop-unsigned.json'
        filename.write_text(json.dumps(unsigned['transaction']))
        native_signed = self.cli_json(['sign', filename, '--chain-id', self.chain_id, '--public-key', public['active']])
        verified = self.sdk('verify', transaction=unsigned['transaction'], chainId=self.chain_id,
                            signature=native_signed['signatures'][0], publicKey=public['active'])
        self.check('BoringSSL signature verifies and recovers in WharfKit', verified['verified'] and verified['digest'] == unsigned['digest'])
        self.check('Randomized JS and BoringSSL signatures are independently generated',
                   native_signed['signatures'][0] != unsigned['signatures'][0])

        restored = self.transact('Fresh Node process restores the SDK seed backup', self.permission_action('pqrestore', public['active']))
        self.check('Restore transaction used a separate SDK process', restored['pid'] != first['pid'])
        wrong_chain = ('0' if self.chain_id[0] != '0' else '1') + self.chain_id[1:]
        self.sdk('transact', backup=str(self.backup), chainId=wrong_chain, permissionLevel='pqwharfkit@active',
                 args=self.permission_action('pqwrongchain', public['active']),
                 expected_error={'label': 'Chain rejects an SDK signature for a different chain ID'})
        self.transact('PQ owner rotates the active key', self.permission_action('active', public['rotated'], authorization='pqwharfkit@owner'), key='owner')
        rotated_action = self.permission_action('pqnewkey', public['rotated'])
        self.transact('Old key rejection', rotated_action,
                      expected_error={'label': 'Old active key cannot authorize after SDK rotation', 'code': 3090003})
        self.transact('Replacement key authorizes after SDK rotation', rotated_action, key='rotated')
        self.result['final_info'] = self.rpc('chain/get_info')
        self.result['sdk']['process_ids'] = self.node_pids
        self.check('Consensus remains unchanged during WharfKit tests', features['SAVANNA'] not in self.activated())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path, default=os.environ.get('SPRING_BUILD'),
                        required=not os.environ.get('SPRING_BUILD'))
    parser.add_argument('--source', type=Path, default=os.environ.get('SPRING_SOURCE'),
                        required=not os.environ.get('SPRING_SOURCE'))
    parser.add_argument('--wharfkit', type=Path, default=os.environ.get('WHARFKIT_ROOT'),
                        required=not os.environ.get('WHARFKIT_ROOT'))
    parser.add_argument('--node', default='node')
    parser.add_argument('--cleos-harness', type=Path)
    parser.add_argument('--output', type=Path, default=Path(tempfile.gettempdir()) / 'pq-wharfkit-runs')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Assertions must be enabled')
    for name in ('build', 'source', 'output', 'wharfkit', 'cleos_harness'):
        path = getattr(args, name)
        if path is not None:
            setattr(args, name, path.expanduser().resolve())
    args.legacy_keosd = None
    os.umask(0o077)
    test = WharfKitTest(args)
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
