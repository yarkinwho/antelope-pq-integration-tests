#!/usr/bin/env python3
"""Exercise Spring transaction retirement with the deployed Vaulta system contracts on loopback."""
import argparse
import base64
from datetime import datetime, timedelta
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import traceback

HERE = Path(__file__).resolve().parent
SCHEMES = ('K1', 'R1', 'WA', 'MLDSA87', 'FALCON1024', 'MLDSA65', 'FALCON512')
SYSTEM = 'eosio'
MSIG = 'eosio.msig'
TOKEN = 'eosio.token'


def retire(algorithm):
    return 'DISABLE_' + algorithm + '_TRANSACTION_SIGNATURES'


def module(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    imported = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(imported)
    return imported


def sha(data):
    return hashlib.sha256(data).hexdigest()


def level(actor, permission='active'):
    return {'actor': actor, 'permission': permission}


def delegation(actor):
    return {'threshold': 1, 'keys': [], 'accounts': [{'permission': level(actor), 'weight': 1}], 'waits': []}


def packed_name(account):
    # All system accounts in this fixture use at most 12 characters.
    alphabet = '.12345abcdefghijklmnopqrstuvwxyz'
    assert 0 < len(account) <= 12
    value = sum(alphabet.index(c) << (59 - 5 * i) for i, c in enumerate(account))
    return value.to_bytes(8, 'little')


def packed_bytes(data):
    size = len(data)
    prefix = bytearray()
    while size >= 128:
        prefix.append(128 | (size & 127))
        size >>= 7
    return bytes(prefix) + bytes([size]) + data


def build_test(parent):
    class SystemTest(parent):
        def __init__(self, args):
            super().__init__(args)
            self.deployment = json.loads((args.artifacts / 'deployment.json').read_bytes())
            pins = module(HERE / 'prepare_deployment.py')
            assert self.deployment['chain_id'] == pins.CHAIN_ID
            for account, expected in pins.PINS.items():
                contract = self.deployment['contracts'][account]
                assert (contract['code_hash'], contract['abi_hash'], contract['last_code_update']) == expected
            self.survivor = args.survivor
            self.signers['finalizer'] = set(range(4))
            self.disabled = set()
            self.prepared = {}
            self.signing = {}
            self.expected_contracts = {}
            self.result.update({
                'system_mode': 'rebuilt' if args.rebuilt else 'mainnet',
                'deployment': self.deployment, 'survivor': self.survivor,
                'installed': self.expected_contracts, 'governance': [], 'rejected': [], 'post_retirement': [],
                'system_script_sha256': sha(Path(__file__).read_bytes()),
                'webauthn_sha256': sha((HERE / 'webauthn.mjs').read_bytes()),
            })

        def receipt(self, label, response, algorithm=None, signatures=None):
            trace = response['processed']
            if trace.get('except'):
                raise AssertionError(label + ': ' + self.redact(json.dumps(trace['except']))[:700])
            assert trace['receipt']['status'] == 'executed', label
            row = {'label': label, 'id': response['transaction_id'], 'reported_block_num': trace['block_num']}
            if signatures:
                row['signatures'] = signatures
            self.verify_canonical_transaction(row, nodes=(0, 4))
            if algorithm:
                actual = row['canonical_signatures']
                self.check(label + ': single ' + algorithm + ' envelope',
                           len(actual) == 1 and actual[0].startswith('SIG_' + algorithm + '_'))
            self.result['transactions'].append(row)
            return row

        def transact(self, key, action, expected_error=None, **kwargs):
            if expected_error is None:
                return super().transact(key, action, **kwargs)
            # The RPC trace preserves format placeholders in exception.stack.
            # Check the node's numeric code and the message rendered by WharfKit.
            label, code, detail = expected_error
            result = super().transact(key, action, expected_error=(label, code), **kwargs)
            message = result['error'].splitlines()[0]
            self.check(label + ': assertion message', detail in message, observed_message=message)
            return result

        def push(self, label, contract, action, data, actor, key, permission='active', expected=None):
            op = self.operation(contract, action, actor, data, permission)
            result = self.transact(key, op, expected_error=expected)
            if expected:
                return result
            assert result['transactionId'] == result['response']['transaction_id']
            return self.receipt(label, result['response'], signatures=result['signatures'])

        def submit_file(self, transaction, *, signed=True):
            file = self.run / ('push-%04d.json' % self.sequence)
            file.write_text(json.dumps(transaction))
            flags = ['--skip-sign'] if signed else ['--expiration', '120']
            response = self.cli(['push', 'transaction', file, '-j', *flags], success=False)
            if response.returncode or not response.stdout:
                raise AssertionError(self.redact(response.stderr)[-1300:])
            return json.loads(response.stdout)

        def install(self, account):
            # Push binary ABI bytes directly. Re-encoding a JSON ABI can change its hash.
            directory = self.args.artifacts / account
            code = (directory / (account + '.wasm')).read_bytes()
            abi = (directory / (account + '.abi')).read_bytes()
            pin = self.deployment['contracts'][account]
            assert sha(code) == pin['code_hash'] and sha(abi) == pin['abi_hash']
            actions = []
            for name, payload in [('setcode', b'\0\0' + packed_bytes(code)), ('setabi', packed_bytes(abi))]:
                actions.append({'account': SYSTEM, 'name': name, 'authorization': [level(account)],
                                'data': (packed_name(account) + payload).hex()})
            # Keep the deployment atomic when it fits the genesis transaction limit.
            batches = [actions] if len(code) + len(abi) < 510 * 1024 else [[a] for a in actions]
            installations = []
            for batch in batches:
                row = self.receipt('Install ' + account, self.submit_file({'actions': batch}, signed=False), 'K1')
                installations.append(row['id'])
            self.expected_contracts[account] = {
                'code_hash': sha(code), 'abi_hash': sha(abi), 'installations': installations,
                'matches_mainnet': sha(code) == pin['code_hash'] and sha(abi) == pin['abi_hash']}
            self.check_installation(account, (0, 4))

        def upgrade_system(self):
            # Replace only the WASM. Preserve the initialized market and the original packed ABI.
            code = self.args.rebuilt.read_bytes()
            installed = self.expected_contracts[SYSTEM]
            assert sha(code) != installed['code_hash']
            self.result['before_upgrade'] = dict(installed, installations=list(installed['installations']))
            action = {'account': SYSTEM, 'name': 'setcode', 'authorization': [level(SYSTEM)],
                      'data': (packed_name(SYSTEM) + b'\0\0' + packed_bytes(code)).hex()}
            row = self.receipt('Upgrade eosio WASM', self.submit_file({'actions': [action]}, signed=False), 'K1')
            installed.update(code_hash=sha(code), matches_mainnet=False, upgrade=row['id'])
            self.check_installation(SYSTEM, (0, 4))

        def check_installation(self, account, nodes):
            expected = self.expected_contracts[account]
            for node in nodes:
                value = self.rpc('chain/get_raw_code_and_abi', {'account_name': account}, node=node)
                self.check(f'{account} installed bytes on node {node}',
                           sha(base64.b64decode(value['wasm'] + '===')) == expected['code_hash']
                           and sha(base64.b64decode(value['abi'] + '===')) == expected['abi_hash'])

        def webauthn(self, digest):
            result = subprocess.run([self.args.node, str(HERE / 'webauthn.mjs'), '--wharfkit', str(self.args.wharfkit)],
                                    input=json.dumps({'privateKey': self.keys['web'], 'digest': digest}),
                                    capture_output=True, text=True, timeout=30)
            assert result.returncode == 0, 'Local WebAuthn fixture failed'
            return json.loads(result.stdout)

        def create(self, name, public):
            res = self.cli_json(['create', 'account', 'eosio', name, public, '-p', 'eosio@active', '-j'])
            self.receipt('Create ' + name, res, 'K1')

        def test_accounts(self):
            # The parent sets up the producer schedule and a real BLS committee first.
            self.check('The test is a fresh local chain', self.chain_id != self.deployment['chain_id'])
            self.check('All seven opt-in gates are advertised', all(retire(a) in self.features for a in SCHEMES))
            self.check_active('bootstrap')
            self.activate('FALCON512_AUTH')
            for algorithm, (account, role, _) in self.clients.items():
                self.register_client(algorithm)
                self.signing[algorithm] = (account, role)
            self.keys['r1'], self.public['r1'] = self.generate('R1')
            self.keys['web'], _ = self.generate('R1')
            self.public['web'] = self.webauthn(self.chain_id)['key']
            for alg, actor, key in [('K1', 'oldk', 'bootstrap'), ('R1', 'oldr', 'r1'), ('WA', 'oldwa', 'web')]:
                self.create(actor, self.public[key])
                self.signing[alg] = (actor, key)
            for name in [TOKEN, MSIG, 'eosio.rex', 'pqcheck']:
                self.create(name, self.public['bootstrap'])
            self.deploy_contract(self.args.contract, actor='pqcheck')

            # Preconfigure Savanna on the fixture BIOS. The production system
            # contract has no registration actions for experimental PQ finality.
            for algorithm in self.roles:
                self.activate(algorithm + '_FINALITY')
            self.deploy_contract(self.pq_bios)
            self.register('MLDSA87')
            self.sdk_action('setpqfin', self.policy())
            self.wait(lambda: self.matches(self.rpc('chain/get_finalizer_info')['active_finalizer_policy'],
                                           'MLDSA87'), timeout=120)
            self.wait_lib()
            self.stage = 'governance'
            # The pinned binary cannot decode the new key variants in updateauth.
            # Only the original-binary run needs pre-enrolled BP approval keys.
            if not self.args.rebuilt:
                self.migrate_producers()
            self.action('setpriv', {'account': MSIG, 'is_priv': 1})
            self.install(TOKEN)
            self.install(MSIG)
            self.push('Create EOS supply', TOKEN, 'create', {'issuer': SYSTEM, 'maximum_supply': '2100000000.0000 EOS'},
                      TOKEN, 'bootstrap')
            self.push('Issue EOS', TOKEN, 'issue', {'to': SYSTEM, 'quantity': '10000000.0000 EOS', 'memo': 'bootstrap'},
                      SYSTEM, 'bootstrap')
            self.install(SYSTEM)
            self.push('Initialize the system RAM market', SYSTEM, 'init', {'version': 0, 'core': '4,EOS'},
                      SYSTEM, 'bootstrap')
            market = self.rpc('chain/get_table_rows', {'code': SYSTEM, 'scope': SYSTEM, 'table': 'rammarket', 'json': True})
            self.check('System initialized with the local EOS supply', len(market['rows']) == 1)
            self.check('The multisig account is privileged', self.rpc('chain/get_account', {'account_name': MSIG})['privileged'])

            if self.args.rebuilt:
                self.upgrade_system()
                self.migrate_producers()
                after = self.rpc('chain/get_table_rows', {'code': SYSTEM, 'scope': SYSTEM, 'table': 'rammarket', 'json': True})
                self.check('RAM market survived the WASM upgrade', market['rows'] == after['rows'])

        def migrate_producers(self):
            for bp in self.accounts:
                key = bp + '_approval'
                self.keys[key], self.public[key] = self.generate(self.survivor)
                self.push('Migrate ' + bp + ' approval key', SYSTEM, 'updateauth',
                          {'account': bp, 'permission': 'active', 'parent': 'owner', 'auth': self.authority(self.public[key])},
                          bp, bp + '_account', 'owner')
            self.save('public-keys.json', self.public)

        def permissions(self, account, node=0):
            value = self.rpc('chain/get_account', {'account_name': account}, node=node)
            return {p['perm_name']: p['required_auth'] for p in value['permissions']}

        def compatibility(self):
            # updateauth takes an authority by value. The old CDT variant on mainnet
            # cannot decode PQ keys. Exercise both the original and rebuilt binaries.
            for algorithm, (actor, role, _) in self.clients.items():
                key = self.public[role]
                name = 'compat'
                full = self.permission_action(actor, name, key)
                if self.args.rebuilt:
                    for data in (full, self.permission_action(actor, name, self.key_ids[role])):
                        if data != full:
                            data['action']['data']['auth']['keys'][0]['weight'] = 2
                            data['action']['data']['auth']['threshold'] = 2
                        res = self.transact(role, data)
                        self.receipt(algorithm + ' updateauth with ' + ('key' if data == full else 'ID'),
                                     res['response'], algorithm, res['signatures'])
                    auth = self.permissions(actor)[name]
                    self.check(algorithm + ' retained KeyID and updated weight',
                               auth['keys'] == [{'key': self.key_ids[role], 'weight': 2}] and auth['threshold'] == 2)
                else:
                    self.transact(role, full, expected_error=(algorithm + ' mainnet updateauth rejects new key variant',
                                                             3050003, 'invalid variant index'))
                    self.check(algorithm + ' incompatible updateauth leaves no partial state', name not in self.permissions(actor))

        def configure_governance(self):
            producers = self.permissions('eosio.prods')['active']
            self.check('eosio.prods has the four scheduled producers at threshold three',
                       producers['threshold'] == 3 and not producers['keys']
                       and producers['accounts'] == [{'permission': level(bp), 'weight': 1} for bp in self.accounts])
            for account, trustee in [(MSIG, SYSTEM), (TOKEN, SYSTEM), (SYSTEM, 'eosio.prods')]:
                auth = delegation(trustee)
                for permission, parent in [('active', 'owner'), ('owner', '')]:
                    self.push(f'Delegate {account}@{permission} to {trustee}', SYSTEM, 'updateauth',
                              {'account': account, 'permission': permission, 'parent': parent, 'auth': auth},
                              account, 'bootstrap', 'owner')
                permissions = self.permissions(account)
                self.check(account + ' delegates both permissions', all(permissions[p] == auth for p in ('owner', 'active')))
            self.result['producer_authority'] = producers
            self.check_active('after installing the system contract')

        def active(self, node):
            features = self.rpc('chain/get_activated_protocol_features', {'limit': 100}, node=node)
            return {self.feature_names[f['feature_digest']]: f['activation_block_num']
                    for f in features['activated_protocol_features']}

        def check_active(self, label):
            for node in range(5):
                active = self.active(node)
                self.check(f'{label}: exact retirement set on node {node}',
                           {alg for alg in SCHEMES if retire(alg) in active} == self.disabled)

        def govern(self, proposal, algorithms):
            requested = [level(a) for a in self.accounts]
            expires = datetime.fromisoformat(self.rpc('chain/get_info')['head_block_time']) + timedelta(minutes=5)
            actions = [{'account': SYSTEM, 'name': 'activate', 'authorization': [level(SYSTEM)],
                        'data': self.features[retire(algorithm)]['feature_digest']} for algorithm in algorithms]
            trx = {'expiration': expires.isoformat(timespec='seconds'), 'ref_block_num': 0, 'ref_block_prefix': 0,
                   'max_net_usage_words': 0, 'max_cpu_usage_ms': 0, 'delay_sec': 0,
                   'context_free_actions': [], 'actions': actions, 'transaction_extensions': []}
            data = {'proposer': self.accounts[0], 'proposal_name': proposal}
            proposer = self.accounts[0]
            key = proposer + '_approval'
            vote = {'proposal': proposal, 'algorithms': algorithms, 'features': [a['data'] for a in actions], 'approvals': []}
            vote['propose'] = self.push('Propose ' + proposal, MSIG, 'propose',
                                        dict(data, requested=requested, trx=trx), proposer, key)['id']
            execute = dict(data, executer=proposer)
            for i, bp in enumerate(self.accounts[:3]):
                row = self.push('Approve ' + proposal + ' by ' + bp, MSIG, 'approve',
                                dict(data, level=level(bp)), bp, bp + '_approval')
                vote['approvals'].append(row['id'])
                if i == 1:
                    self.push('Insufficient approvals', MSIG, 'exec', execute, proposer, key,
                              expected=(proposal + ' rejected with only two approvals', 3050003, 'transaction authorization failed'))
                    self.check_active(proposal + ' before quorum')
            before = self.active(0)
            row = self.push('Execute ' + proposal, MSIG, 'exec', execute, proposer, key)
            vote['exec'] = row['id']
            vote['execution_block'] = row['block_num']
            self.disabled.update(algorithms)
            for node in range(5):
                self.wait(lambda: self.rpc('chain/get_info', node=node)['last_irreversible_block_num'] >= row['block_num'] + 1)
                after = self.active(node)
                delta = {k: v for k, v in after.items() if k not in before}
                self.check(proposal + f' takes effect on the next block on node {node}',
                           delta == {retire(alg): row['block_num'] + 1 for alg in algorithms}, activation=delta)
            vote['activation_block'] = row['block_num'] + 1
            self.result['governance'].append(vote)
            self.check_active(proposal)

        def proof(self, algorithm, digest):
            if algorithm == 'WA':
                return self.webauthn(digest)
            _, role = self.signing[algorithm]
            answer = self.sdk('sign-digest', privateKey=self.keys[role], digest=digest)
            return {name: answer[name] for name in ('digest', 'sig', 'key')}

        def prepare(self, algorithm, permission):
            actor, key = self.signing[algorithm]
            action = self.permission_action(actor, permission, self.public['bootstrap'])
            # WA uses a local software authenticator. Only the WebAuthn signature
            # is submitted. The SDK constructs exactly the same transaction digest.
            result = self.transact('bootstrap' if algorithm == 'WA' else key, action, broadcast=False)
            signatures = [self.webauthn(result['digest'])['sig']] if algorithm == 'WA' else result['signatures']
            assert len(signatures) == 1 and signatures[0].startswith('SIG_' + algorithm + '_')
            return dict(result['transaction'], signatures=signatures), result['digest']

        def positive(self, algorithm, permission):
            signed, digest = self.prepare(algorithm, permission)
            row = self.receipt('Allowed ' + algorithm + ' ' + permission, self.submit_file(signed), algorithm,
                               signed['signatures'])
            actor = self.signing[algorithm][0]
            self.check(algorithm + ' created ' + permission, permission in self.permissions(actor))
            return row, digest

        def reject(self, label, algorithm, signed, actor, permission, node=0):
            assert algorithm in self.disabled
            assert any(sig.startswith('SIG_' + algorithm + '_') for sig in signed['signatures'])
            self.url = self.urls[node]
            try:
                trace = self.submit_file(signed)['processed']
            finally:
                self.url = self.urls[0]
            error = trace.get('except') or {}
            self.check(label + ': node rejected the envelope', error.get('code') == 3010017
                       and error.get('name') == 'disabled_signature_type' and not trace.get('receipt'),
                       code=error.get('code'), exception=error.get('name'))
            self.check(label + ': rejected action has no effect', permission not in self.permissions(actor, node))
            self.result['rejected'].append({'label': label, 'algorithm': algorithm, 'node': node, 'code': error['code'],
                                            'envelope': [sig.split('_')[1] for sig in signed['signatures']]})

        def intrinsic(self, algorithm):
            # Both recover_key and assert_recover_key execute in the same action.
            actor, signer = self.signing[self.survivor]
            digest = sha((self.chain_id + ':' + algorithm + ':inner').encode())
            data = self.proof(algorithm, digest)
            result = self.transact(signer, self.operation('pqcheck', 'verify', actor, data))
            row = self.receipt('Intrinsics accept ' + algorithm + ' after retirement',
                               result['response'], self.survivor, result['signatures'])
            self.result['post_retirement'].append({'algorithm': algorithm, 'id': row['id'],
                                                   'outer': self.survivor, 'inner': data})

        def exercise(self, proposal, algorithms):
            for alg in algorithms:
                self.prepared[alg] = self.prepare(alg, 'presigned')[0]
            self.govern(proposal, algorithms)
            for alg in algorithms:
                actor = self.signing[alg][0]
                self.reject('Previously signed ' + alg, alg, self.prepared[alg], actor, 'presigned')
                self.reject('Newly signed ' + alg, alg, self.prepare(alg, 'disabled')[0], actor, 'disabled')
                self.intrinsic(alg)
            # An extra, correctly formed retired signature invalidates the whole
            # transaction even though the first signature is sufficient on its own.
            allowed, digest = self.prepare(self.survivor, proposal)
            retired = algorithms[0]
            mixed = dict(allowed, signatures=allowed['signatures'] + [self.proof(retired, digest)['sig']])
            self.reject('Additional ' + retired, retired, mixed, self.signing[self.survivor][0], proposal)
            self.receipt('Same payload without the retired signature ' + retired,
                         self.submit_file(allowed), self.survivor, allowed['signatures'])

        def verify_consensus(self):
            head = self.finalized_checkpoint()
            for node in range(5):
                self.verify_recovery('Final adoption after retirement', head, node)
                info = self.rpc('chain/get_finalizer_info', node=node)
                self.check('Unchanged ML-DSA-87 committee on node ' + str(node),
                           self.matches(info['active_finalizer_policy'], 'MLDSA87') and not info.get('pending_finalizer_policy'))
            self.result['common_irreversible_block'] = head
            # Independently verify a canonical post-retirement QC against the
            # referenced block's historical finalizer policy and signed digest.
            threshold = self.result['governance'][-1]['activation_block']
            for number in range(head['block_num'], threshold, -1):
                block = self.rpc('chain/get_raw_block', {'block_num_or_id': str(number)})
                for ext, raw in block.get('block_extensions', []):
                    if ext != 3:
                        continue
                    ref = int.from_bytes(bytes.fromhex(raw)[:4], 'little')
                    if ref <= threshold:
                        continue
                    ref_id = self.rpc('chain/get_block', {'block_num_or_id': str(ref)}, node=4)['id']
                    state = self.states.get(ref_id)
                    if not state or not state.get('finality_digest'):
                        continue
                    result = self.sdk('verify-qc', qc=raw, state=state, chainId=self.chain_id)
                    self.check('K1 block with valid ML-DSA-87 QC after both transaction retirements',
                               block['producer_signature'].startswith('SIG_K1_') and result['blockId'] == ref_id
                               and [p['algorithm'] for p in result['proofs']] == ['MLDSA87'])
                    self.result['consensus_proof'] = {'block_num': number, 'producer_signature': block['producer_signature'],
                                                      'state': state, 'qc': raw, 'verified': result}
                    return
            raise AssertionError('Missing independently verifiable post-retirement QC')

        def run_suite(self):
            self.baseline()
            self.stage = 'system'
            self.compatibility()
            self.configure_governance()
            self.stage = 'retirement'
            for algorithm in SCHEMES:
                self.positive(algorithm, 'before')
            self.exercise('retirek', ['K1'])
            self.positive('MLDSA87', 'afterk')
            self.positive('R1', 'afterk')
            self.exercise('retireml', ['MLDSA87'])
            self.positive('FALCON1024', 'afterml')
            self.exercise('retiremore', [a for a in SCHEMES if a not in self.disabled and a != self.survivor])
            self.check('Exactly the chosen transaction algorithm remains', set(SCHEMES) - self.disabled == {self.survivor})
            self.positive(self.survivor, 'lastallowed')
            self.stage = 'recovery'
            self.wait_lib(advance=8)
            checkpoint = self.finalized_checkpoint()
            self.stop('node-4')
            data = self.run / 'node-4-data'
            (data / 'state').rename(data / 'state-before-replay')
            self.start_node(4, extra=['--replay-blockchain'], genesis=True)
            self.verify_recovery('Full replay including pre-retirement transactions', checkpoint)
            self.check_active('after full replay')
            self.reject('After replay K1', 'K1', self.prepare('K1', 'rejected')[0],
                        self.signing['K1'][0], 'rejected', node=4)
            self.positive(self.survivor, 'replayed')
            for contract in self.expected_contracts:
                self.check_installation(contract, range(5))
            self.verify_consensus()
            self.sampling_done.set()
            self.sampler.join(timeout=15)
            self.check('No sampling errors during planned restarts', not self.sample_errors)
            for row in self.result['transactions']:
                self.verify_canonical_transaction(row, nodes=range(5))
            self.result['activation_blocks'] = self.active(4)

    return SystemTest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--contracts-build', type=Path, help='Use BIOS artifacts from a system-contracts CMake build')
    parser.add_argument('--wharfkit', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, default=HERE / 'artifacts')
    parser.add_argument('--rebuilt', type=Path, help='Use this recompiled eosio.system WASM with the pinned ABI')
    parser.add_argument('--survivor', choices=('FALCON512', 'MLDSA65'), default='FALCON512')
    parser.add_argument('--output', type=Path, default=Path(tempfile.gettempdir()) / 'vaulta-retirement-runs')
    parser.add_argument('--node', default='node')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Assertions must be enabled')
    os.umask(0o077)
    sys.dont_write_bytecode = True
    args.legacy_keosd = None
    for key in ('source', 'build', 'wharfkit', 'output', 'artifacts'):
        setattr(args, key, getattr(args, key).resolve())
    if not (args.artifacts / 'deployment.json').is_file():
        parser.error('Prepare the pinned deployment with prepare_deployment.py or pass --artifacts')
    integration = HERE.parent
    args.contract = integration / 'four-pq/contract'
    if not all((args.contract / name).is_file() for name in ('pqcheck.abi', 'pqcheck.wasm')):
        parser.error('Build the four-pq test contract with ./run.sh build-pqcheck first')
    helper = module(integration / 'cleos/run_cleos_pq.py')
    parent = module(integration / 'four-pq/run_consensus_pq.py').build_test(helper)
    test = build_test(parent)(args)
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
