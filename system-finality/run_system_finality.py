#!/usr/bin/env python3
"""Exercise formal BP elections, BLS migration and PQ rotations on five loopback nodes."""
import argparse
from datetime import datetime, timedelta
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import traceback

HERE = Path(__file__).resolve().parent
SYSTEM = 'eosio'
TOKEN = 'eosio.token'
MSIG = 'eosio.msig'


def module(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    imported = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(imported)
    return imported


def level(actor):
    return {'actor': actor, 'permission': 'active'}


def build_test(parent):
    class ElectionTest(parent):
        def __init__(self, args):
            super().__init__(args)
            self.signers = {role: set(range(4)) for role, _ in self.roles.values()}
            self.committee = self.accounts.copy()
            self.selected = {alg: {bp: bp + '_' + role for bp in self.accounts}
                             for alg, (role, _) in self.roles.items()}
            self.current = 0
            self.result.update(system_mode='mainnet-to-pq-finality', policies=[], consensus_proofs=[])
            for field in ('survivor', 'post_retirement'):
                self.result.pop(field)
            for path in (Path(__file__), HERE / 'finalizer.mjs'):
                self.result['script_hashes'][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()

        def node_config(self, index):
            if 'pqe_account' not in self.keys:
                for name, kind in [('pqa_rotate', 'MLDSA87'), ('pqe_account', 'K1'),
                                   ('pqe_legacy_producer', 'K1'), ('pqe_finalizer', 'MLDSA87'),
                                   ('pqe_block', 'MLDSA87')]:
                    self.keys[name], self.public[name] = self.generate(kind)
                self.save('public-keys.json', self.public)
            config = super().node_config(index)
            extra = {0: [('finalizer-key', 'pqa_rotate')],
                     3: [('signature-provider', 'pqe_legacy_producer'), ('finalizer-key', 'pqe_finalizer')]}
            with (config / 'config.ini').open('a') as stream:
                for option, key in extra.get(index, []):
                    print(f'{option} = {self.public[key]}=KEY:{self.keys[key]}', file=stream)
            return config

        def start_node(self, index, extra=(), **kwargs):
            if index == 3:
                extra = [*extra, '--producer-name', 'pqe']
            super().start_node(index, extra, **kwargs)

        def rows(self, table, scope=SYSTEM, node=0):
            values = self.rpc('chain/get_table_rows', {'json': True, 'code': SYSTEM, 'scope': str(scope),
                                                       'table': table, 'limit': 50}, node=node)
            assert not values['more']
            return values['rows']

        def schedule(self, node=0):
            schedule = self.rpc('chain/get_producer_schedule', node=node)
            return [bp['producer_name'] for bp in schedule['active']['producers']]

        def nominate(self, bp):
            self.push('Register producer ' + bp, SYSTEM, 'regproducer',
                      {'producer': bp, 'producer_key': self.public[bp + '_legacy_producer'],
                       'url': '', 'location': 0}, bp, bp + '_account')

        def vote(self, producers):
            self.push('Vote for ' + ', '.join(producers), SYSTEM, 'voteproducer',
                      {'voter': 'voter', 'proxy': '', 'producers': producers}, 'voter', 'bootstrap')

        def bootstrap_committee(self):
            # Only the initial accounts and protocol features use the standard boot contract.
            self.stage = 'elections'
            self.check('Fresh local chain', self.chain_id != self.deployment['chain_id'])
            for account in (TOKEN, MSIG, 'eosio.rex', 'eosio.stake', 'voter', 'receiver'):
                self.create(account, self.public['bootstrap'])
            self.create('pqe', self.public['pqe_account'])
            self.action('setpriv', {'account': MSIG, 'is_priv': 1})
            self.install(TOKEN)
            self.install(MSIG)
            self.push('Create EOS', TOKEN, 'create', {'issuer': SYSTEM, 'maximum_supply': '2100000000.0000 EOS'},
                      TOKEN, 'bootstrap')
            self.push('Issue EOS', TOKEN, 'issue', {'to': SYSTEM, 'quantity': '400000000.0000 EOS', 'memo': ''},
                      SYSTEM, 'bootstrap')
            self.install(SYSTEM)
            self.push('Initialize market', SYSTEM, 'init', {'version': 0, 'core': '4,EOS'}, SYSTEM, 'bootstrap')
            for index, bp in enumerate(self.accounts):
                self.nominate(bp)
                self.push('Register BLS ' + bp, SYSTEM, 'regfinkey',
                          {'finalizer_name': bp, 'finalizer_key': self.bls[index]['public'],
                           'proof_of_possession': self.bls[index]['pop']}, bp, bp + '_account')
            self.push('Fund voter', TOKEN, 'transfer', {'from': SYSTEM, 'to': 'voter',
                      'quantity': '160000000.0000 EOS', 'memo': ''}, SYSTEM, 'bootstrap')
            self.push('Allocate receiver RAM', SYSTEM, 'setacctram', {'account': 'receiver', 'ram_bytes': 16384},
                      SYSTEM, 'bootstrap')
            self.push('Stake for voting', SYSTEM, 'delegatebw',
                      {'from': 'voter', 'receiver': 'receiver', 'stake_net_quantity': '80000000.0000 EOS',
                       'stake_cpu_quantity': '80000000.0000 EOS', 'transfer': False}, 'voter', 'bootstrap')
            self.vote(self.accounts)
            self.wait(lambda: self.schedule() == self.accounts, timeout=150)
            self.push('Start Savanna with elected producers', SYSTEM, 'switchtosvnn', {}, SYSTEM, 'bootstrap')

        def test_accounts(self):
            self.stage = 'upgrade'
            snapshot = {table: self.rows(table) for table in ('finkeys', 'finalizers', 'lastpropfins', 'rammarket')}
            self.check('Four BLS records and an elected policy before upgrade',
                       len(snapshot['finkeys']) == len(snapshot['finalizers']) == 4 and len(snapshot['lastpropfins']) == 1)
            for alg in self.roles:
                self.activate(alg + '_FINALITY')
            self.wait_lib()
            self.upgrade_system()
            response = self.cli_json(['set', 'abi', SYSTEM, self.args.rebuilt.with_suffix('.abi'),
                                      '-p', 'eosio@active', '-j'])
            self.receipt('Upgrade eosio ABI', response, 'K1')
            abi = self.rpc('chain/get_raw_abi', {'account_name': SYSTEM})
            self.expected_contracts[SYSTEM]['abi_hash'] = abi['abi_hash']
            self.check_installation(SYSTEM, range(5))
            self.check('Existing BLS state and market preserved',
                       all(self.rows(table) == before for table, before in snapshot.items()))
            self.check('BLS remains the default', not self.rows('finconfig') and self.matches(
                self.rpc('chain/get_finalizer_info')['active_finalizer_policy'], 'BLS'))

        def block_keys(self):
            # Unvoted candidate only. The elected block signers stay on K1.
            candidate = {'producer': 'pqe', 'producer_key': self.public['pqe_block'], 'url': '', 'location': 0}
            for key in ('pqe_block', 'pqa_falcon'):
                label = 'Reject unsupported block key ' + key
                self.push(label, SYSTEM, 'regproducer', dict(candidate, producer_key=self.public[key]),
                          'pqe', 'pqe_account', expected=(label, 3050003, 'unsupported block signing key'))
            self.activate('MLDSA87_BLOCK_SIGNATURES')
            self.push('Allow activated ML-DSA-87 block key', SYSTEM, 'regproducer', candidate, 'pqe', 'pqe_account')
            self.nominate('pqe')

        def build_action(self, action, **values):
            cmd = [self.args.node, str(HERE / 'finalizer.mjs'), str(self.args.wharfkit)]
            result = subprocess.run(cmd, input=json.dumps(dict(values, action=action)), text=True,
                                    capture_output=True, timeout=30)
            assert result.returncode == 0, result.stderr[-1000:]
            return json.loads(result.stdout)

        def key_action(self, action, bp, key, expected=None, proof_owner=None):
            fields = {'account': bp, 'key': self.public[key]}
            if action == 'regfinkey':
                pop = self.sdk('pop', privateKey=self.keys[key], chainId=self.chain_id, account=proof_owner or bp)
                fields['proof'] = pop['proof']
            data = self.build_action(action, **fields)
            label = action + ' ' + key
            return self.push(label, SYSTEM, action, data, bp, bp + '_account',
                             expected=(label, 3050003, expected) if expected else None)

        def enroll(self):
            self.stage = 'registration'
            self.key_action('regfinkey', 'pqa', 'pqa_finalizer', 'proof of possession check failed', 'pqb')
            for alg, (_, target) in self.roles.items():
                for i, bp in enumerate(self.accounts):
                    self.key_action('regfinkey', bp, self.selected[alg][bp])
                    if i == 0 and target == 1:
                        self.push('Missing key', SYSTEM, 'setfinalgo', {'algorithm': 1, 'policy_digest': '00' * 32},
                                  SYSTEM, 'bootstrap', expected=('Missing key', 3050003, 'missing target key'))
                self.check(alg + ' registered in its own scope', len(self.rows('finalizers', target)) == 4)
            change = self.proposal('MLDSA87')
            self.key_action('regfinkey', 'pqa', 'pqa_rotate')
            self.key_action('actfinkey', 'pqa', 'pqa_rotate')
            self.push('Stale digest', SYSTEM, 'setfinalgo', change, SYSTEM, 'bootstrap',
                      expected=('Stale digest', 3050003, 'finalizer policy changed since approval'))
            self.key_action('actfinkey', 'pqa', 'pqa_finalizer')
            self.check('Pre-enrollment and standby rotation preserve BLS',
                       self.matches(self.rpc('chain/get_finalizer_info')['active_finalizer_policy'], 'BLS')
                       and not self.rows('finconfig'))

        def proposal(self, alg):
            target = self.roles[alg][1]
            rows = self.rows('finalizers', target)
            members = [{'id': str(row['active_key_id']), 'account': row['finalizer_name'],
                        'publicKey': self.public[self.selected[alg][row['finalizer_name']]]}
                       for row in rows if row['finalizer_name'] in self.committee]
            return self.build_action('setfinalgo', current=self.current, target=target, members=members)

        def switch(self, alg, name):
            self.stage = name
            change = self.proposal(alg)
            payload = struct.pack('<Q', change['algorithm']).hex() + change['policy_digest']
            expires = datetime.fromisoformat(self.rpc('chain/get_info')['head_block_time']) + timedelta(minutes=5)
            action = {'account': SYSTEM, 'name': 'setfinalgo', 'authorization': [level(SYSTEM)], 'data': payload}
            trx = {'expiration': expires.isoformat(timespec='seconds'), 'ref_block_num': 0, 'ref_block_prefix': 0,
                   'max_net_usage_words': 0, 'max_cpu_usage_ms': 0, 'delay_sec': 0,
                   'context_free_actions': [], 'actions': [action], 'transaction_extensions': []}
            proposer = self.accounts[0]
            data = {'proposer': proposer, 'proposal_name': name}
            key = proposer + '_account'
            vote = {'proposal': name, **change, 'approvals': []}
            vote['propose'] = self.push('Propose ' + name, MSIG, 'propose',
                                        dict(data, requested=[level(a) for a in self.accounts], trx=trx),
                                        proposer, key)['id']
            execute = dict(data, executer=proposer)
            for i, bp in enumerate(self.accounts[:3]):
                vote['approvals'].append(self.push('Approve ' + name + ' by ' + bp, MSIG, 'approve',
                                                    dict(data, level=level(bp)), bp, bp + '_account')['id'])
                if i == 1:
                    self.push('Insufficient approvals', MSIG, 'exec', execute, proposer, key,
                              expected=(name + ' rejected with two approvals', 3050003, 'transaction authorization failed'))
            vote['exec'] = self.push('Execute ' + name, MSIG, 'exec', execute, proposer, key)['id']
            self.result['governance'].append(vote)
            self.current = change['algorithm']
            self.adopted(alg)

        def adopted(self, alg):
            rows = self.rows('finalizers', self.current)
            elected = sorted((row for row in rows if row['finalizer_name'] in self.committee),
                             key=lambda row: int(row['active_key_id']))
            names = [row['finalizer_name'] for row in elected]
            assert sorted(names) == self.committee
            keys = [self.public[self.selected[alg][account]] for account in names]

            def matches_policy(i):
                info = self.rpc('chain/get_finalizer_info', node=i)
                policy = info['active_finalizer_policy']
                return (not info.get('pending_finalizer_policy') and int(policy['threshold']) == 3
                        and [entry['description'] for entry in policy['finalizers']] == names
                        and [entry['public_key'] for entry in policy['finalizers']] == keys
                        and all(int(entry['weight']) == 1 for entry in policy['finalizers'])
                        and self.schedule(i) == self.committee)

            self.wait(lambda: all(matches_policy(i) for i in range(5)), timeout=155)
            info = self.rpc('chain/get_finalizer_info')
            policy = info['active_finalizer_policy']
            self.check(self.stage + ': elected ' + alg + ' policy active on all five nodes',
                       all(int(self.rows('finconfig', node=i)[0]['algorithm']) == self.current for i in range(5)))
            self.result['policies'].append({'stage': self.stage, 'block': info['block_num'], 'policy': policy})
            self.wait_lib(advance=10)
            self.verify_qc(alg, policy, info['block_num'])

        def verify_qc(self, alg, policy, start):
            head = self.finalized_checkpoint()
            for number in range(head['block_num'], start, -1):
                block = self.rpc('chain/get_raw_block', {'block_num_or_id': str(number)})
                for ext, raw in block.get('block_extensions', []):
                    if ext != 3:
                        continue
                    ref = int.from_bytes(bytes.fromhex(raw)[:4], 'little')
                    if ref <= start:
                        continue
                    ref_id = self.rpc('chain/get_block', {'block_num_or_id': str(ref)}, node=4)['id']
                    state = self.states.get(ref_id)
                    if not state or not state.get('finality_digest') or state['active_finalizer_policy'] != policy:
                        continue
                    result = self.sdk('verify-qc', qc=raw, state=state, chainId=self.chain_id)
                    self.check(self.stage + ': canonical ' + alg + ' QC verified by WharfKit',
                               block['producer_signature'].startswith('SIG_K1_') and result['blockId'] == ref_id
                               and [proof['algorithm'] for proof in result['proofs']] == [alg])
                    self.result['consensus_proofs'].append({'stage': self.stage, 'block_num': number,
                                                          'state': state, 'qc': raw, 'verified': result})
                    return
            raise AssertionError('Missing independently verifiable QC')

        def rotate(self):
            self.stage = 'rotate'
            self.key_action('actfinkey', 'pqa', 'pqa_rotate')
            self.selected['MLDSA87']['pqa'] = 'pqa_rotate'
            self.adopted('MLDSA87')
            self.key_action('delfinkey', 'pqa', 'pqa_finalizer')
            self.key_action('delfinkey', 'pqa', 'pqa_rotate', 'cannot delete a key in the last proposed')

        def replace(self):
            self.stage = 'election'
            updated = self.accounts[:3] + ['pqe']
            self.vote(updated)
            previous = self.rows('global')[0]['last_producer_schedule_update']
            self.wait(lambda: self.rows('global')[0]['last_producer_schedule_update'] != previous, timeout=95)
            self.wait_lib()
            self.check('Election with only three eligible producers does not shrink the committee',
                       self.schedule() == self.accounts and self.rpc('chain/get_finalizer_info')[
                           'active_finalizer_policy'] == self.result['policies'][-1]['policy'])
            self.key_action('regfinkey', 'pqe', 'pqe_finalizer')
            self.selected['MLDSA87']['pqe'] = 'pqe_finalizer'
            self.committee = updated
            self.adopted('MLDSA87')
            self.wait(lambda: self.rpc('chain/get_info')['head_block_producer'] == 'pqe', timeout=45)
            number = self.rpc('chain/get_info')['head_block_num']
            self.wait(lambda: self.rpc('chain/get_info', node=4)['last_irreversible_block_num'] > number)
            self.check('Newly elected producer produces irreversible blocks', any(
                self.rpc('chain/get_block', {'block_num_or_id': str(n)}, node=4)['producer'] == 'pqe'
                for n in (number - 1, number, number + 1)))

        def run_suite(self):
            self.baseline()
            self.block_keys()
            self.enroll()
            self.configure_governance()
            self.switch('MLDSA87', 'mlbig')
            self.rotate()
            self.switch('FALCON1024', 'falbig')
            self.switch('MLDSA65', 'mlsmall')
            self.switch('FALCON512', 'falsmall')
            self.switch('MLDSA87', 'mlback')
            self.replace()
            self.stage = 'recovery'
            checkpoint = self.finalized_checkpoint()
            self.stop('node-4')
            data = self.run / 'node-4-data'
            (data / 'state').rename(data / 'state-before-replay')
            self.start_node(4, extra=['--replay-blockchain'], genesis=True)
            self.verify_recovery('Replay from genesis including elections', checkpoint)
            self.check('Validator recovered the elected PQ committee', self.schedule(4) == self.committee
                       and self.rpc('chain/get_finalizer_info', node=4)['active_finalizer_policy']
                       == self.result['policies'][-1]['policy'])
            self.sampling_done.set()
            self.sampler.join(timeout=15)
            for row in self.result['transactions']:
                self.verify_canonical_transaction(row, nodes=range(5))
            self.result['common_irreversible_block'] = checkpoint
            self.result['activation_blocks'] = self.active(4)

    return ElectionTest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--contracts-build', type=Path, required=True)
    parser.add_argument('--wharfkit', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, default=HERE.parent / 'system-retirement/artifacts')
    parser.add_argument('--output', type=Path, default=Path(tempfile.gettempdir()) / 'efin')
    parser.add_argument('--node', default='node')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Assertions must be enabled')
    os.umask(0o077)
    sys.dont_write_bytecode = True
    for key in ('source', 'build', 'contracts_build', 'wharfkit', 'output', 'artifacts'):
        setattr(args, key, getattr(args, key).resolve())
    if not (args.artifacts / 'deployment.json').is_file():
        parser.error('Prepare the pinned deployment with prepare_deployment.py or pass --artifacts')
    integration = HERE.parent
    args.contract = None
    args.rebuilt = args.contracts_build / 'contracts/eosio.system/eosio.system.wasm'
    args.legacy_keosd = args.survivor = None
    args.baseline_only = True
    helper = module(integration / 'cleos/run_cleos_pq.py')
    parent = module(integration / 'four-pq/run_consensus_pq.py').build_test(helper)
    system = module(integration / 'system-retirement/run_system_retirement.py').build_test(parent)
    test = build_test(system)(args)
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
