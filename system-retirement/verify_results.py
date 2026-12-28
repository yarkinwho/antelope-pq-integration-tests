#!/usr/bin/env python3
"""Cross-check two archived local runs and independently verify the sampled ML-DSA-87 QCs.

Receipts and the K1 producer signature type are observations from the five-node
test. The archive does not contain the full block headers or a replayable chain.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
from prepare_deployment import BLOCK_ID, CHAIN_ID, PINS, TRANSACTION


HERE = Path(__file__).resolve().parent
DRIVER = HERE.parent / 'four-pq/driver.mjs'
SCHEMES = ('K1', 'R1', 'WA', 'MLDSA87', 'FALCON1024', 'MLDSA65', 'FALCON512')
PRODUCERS = ('pqa', 'pqb', 'pqc', 'pqd')
NODES = range(5)


def read(path):
    data = path.read_bytes()
    assert not re.search(rb'PVT_[A-Z0-9]+_[A-Za-z0-9]{40,}', data), f'Private key in {path.name}'
    return json.loads(data)


def feature(algorithm):
    return 'DISABLE_' + algorithm + '_TRANSACTION_SIGNATURES'


def verify_receipts(result):
    rows = result['transactions']
    receipts = {row['id']: row for row in rows}
    assert len(receipts) == len(rows) > 0
    evidence = {(case['transaction_id'], case['block_num'], case['block_id'], case['name'])
                for case in result['cases'] if 'transaction_id' in case and 'block_id' in case}
    for row in rows:
        label = row['label']
        assert re.fullmatch('[0-9a-f]{64}', row['id']), label
        assert row['canonical_nodes'] == list(NODES), label
        block = row['canonical_block_id']
        assert re.fullmatch('[0-9a-f]{64}', block) and int(block[:8], 16) == row['block_num'], label
        assert row['block_num'] <= result['common_irreversible_block']['block_num'], label
        if 'signatures' in row:
            assert row['signatures'] == row['canonical_signatures'], label
        for node in NODES:
            name = f'{label}: canonical transaction on node {node}'
            assert (row['id'], row['block_num'], block, name) in evidence, name
    return receipts


def signed(row, algorithm):
    signature, = row['canonical_signatures']
    assert signature.startswith('SIG_' + algorithm + '_'), row['label']
    return row['block_num']


def verify_contracts(result, mode, cases, receipts):
    deployment = read(HERE / 'artifacts/deployment.json')
    assert deployment['chain_id'] == CHAIN_ID != result['chain_id']
    tx = deployment['deployment_transaction']
    assert tx['trx_id'] == TRANSACTION and tx['block_id'] == BLOCK_ID and tx['wasm_and_abi_match']
    assert set(result['installed']) == set(PINS)
    # A later fetch can have different observation heights at the same providers.
    for field in ('chain_id', 'contracts', 'deployment_transaction', 'release'):
        assert result['deployment'][field] == deployment[field], field
    for account, (code, abi, updated) in PINS.items():
        pin = deployment['contracts'][account]
        assert (pin['code_hash'], pin['abi_hash'], pin['last_code_update']) == (code, abi, updated)
        installed = result['installed'][account]
        original = account != 'eosio' or mode == 'mainnet'
        assert installed['matches_mainnet'] is original and installed['abi_hash'] == abi
        assert re.fullmatch('[0-9a-f]{64}', installed['code_hash'])
        assert (installed['code_hash'] == code) == original
        ids = installed['installations']
        assert 1 <= len(ids) <= 2 and len(ids) == len(set(ids))
        for tx_id in ids:
            assert receipts[tx_id]['label'] == 'Install ' + account
            signed(receipts[tx_id], 'K1')
        for node in NODES:
            assert f'{account} installed bytes on node {node}' in cases


def verify_upgrade(result, mode, cases, receipts):
    system = result['installed']['eosio']
    by_label = {row['label']: row for row in receipts.values()}
    installed = receipts[system['installations'][-1]]['block_num']
    migration = [signed(by_label['Migrate ' + bp + ' approval key'], 'K1') for bp in PRODUCERS]
    if mode == 'mainnet':
        assert max(migration) < installed
        for scheme in result['clients']:
            label = scheme + ' mainnet updateauth rejects new key variant'
            assert cases[label]['expected_code'] == 3050003
            assert 'invalid variant index' in cases[label + ': assertion message']['observed_message']
            assert scheme + ' incompatible updateauth leaves no partial state' in cases
        return

    original = result['before_upgrade']
    assert original['matches_mainnet'] and original['installations'] == system['installations']
    assert (original['code_hash'], original['abi_hash']) == PINS['eosio'][:2]
    upgraded = receipts[system['upgrade']]
    assert upgraded['label'] == 'Upgrade eosio WASM'
    assert installed < by_label['Initialize the system RAM market']['block_num'] < signed(upgraded, 'K1') < min(migration)
    assert 'RAM market survived the WASM upgrade' in cases
    for scheme in result['clients']:
        full = signed(by_label[scheme + ' updateauth with key'], scheme)
        retained = signed(by_label[scheme + ' updateauth with ID'], scheme)
        assert max(migration) < full < retained
        assert scheme + ' retained KeyID and updated weight' in cases


def verify_governance(result, features, cases, receipts):
    authority = result['producer_authority']
    assert authority['threshold'] == 3 and not authority['keys'] and not authority['waits']
    assert authority['accounts'] == [{'permission': {'actor': bp, 'permission': 'active'}, 'weight': 1}
                                     for bp in PRODUCERS]
    digests = {spec['value']: item['feature_digest'] for item in features
               for spec in item['specification'] if spec['name'] == 'builtin_feature_codename'}
    assert len({digests[feature(a)] for a in SCHEMES}) == len(SCHEMES)
    survivor = result['survivor']
    proposals = [('retirek', ['K1']), ('retireml', ['MLDSA87']),
                 ('retiremore', [a for a in SCHEMES if a not in ('K1', 'MLDSA87', survivor)])]
    assert len(result['governance']) == len(proposals)
    blocks = {}
    previous = 0
    for vote, (name, algorithms) in zip(result['governance'], proposals):
        assert vote['proposal'] == name and vote['algorithms'] == algorithms
        assert vote['features'] == [digests[feature(a)] for a in algorithms]
        failure = cases[name + ' rejected with only two approvals']
        assert failure['expected_code'] == 3050003
        assert any(e['code'] == 3050003 for e in failure['observed_errors']), name
        message = cases[name + ' rejected with only two approvals: assertion message']['observed_message']
        assert 'transaction authorization failed' in message, name
        assert len(vote['approvals']) == 3
        sequence = [vote['propose'], *vote['approvals'], vote['exec']]
        labels = ['Propose ' + name, *(f'Approve {name} by {bp}' for bp in PRODUCERS[:3]), 'Execute ' + name]
        for tx_id, label in zip(sequence, labels):
            row = receipts[tx_id]
            assert row['label'] == label
            height = signed(row, survivor)
            assert height > previous, label
            previous = height
        assert vote['execution_block'] == previous and vote['activation_block'] == previous + 1
        delta = {feature(a): previous + 1 for a in algorithms}
        for node in NODES:
            assert f'{name} before quorum: exact retirement set on node {node}' in cases
            assert cases[f'{name} takes effect on the next block on node {node}']['activation'] == delta
        blocks.update({a: previous + 1 for a in algorithms})
    assert {a: result['activation_blocks'][feature(a)] for a in SCHEMES
            if feature(a) in result['activation_blocks']} == blocks
    return blocks


def verify_transactions(result, public, cases, receipts, blocks):
    survivor = result['survivor']
    by_label = {row['label']: row for row in receipts.values()}
    first, last = min(blocks.values()), max(blocks.values())
    for algorithm in SCHEMES:
        assert signed(by_label[f'Allowed {algorithm} before'], algorithm) < first
    for algorithm, stage, start, end in [
        ('R1', 'afterk', first, blocks['MLDSA87']),
        ('MLDSA87', 'afterk', first, blocks['MLDSA87']),
        ('FALCON1024', 'afterml', blocks['MLDSA87'], last),
    ]:
        assert start <= signed(by_label[f'Allowed {algorithm} {stage}'], algorithm) < end
    for stage in ('lastallowed', 'replayed'):
        assert signed(by_label[f'Allowed {survivor} {stage}'], survivor) >= last
    for node in NODES:
        assert f'after full replay: exact retirement set on node {node}' in cases
    assert 'Full replay including pre-retirement transactions: reaches the recorded PQ checkpoint' in cases

    rejected = result['rejected']
    assert len(rejected) >= 16
    failures = set()
    for row in rejected:
        label, algorithm = row['label'], row['algorithm']
        assert algorithm in blocks and algorithm in row['envelope']
        error = cases[label + ': node rejected the envelope']
        assert row['code'] == error['code'] == 3010017 and error['exception'] == 'disabled_signature_type'
        assert label + ': rejected action has no effect' in cases
        failures.add((label, algorithm, row['node'], tuple(row['envelope'])))
    for algorithm in blocks:
        for prefix in ('Previously signed ', 'Newly signed '):
            assert (prefix + algorithm, algorithm, 0, (algorithm,)) in failures
    assert ('After replay K1', 'K1', 4, ('K1',)) in failures
    for vote in result['governance']:
        algorithm = vote['algorithms'][0]
        assert ('Additional ' + algorithm, algorithm, 0, (survivor, algorithm)) in failures
        row = by_label['Same payload without the retired signature ' + algorithm]
        assert signed(row, survivor) >= blocks[algorithm]

    roles = {'K1': 'bootstrap', 'R1': 'r1', 'WA': 'web'}
    roles.update({a: client[1] for a, client in result['clients'].items()})
    assert {item['algorithm'] for item in result['post_retirement']} == set(blocks)
    for item in result['post_retirement']:
        algorithm, proof = item['algorithm'], item['inner']
        row = receipts[item['id']]
        assert row['label'] == f'Intrinsics accept {algorithm} after retirement'
        assert item['outer'] == survivor and signed(row, survivor) >= blocks[algorithm]
        assert proof['key'] == public[roles[algorithm]] and proof['sig'].startswith('SIG_' + algorithm + '_')
        message = f"{result['chain_id']}:{algorithm}:inner".encode()
        assert proof['digest'] == hashlib.sha256(message).hexdigest()


def verify_qc(result, public, wharfkit, last):
    sample = result['consensus_proof']
    state = sample['state']
    assert sample['producer_signature'].startswith('SIG_K1_')
    assert last < state['block_num'] < sample['block_num'] <= result['common_irreversible_block']['block_num']
    assert int(state['block_id'][:8], 16) == state['block_num'] and not state.get('pending_finalizer_policy')
    policy = state['active_finalizer_policy']
    assert int(policy['threshold']) == 3
    assert [(m['description'], m['public_key'], int(m['weight'])) for m in policy['finalizers']] == [
        (bp, public[bp + '_finalizer'], 1) for bp in PRODUCERS]
    assert hashlib.sha256(DRIVER.read_bytes()).hexdigest() == result['script_hashes']['driver.mjs']
    payload = {'command': 'verify-qc', 'qc': sample['qc'], 'state': state, 'chainId': result['chain_id']}
    process = subprocess.run(['node', str(DRIVER), '--wharfkit', str(wharfkit.resolve())],
                             input=json.dumps(payload), text=True, capture_output=True, timeout=120)
    verified = json.loads(process.stdout)
    assert process.returncode == 0 and verified['ok'] and not verified['requests'], verified.get('error')
    for field in ('blockNum', 'blockId', 'bytes', 'proofs'):
        assert verified[field] == sample['verified'][field], field
    proof, = verified['proofs']
    assert proof['algorithm'] == 'MLDSA87' and 3 <= proof['signatures'] <= 4
    return verified['blockNum']


def verify(directory, mode, wharfkit):
    result = read(directory / 'results.json')
    assert result['system_mode'] == mode and result['status'] == 'passed'
    assert result['private_test_material_removed'] and not result.get('cleanup_errors')
    assert not (directory / 'private').exists()
    assert all(case['passed'] for case in result['cases'])
    cases = {case['name']: case for case in result['cases']}
    assert 'service logs contain no test secrets' in cases
    public = read(directory / 'public-keys.json')
    assert result['survivor'] in ('FALCON512', 'MLDSA65')
    for bp in PRODUCERS:
        assert public[bp + '_approval'].startswith('PUB_' + result['survivor'] + '_')
    for node in NODES:
        assert f'Unchanged ML-DSA-87 committee on node {node}' in cases
    receipts = verify_receipts(result)
    verify_contracts(result, mode, cases, receipts)
    verify_upgrade(result, mode, cases, receipts)
    blocks = verify_governance(result, read(directory / 'protocol-features.json'), cases, receipts)
    verify_transactions(result, public, cases, receipts, blocks)
    qc = verify_qc(result, public, wharfkit, max(blocks.values()))
    print(f"{mode}: {len(receipts)} five-node receipts, {len(result['rejected'])} rejections, "
          f"{len(blocks)} retired algorithms, ML-DSA-87 QC for block {qc}")
    return set(blocks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wharfkit', type=Path, required=True)
    parser.add_argument('--alternate-mainnet', type=Path, help='Second original-binary run with a different surviving scheme')
    parser.add_argument('mainnet', type=Path, help='Local run using the pinned production contracts')
    parser.add_argument('rebuilt', type=Path, help='Local run using the rebuilt system contract')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Verification requires Python assertions')
    current = verify(args.mainnet, 'mainnet', args.wharfkit)
    rebuilt = verify(args.rebuilt, 'rebuilt', args.wharfkit)
    assert current | rebuilt == set(SCHEMES), 'Both runs used the same surviving algorithm'
    if args.alternate_mainnet:
        alternate = verify(args.alternate_mainnet, 'mainnet', args.wharfkit)
        assert current | alternate == set(SCHEMES), 'Incomplete original-binary coverage'
        print('Verified all seven retirements on the original production binaries.')
    print('Verified transaction retirement for all seven algorithms across the local runs.')


if __name__ == '__main__':
    main()
